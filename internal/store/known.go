package store

import (
	"container/list"
	"context"
	"database/sql/driver"
	"errors"
	"sync"

	"github.com/DearPost/protocol/go/dearpost"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// Devices in memory.
//
// Every signed request needs the address record of the device that signed
// it: 13 to 30 KB to read and to parse, of which the entry of that device
// decides. What was read for one request stays in memory for the next ones
// of the device, for exactly as long as it is true:
//
//   - SQLite reports every row that the writer connection inserts, changes
//     or deletes to rowChanged, whatever statement does it, and nothing else
//     writes these tables while the store is open. So no code has to
//     remember to say that a device, an address or a record changed.
//   - What changed leaves memory inside the transaction, before its commit.
//     Until the transaction has ended nothing is put into memory, and what a
//     reader began to read before that is not put there afterwards
//     (KnownMark). So a request that starts after the commit never finds
//     what was true before it.
//
// Whether a device may act is still judged for each request, at its time:
// active_from, the hold of a rebind and its end are times in the record.
//
// That a device is in memory shows that it was here lately, which nobody
// but the device itself may learn (PROTOCOL.md, section 14): only a request
// whose signature was checked may take less time for it (the post office's
// verifyDevice). Lookups of addresses do not use this memory.

// KnownDevice is what the post office must know of a device to let it act.
// It is shared by the requests of the device: nobody changes it.
type KnownDevice struct {
	Address string
	Person  string // AddressRow.Person
	Left    bool   // AddressRow.Left
	// Record is what the address record says of the device, and no more:
	// its certificate without the signature and the identity key, whether
	// it is revoked, and a rebind with what the record before it says.
	Record dearpost.AddressRecord
}

// KnownDeviceOf returns what an address and its record say of the device id.
func KnownDeviceOf(row AddressRow, rec dearpost.AddressRecord, id []byte) KnownDevice {
	return KnownDevice{Address: row.Address, Person: row.Person, Left: row.Left(), Record: aboutDevice(rec, id)}
}

func aboutDevice(r dearpost.AddressRecord, id []byte) dearpost.AddressRecord {
	out := dearpost.AddressRecord{Address: r.Address, Version: r.Version}
	if c, ok := r.Device(id); ok {
		out.Devices = []dearpost.DeviceCertificate{{
			V: c.V, Address: c.Address, DeviceID: c.DeviceID, DeviceKey: c.DeviceKey, Created: c.Created, ActiveFrom: c.ActiveFrom,
		}}
	}
	if r.IsRevoked(id) {
		out.Revoked = [][]byte{id}
	}
	if r.Rebind != nil {
		out.Rebind = &dearpost.Rebind{ActiveFrom: r.Rebind.ActiveFrom, Previous: aboutDevice(r.Rebind.Previous, id)}
	}
	return out
}

// maxKnown bounds the devices in memory, in bytes: about 5,000 of them.
const maxKnown = 16 << 20

// knownOverhead is what a device takes in memory besides its keys and
// names: the structures around them and the entries of the maps.
const knownOverhead = 1 << 10

func (d KnownDevice) bytes() int {
	n := knownOverhead + len(d.Address) + len(d.Person)
	for r := &d.Record; r != nil; {
		for _, c := range r.Devices {
			n += len(c.V) + len(c.Address) + len(c.DeviceID) + len(c.DeviceKey.Ed25519) + len(c.DeviceKey.MLDSA65)
		}
		if r.Rebind == nil {
			break
		}
		n += knownOverhead / 2
		r = &r.Rebind.Previous
	}
	return n
}

type knownEntry struct {
	id string
	d  KnownDevice
	n  int // bytes
}

type knownDevices struct {
	mu    sync.Mutex
	m     map[string]*list.Element       // of knownEntry, by device id
	of    map[string]map[string]struct{} // ids in m by address
	lru   list.List                      // the device seen last is in front
	bytes int
	max   int
	gen   uint64 // counts the writer transactions that changed something
	open  bool   // such a transaction has not ended
}

func newKnownDevices() *knownDevices {
	return &knownDevices{m: map[string]*list.Element{}, of: map[string]map[string]struct{}{}, max: maxKnown}
}

// KnownDevice returns the device id if it is in memory.
func (s *Store) KnownDevice(id []byte) (KnownDevice, bool) {
	k := s.known
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.m[string(id)]
	if !ok {
		return KnownDevice{}, false
	}
	k.lru.MoveToFront(e)
	return e.Value.(knownEntry).d, true
}

// KnownMark is taken before reading what RememberDevice is given.
func (s *Store) KnownMark() uint64 {
	s.known.mu.Lock()
	defer s.known.mu.Unlock()
	return s.known.gen
}

// RememberDevice keeps the device id in memory, unless something changed
// since mark was taken, or is changing: d may be from before it.
func (s *Store) RememberDevice(id []byte, d KnownDevice, mark uint64) {
	k := s.known
	n := d.bytes()
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.open || k.gen != mark || n > k.max {
		return
	}
	k.drop(string(id))
	k.m[string(id)] = k.lru.PushFront(knownEntry{string(id), d, n})
	if k.of[d.Address] == nil {
		k.of[d.Address] = map[string]struct{}{}
	}
	k.of[d.Address][string(id)] = struct{}{}
	for k.bytes += n; k.bytes > k.max; {
		k.drop(k.lru.Back().Value.(knownEntry).id)
	}
}

// drop takes a device out of memory. Under mu.
func (k *knownDevices) drop(id string) {
	e, ok := k.m[id]
	if !ok {
		return
	}
	v := k.lru.Remove(e).(knownEntry)
	delete(k.m, id)
	k.bytes -= v.n
	ids := k.of[v.d.Address]
	if delete(ids, id); len(ids) == 0 {
		delete(k.of, v.d.Address)
	}
}

// rowChanged is SQLite's pre-update hook on the writer connection: it runs
// for each row that a statement or a trigger changes, before the change.
// The key of each of these tables is its first column.
func (k *knownDevices) rowChanged(u sqlite.SQLitePreUpdateData) {
	var forget func(key any) bool // reports whether it knows whose row it is
	switch u.TableName {
	case "devices":
		forget = func(key any) bool {
			id, ok := key.([]byte)
			k.drop(string(id))
			return ok
		}
	case "addresses", "record_history":
		forget = func(key any) bool {
			address, ok := key.(string)
			for id := range k.of[address] {
				k.drop(id)
			}
			return ok
		}
	default:
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.open = true
	key := make([]any, 1)
	if u.Op != sqlite3.SQLITE_INSERT && (u.Old(key...) != nil || !forget(key[0])) ||
		u.Op != sqlite3.SQLITE_DELETE && (u.New(key...) != nil || !forget(key[0])) {
		for k.lru.Len() > 0 {
			k.drop(k.lru.Back().Value.(knownEntry).id)
		}
	}
}

// ended is called when a writer transaction has ended, either way.
func (k *knownDevices) ended() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.open {
		k.open = false
		k.gen++
	}
}

// writerConnector opens the writer connection, also when database/sql
// replaces it, with the pre-update hooks.
type writerConnector struct {
	drv *sqlite.Driver
	dsn string
}

func newWriterConnector(dsn string, hooks ...func(sqlite.SQLitePreUpdateData)) writerConnector {
	drv := &sqlite.Driver{}
	drv.RegisterConnectionHook(func(c sqlite.ExecQuerierContext, _ string) error {
		h, ok := c.(sqlite.HookRegisterer)
		if !ok {
			return errors.New("store: the database driver has no pre-update hook")
		}
		h.RegisterPreUpdateHook(func(u sqlite.SQLitePreUpdateData) {
			for _, f := range hooks {
				f(u)
			}
		})
		return nil
	})
	return writerConnector{drv, dsn}
}

func (c writerConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.drv.Open(c.dsn)
}

func (c writerConnector) Driver() driver.Driver { return c.drv }
