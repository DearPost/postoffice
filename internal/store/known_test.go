package store

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// addKnown stores an address with a device, without their keys.
func addKnown(t testing.TB, s *Store, address string, id []byte) {
	t.Helper()
	if err := s.CreateAddress(ctx, address, []byte("name "+address), []byte("record 1"), id, s.now()); err != nil {
		t.Fatal(err)
	}
}

func remember(s *Store, address string, id []byte) {
	s.RememberDevice(id, KnownDevice{Address: address, Person: address}, s.KnownMark())
}

func isKnown(s *Store, id []byte) bool {
	_, ok := s.KnownDevice(id)
	return ok
}

// The hook finds the device or the address of a changed row in the first
// column of its table.
func TestKnownKeysAreFirstColumns(t *testing.T) {
	s, _, _ := openTest(t)
	for table, want := range map[string]string{"devices": "device_id", "addresses": "address", "record_history": "address"} {
		var name string
		if err := s.rdb.QueryRow(`SELECT name FROM pragma_table_info(?) WHERE cid = 0`, table).Scan(&name); err != nil || name != want {
			t.Errorf("first column of %s: %q, %v", table, name, err)
		}
	}
}

// Any statement that changes a device, its address or a record takes the
// device out of memory before it is committed, and leaves others there.
func TestKnownDeviceForgottenByAnyStatement(t *testing.T) {
	const a, b = "anna@a.test", "ben@a.test"
	for name, c := range map[string]struct {
		sql string
		all bool // concerns the other device as well
	}{
		"delete":             {sql: `DELETE FROM devices WHERE address = 'anna@a.test'`},
		"delete all devices": {sql: `DELETE FROM devices`, all: true}, // SQLite could truncate the table
		"move":               {sql: `UPDATE devices SET address = 'c@a.test' WHERE address = 'anna@a.test'`},
		"take over":          {sql: `UPDATE devices SET device_id = x'01' WHERE address = 'anna@a.test'`},
		"replace":            {sql: `INSERT OR REPLACE INTO devices(device_id, address) SELECT device_id, 'c@a.test' FROM devices WHERE address = 'anna@a.test'`},
		"upsert":             {sql: `INSERT INTO devices(device_id, address) SELECT device_id, address FROM devices WHERE address = 'anna@a.test' ON CONFLICT DO UPDATE SET address = 'c@a.test'`},
		"record":             {sql: `UPDATE addresses SET version = 2 WHERE address = 'anna@a.test'`},
		"left":               {sql: `UPDATE addresses SET left_at = 5 WHERE address = 'anna@a.test'`},
		"person":             {sql: `UPDATE addresses SET person = 'c@a.test' WHERE version = 1 AND address < 'b'`},
		"delete address":     {sql: `DELETE FROM addresses WHERE address = 'anna@a.test'`},
		"delete addresses":   {sql: `DELETE FROM addresses`, all: true},
		"rename":             {sql: `UPDATE addresses SET address = 'c@a.test' WHERE address = 'anna@a.test'`},
		"history":            {sql: `DELETE FROM record_history WHERE address = 'anna@a.test'`},
		"by a trigger":       {sql: `INSERT INTO tell(address) VALUES ('anna@a.test')`},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := openTest(t)
			if _, err := s.db.Exec(`CREATE TABLE tell(address TEXT); CREATE TRIGGER told AFTER INSERT ON tell BEGIN
				DELETE FROM devices WHERE address = NEW.address; END`); err != nil {
				t.Fatal(err)
			}
			addKnown(t, s, a, dev1)
			addKnown(t, s, b, dev2)
			for _, commit := range []bool{false, true} {
				remember(s, a, dev1)
				remember(s, b, dev2)
				if !isKnown(s, dev1) || !isKnown(s, dev2) {
					t.Fatal("devices not kept in memory")
				}
				before := s.KnownMark()
				err := s.tx(ctx, func(tx *sql.Tx) error {
					res, err := tx.Exec(c.sql)
					if err != nil {
						t.Fatal(err)
					}
					if n, _ := res.RowsAffected(); n == 0 {
						t.Fatal("the statement changed nothing")
					}
					if isKnown(s, dev1) {
						t.Error("the device is in memory before the commit of its change")
					}
					if isKnown(s, dev2) == c.all {
						t.Errorf("the other device is in memory: %v", c.all)
					}
					// Nobody puts it back while the change may still commit.
					remember(s, a, dev1)
					if isKnown(s, dev1) {
						t.Error("put into memory while a change was open")
					}
					if !commit {
						return ErrConflict
					}
					return nil
				})
				if commit != (err == nil) {
					t.Fatal(err)
				}
				// A reader that began before the change ended.
				s.RememberDevice(dev1, KnownDevice{Address: a}, before)
				if isKnown(s, dev1) {
					t.Error("a reader from before the change put the device back")
				}
			}
		})
	}
}

// Other writes leave the devices where they are.
func TestKnownDevicesSurviveOtherWrites(t *testing.T) {
	s, clk, _ := openTest(t)
	addKnown(t, s, "bob@b.test", dev1)
	remember(s, "bob@b.test", dev1)
	it := envelope("alice@a.test", 5000, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{})
	if err := s.Ack(ctx, it.Kind, it.ID, dev1); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if !isKnown(s, dev1) {
		t.Fatal("forgotten")
	}
}

// Many readers put what they read into memory while a writer changes it:
// once a change is committed nobody finds the version before it.
func TestKnownDeviceNeverOlderThanTheCommit(t *testing.T) {
	s, _, _ := openTest(t)
	const a = "anna@a.test"
	addKnown(t, s, a, dev1)
	var committed atomic.Uint64
	committed.Store(1)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var hits atomic.Int64
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				least := committed.Load()
				if d, ok := s.KnownDevice(dev1); ok {
					hits.Add(1)
					if d.Record.Version < least {
						t.Errorf("version %d in memory after the commit of %d", d.Record.Version, least)
						return
					}
					continue
				}
				mark := s.KnownMark()
				row, err := s.Address(ctx, a)
				if err != nil {
					t.Error(err)
					return
				}
				s.RememberDevice(dev1, KnownDevice{Address: a, Record: dearpost.AddressRecord{Version: row.Version}}, mark)
			}
		}()
	}
	for v := uint64(2); v < 400; v++ {
		if err := s.UpdateRecord(ctx, a, v-1, v, []byte(fmt.Sprint("record ", v)), [][]byte{dev1}, s.now()); err != nil {
			t.Fatal(err)
		}
		committed.Store(v)
	}
	close(stop)
	wg.Wait()
	if hits.Load() == 0 {
		t.Fatal("never found in memory")
	}
}

// The memory is bounded in bytes; the devices seen last stay.
func TestKnownDevicesBounded(t *testing.T) {
	s, _, _ := openTest(t)
	d := KnownDevice{Address: "anna@a.test", Record: dearpost.AddressRecord{Devices: []dearpost.DeviceCertificate{{
		DeviceKey: dearpost.HybridPublicKey{MLDSA65: make([]byte, 1000)}}}}}
	s.known.max = 10 * d.bytes()
	id := func(i int) []byte { return []byte(fmt.Sprintf("device %d", i)) }
	for i := range 10 {
		s.RememberDevice(id(i), d, s.KnownMark())
	}
	s.KnownDevice(id(0)) // seen again
	s.RememberDevice(id(10), d, s.KnownMark())
	s.RememberDevice(id(10), d, s.KnownMark()) // twice is once
	for i := range 11 {
		if got := isKnown(s, id(i)); got != (i != 1) {
			t.Errorf("device %d in memory: %v", i, got)
		}
	}
	if s.known.bytes != s.known.max || len(s.known.m) != 10 || s.known.lru.Len() != 10 || len(s.known.of[d.Address]) != 10 {
		t.Fatalf("%d of %d bytes, %d devices, %d in order, %d of the address", s.known.bytes, s.known.max, len(s.known.m), s.known.lru.Len(), len(s.known.of[d.Address]))
	}
	big := d
	big.Record.Devices = []dearpost.DeviceCertificate{{DeviceKey: dearpost.HybridPublicKey{MLDSA65: make([]byte, s.known.max)}}}
	s.RememberDevice(id(11), big, s.KnownMark())
	if isKnown(s, id(11)) || len(s.known.m) != 10 {
		t.Fatal("one device took all the memory")
	}
}

// What stays in memory of a record says of the device what the record
// says, at any time, also through a rebind.
func TestKnownDeviceJudgedAsByItsRecord(t *testing.T) {
	const address = "anna@a.test"
	now := time.Unix(1_800_000_000, 0)
	device := func(old *dearpost.Device) *dearpost.Device {
		var identity *dearpost.SigningKey
		if old != nil {
			identity = old.Identity
		}
		d, err := dearpost.NewDevice(address, identity, now)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	first := device(nil)
	second, gone, later := device(first), device(first), device(first)
	if err := later.SetActiveFrom(uint64(now.Add(24 * time.Hour).Unix())); err != nil {
		t.Fatal(err)
	}
	rec, err := dearpost.NewRecord(first.Identity, address, 4,
		[]dearpost.DeviceCertificate{first.Cert, second.Cert, gone.Cert, later.Cert}, [][]byte{gone.ID})
	if err != nil {
		t.Fatal(err)
	}
	end := now.Add(dearpost.RebindHold)
	thief := device(nil)
	if err := thief.SetActiveFrom(uint64(end.Unix())); err != nil {
		t.Fatal(err)
	}
	rebound, err := dearpost.NewRebindRecord(dearpost.RebindTicket{Record: rec, ActiveFrom: uint64(end.Unix())}, thief.Identity, []dearpost.DeviceCertificate{thief.Cert})
	if err != nil {
		t.Fatal(err)
	}
	stranger := device(nil)
	may := 0
	for _, r := range []dearpost.AddressRecord{rec, rebound} {
		for _, d := range []*dearpost.Device{first, second, gone, later, thief, stranger} {
			known := KnownDeviceOf(AddressRow{Address: address, Person: address}, r, d.ID)
			for _, at := range []time.Time{now, end.Add(-time.Second), end, end.Add(time.Hour)} {
				want, ok := r.DeviceAt(d.ID, at)
				got, gotOK := known.Record.DeviceAt(d.ID, at)
				if ok != gotOK || r.OnHold(d.ID, at) != known.Record.OnHold(d.ID, at) || r.RebindPending(at) != known.Record.RebindPending(at) {
					t.Fatalf("judged differently at %v", at)
				}
				if !ok {
					continue
				}
				may++
				if !bytes.Equal(got.DeviceID, want.DeviceID) || !got.DeviceKey.Equal(want.DeviceKey) || got.ActiveFrom != want.ActiveFrom || got.Address != want.Address || got.Created != want.Created || got.V != want.V {
					t.Fatal("another certificate")
				}
			}
			if n := known.bytes(); n > 8<<10 {
				t.Errorf("a device takes %d bytes", n)
			}
		}
	}
	if may != 4*3+2*3+4 {
		t.Fatalf("devices could act at %d times", may)
	}
}

// The hook goes with a writer connection that database/sql replaces.
func TestKnownDevicesHookOfEveryWriterConnection(t *testing.T) {
	s, _, _ := openTest(t)
	addKnown(t, s, "anna@a.test", dev1)
	remember(s, "anna@a.test", dev1)
	s.db.SetMaxIdleConns(0) // closes the connection
	s.db.SetMaxIdleConns(1)
	if _, err := s.execW(context.Background(), `DELETE FROM devices WHERE device_id = ?`, dev1); err != nil {
		t.Fatal(err)
	}
	if isKnown(s, dev1) {
		t.Fatal("the new connection does not report changes")
	}
}
