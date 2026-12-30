// Package store keeps the post office state in SQLite.
//
// The post office stores only what the protocol allows (PROTOCOL.md, section
// 14): address records, public prekeys, envelopes until pickup or expiry,
// hashes of issued names and of blocked senders. Nothing here is a letter in
// plain text.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	_ "modernc.org/sqlite"
)

// Item kinds held for devices.
const (
	KindEnvelope = "envelope"
	KindReturn   = "return"
)

// Errors.
var (
	ErrNotFound  = errors.New("store: not found")
	ErrCacheFull = errors.New("store: cache full")
	ErrNameTaken = errors.New("store: name was issued before")
	ErrConflict  = errors.New("store: version conflict")
	// ErrDeviceInUse means a device id of a new record stands for a device
	// of another address.
	ErrDeviceInUse = errors.New("store: device id of another address")
	// ErrTooLarge means an item can never fit: it is larger than the
	// whole cache or than the share its sender may hold.
	ErrTooLarge = errors.New("store: item larger than the cache allows")
	// ErrAreaBroken means a write to the cache area or to the log of the
	// database could not be made durable; the post office must restart
	// before it stores envelopes, and in the second case anything.
	ErrAreaBroken = errors.New("store: cannot store safely, restart required")
)

// Store is the SQLite-backed state of a post office.
//
// All writes go through one connection, so writers never wait on SQLite
// locks; reads use a pool of read-only connections that WAL lets run next
// to the writer. Hot queries are prepared once per pool (queries.go).
type Store struct {
	db   *sql.DB  // the single writer connection
	rdb  *sql.DB  // read-only pool
	lock *os.File // held for the life of the store; see Open
	ws   writerStmts
	rs   readerStmts
	opt  Options
	now  func() time.Time

	wmu      writerLock // serialises writer transactions; guards the fields below
	area     *area
	target   int64 // configured area size
	size     int64 // area file size; above target while a shrink drains
	lastSeq  int64
	limbo    []limboEntry
	passed   map[string]int64   // per device, the letters before which seq have no notice (ackedPast)
	writing  map[int64]struct{} // reservations whose bodies this process is writing
	testHook func(stage string) bool

	walTruncated time.Time // last time the write-ahead log was emptied

	guard          readGuard
	hashKey        []byte       // key of the keyed names (keys.go); set at open
	repaired       atomic.Int64 // rows written around the store, repaired or removed
	repeatsEvicted atomic.Int64 // repeat tags pushed out over their bound (repeats.go)
	repeatCap      int64        // bound of the repeat tags in tests; 0: from the cache size
	liveCap        int64        // bound of the live parties in tests; 0: from the cache size

	refs      atomic.Int64 // the last ref handed out (newRef)
	persisted atomic.Int64 // persist number of the last commit that persisted reservations
	res       reservations // uploads in memory (reserve.go)
	lat       latency      // writer times of the last hour (latency.go)
	backgroundState

	kt    ktState       // key transparency, kt.go
	known *knownDevices // devices in memory, known.go
	wal   *walSync      // the flush commits share, flush.go
}

// Options configures a store.
type Options struct {
	AreaPath  string           // file of the envelope cache area; default cache.area next to the database
	AreaBytes int64            // size of the area, at least MinAreaBytes; default MinAreaBytes
	ReadConns int              // read pool size; default 2 per CPU, at least 4
	Now       func() time.Time // clock of the charges, the hourly credit and Retry-After
	// KeyPath is the file of the key that names what the store must
	// recognise again without keeping it (keys.go); default hash.key next
	// to the database. Backups should leave it out.
	KeyPath string
	// NoFullFsync, on macOS only, lets commits stop at the drive's cache
	// instead of forcing them to the disk (F_FULLFSYNC). It is much
	// faster, and a power loss may lose envelopes that were acknowledged:
	// for tests and development, never for a post office in use. Linux
	// always flushes to the disk.
	NoFullFsync bool
	// ChunkDelay, for tests only, makes every chunk read from the area
	// take at least this long, as on a slow machine.
	ChunkDelay time.Duration
}

func init() { register("0001_initial", schemaInitial) }

const schemaInitial = `
CREATE TABLE IF NOT EXISTS addresses (
	address  TEXT PRIMARY KEY,
	version  INTEGER NOT NULL,
	record   BLOB NOT NULL,
	created  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS record_history (
	address  TEXT NOT NULL,
	version  INTEGER NOT NULL,
	record   BLOB NOT NULL,
	stored   INTEGER NOT NULL,
	PRIMARY KEY (address, version)
);
CREATE TABLE IF NOT EXISTS issued_names (
	hash BLOB PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS devices (
	device_id BLOB PRIMARY KEY,
	address   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS devices_address ON devices(address);
CREATE TABLE IF NOT EXISTS prekeys (
	device_id BLOB NOT NULL,
	prekey_id INTEGER NOT NULL,
	kind      TEXT NOT NULL,
	expires   INTEGER NOT NULL,
	data      BLOB NOT NULL,
	PRIMARY KEY (device_id, prekey_id)
);
CREATE TABLE IF NOT EXISTS items (
	kind      TEXT NOT NULL,
	id        BLOB NOT NULL,
	address   TEXT NOT NULL,
	sender    TEXT NOT NULL,
	size      INTEGER NOT NULL,
	expires   INTEGER NOT NULL,
	acked_any INTEGER NOT NULL DEFAULT 0,
	data      BLOB NOT NULL,
	PRIMARY KEY (kind, id)
);
CREATE INDEX IF NOT EXISTS items_expires ON items(expires);
CREATE INDEX IF NOT EXISTS items_sender ON items(sender);
CREATE TABLE IF NOT EXISTS item_pending (
	kind      TEXT NOT NULL,
	id        BLOB NOT NULL,
	device_id BLOB NOT NULL,
	PRIMARY KEY (kind, id, device_id)
);
CREATE INDEX IF NOT EXISTS item_pending_device ON item_pending(device_id);
CREATE TABLE IF NOT EXISTS blocks (
	address     TEXT NOT NULL,
	sender_hash BLOB NOT NULL,
	PRIMARY KEY (address, sender_hash)
);
CREATE TABLE IF NOT EXISTS domain_keys (
	domain      TEXT PRIMARY KEY,
	fingerprint BLOB NOT NULL,
	first_seen  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox_returns (
	envelope_id BLOB NOT NULL,
	sender      TEXT NOT NULL,
	reason      TEXT NOT NULL,
	attempts    INTEGER NOT NULL DEFAULT 0,
	next_try    INTEGER NOT NULL,
	expires     INTEGER NOT NULL,
	PRIMARY KEY (envelope_id)
);
CREATE TABLE IF NOT EXISTS push_handles (
	device_id BLOB PRIMARY KEY,
	handle    BLOB NOT NULL
);
`

// Open opens or creates the database at path and the envelope cache area,
// reconciling them after an unclean stop. Without options the area is the
// smallest allowed, next to the database.
func Open(path string, opts ...Options) (*Store, error) {
	var opt Options
	if len(opts) > 0 {
		opt = opts[0]
	}
	if opt.AreaBytes == 0 {
		opt.AreaBytes = MinAreaBytes
	}
	if opt.AreaPath == "" {
		opt.AreaPath = filepath.Join(filepath.Dir(path), "cache.area")
	}
	if opt.KeyPath == "" {
		opt.KeyPath = filepath.Join(filepath.Dir(path), HashKeyFile)
	}
	if opt.ReadConns <= 0 {
		opt.ReadConns = max(4, 2*runtime.GOMAXPROCS(0))
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	ctx := context.Background()
	// Lock the database first, then the area: a second post office on the
	// same data stops here, before it touches either, even when it was
	// given another area file.
	lock, err := lockDatabase(path)
	if err != nil {
		return nil, err
	}
	a, err := openArea(opt.AreaPath)
	if err != nil {
		lock.Close()
		return nil, err
	}
	a.chunkDelay = opt.ChunkDelay
	// Durable commits (an accepted envelope survives power loss), deleted
	// rows overwritten, the WAL kept small.
	known, wal := newKnownDevices(), newWALSync(path, opt.NoFullFsync)
	db := sql.OpenDB(newWriterConnector("file:"+path+"?_txlock=immediate"+
		"&_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)"+
		"&_pragma=synchronous(FULL)&_pragma=secure_delete(1)&_pragma=journal_size_limit(67108864)"+
		fullFsyncPragmas(opt.NoFullFsync), known.rowChanged, wal.rowChanged))
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	err = incrementalVacuum(ctx, db)
	if err == nil {
		err = migrate(ctx, db)
	}
	if err != nil {
		db.Close()
		a.close()
		lock.Close()
		return nil, err
	}
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		os.Chmod(f, 0o600) // best effort; the data directory is 0700 as well
	}
	rdb, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=query_only(1)")
	if err != nil {
		db.Close()
		a.close()
		lock.Close()
		return nil, err
	}
	rdb.SetMaxOpenConns(opt.ReadConns)
	rdb.SetMaxIdleConns(opt.ReadConns)
	s := &Store{db: db, rdb: rdb, lock: lock, opt: opt, now: opt.Now, area: a, known: known, wal: wal, passed: map[string]int64{}}
	s.res.init()
	s.pins = map[string]pendingPin{}
	s.seenDays = map[string]int64{}
	s.lost = map[int64]struct{}{}
	s.initJobs()
	if err := prepareAll(ctx, db, s.ws.defs()); err != nil {
		s.closeDB()
		return nil, err
	}
	if err := prepareAll(ctx, rdb, s.rs.defs()); err != nil {
		s.closeDB()
		return nil, err
	}
	if err := s.openCache(ctx); err != nil {
		s.closeDB()
		return nil, err
	}
	known.ended() // of what the migrations changed
	return s, nil
}

func (s *Store) closeDB() {
	closeAll(s.ws.defs())
	closeAll(s.rs.defs())
	s.rdb.Close()
	s.db.Close()
	s.wal.close()
	if s.area != nil {
		s.area.close()
	}
	s.lock.Close()
}

// Close waits for running writes and background jobs, writes what they
// left pending, checkpoints the database and closes it.
func (s *Store) Close() error {
	s.stopJobs()
	ctx := context.Background()
	perr := s.flushPins(ctx)
	lerr := s.flushLost(ctx)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.wal.settled(); err != nil {
		// Closing the database would copy the log into it, and the log
		// may not read back as it was written. The next start checks it
		// first. The process ends now, and closes the files.
		return errors.Join(perr, lerr, err, s.area.close(), s.lock.Close())
	}
	_, cerr := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	s.wal.close()
	closeAll(s.ws.defs())
	closeAll(s.rs.defs())
	return errors.Join(perr, lerr, cerr, s.rdb.Close(), s.db.Close(), s.area.close(), s.lock.Close())
}

// lockDatabase takes an exclusive lock on a file next to the database for
// the life of the process.
func lockDatabase(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("store: %s is in use by another post office: %w", path, err)
	}
	return f, nil
}

// incrementalVacuum makes the database give pages that tables no longer
// use back to the file system a few at a time (Vacuum), so that tables
// that grow and shrink with traffic, like the repeat tags, do not keep
// the file at its largest. A new database is set up so before its first
// table; an older one is converted once, with a full VACUUM.
func incrementalVacuum(ctx context.Context, db *sql.DB) error {
	var mode int
	if err := db.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode); err != nil {
		return fmt.Errorf("store: auto_vacuum: %w", err)
	}
	const incremental = 2
	if mode == incremental {
		return nil
	}
	if _, err := db.ExecContext(ctx, `PRAGMA auto_vacuum = INCREMENTAL`); err != nil {
		return fmt.Errorf("store: auto_vacuum: %w", err)
	}
	if _, err := db.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("store: vacuum: %w", err)
	}
	return nil
}

// vacuumPages is how many free pages one Vacuum gives back at most.
const vacuumPages = 2048

// Vacuum gives back to the file system at most vacuumPages pages that no
// table uses. It runs with the periodic sweep, between writer
// transactions.
func (s *Store) Vacuum(ctx context.Context) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.begin(ctx, false); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, vacuumPages))
	return err
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.wtx(ctx, func(w *wtx) error { return fn(w.tx) })
}

// execW runs one statement in a writer transaction of its own.
func (s *Store) execW(ctx context.Context, query string, args ...any) (sql.Result, error) {
	var res sql.Result
	err := s.wtx(ctx, func(w *wtx) error {
		var err error
		res, err = w.tx.ExecContext(ctx, query, args...)
		return err
	})
	return res, err
}

// ----- Addresses -----

// Record returns the current encoded address record and its version; for an
// address its person left, the last one (see Address).
func (s *Store) Record(ctx context.Context, address string) ([]byte, uint64, error) {
	r, err := s.Address(ctx, address)
	return r.Record, r.Version, err
}

// CreateAddress registers a new address with its first record and device.
// It fails with ErrNameTaken if the name was ever issued.
func (s *Store) CreateAddress(ctx context.Context, address string, nameHash, record []byte, deviceID []byte, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO issued_names(hash) VALUES (?)`, nameHash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNameTaken
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO addresses(address, version, record, created) VALUES (?, 1, ?, ?)`, address, record, now.Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO record_history(address, version, record, stored) VALUES (?, 1, ?, ?)`, address, record, now.Unix()); err != nil {
			return err
		}
		if err := s.ktRecordAdded(ctx, tx, address, 1, record, RecordChanged, now); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO devices(device_id, address) VALUES (?, ?)`, deviceID, address)
		return err
	})
}

// AddIssuedNames marks names as given out, each by the hashes of its
// address and of its skeleton, and returns how many were not yet.
func (s *Store) AddIssuedNames(ctx context.Context, names [][2][]byte) (int64, error) {
	var added int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		added = 0
		for _, n := range names {
			res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO issued_names(hash) VALUES (?)`, n[0])
			if err != nil {
				return err
			}
			if a, _ := res.RowsAffected(); a > 0 {
				added++
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO reg_skeletons(hash) VALUES (?)`, n[1]); err != nil {
				return err
			}
		}
		return nil
	})
	return added, err
}

// NameIssued reports whether a name hash was ever issued.
func (s *Store) NameIssued(ctx context.Context, nameHash []byte) (bool, error) {
	var x int
	err := s.rdb.QueryRowContext(ctx, `SELECT 1 FROM issued_names WHERE hash = ?`, nameHash).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// UpdateRecord replaces the record of an address if the stored version is
// prevVersion. devices is the full list of device ids in the new record;
// removed devices lose their prekeys and pending items. A device id that
// belongs to another address gives ErrDeviceInUse.
func (s *Store) UpdateRecord(ctx context.Context, address string, prevVersion, newVersion uint64, record []byte, devices [][]byte, now time.Time) error {
	return s.UpdateRecordTelling(ctx, address, prevVersion, newVersion, record, devices, DeviceNews{}, now)
}

// DeviceNews is what an update of a record does, and tells the devices of
// the address about others (PROTOCOL.md, section 6.5).
type DeviceNews struct {
	Change RecordChange
	// Added are the alerts of devices added that wait their 24 hours,
	// each under the id of the added device, for the devices that were
	// active before.
	Added []Alert
	// Settled are devices that another one confirmed or revoked: the
	// alerts that tell of them have served their purpose, and go.
	Settled [][]byte
}

// UpdateRecordTelling is UpdateRecord with what it tells the devices, in
// the same transaction.
func (s *Store) UpdateRecordTelling(ctx context.Context, address string, prevVersion, newVersion uint64, record []byte, devices [][]byte, news DeviceNews, now time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		tx := w.tx
		res, err := tx.ExecContext(ctx, `UPDATE addresses SET version = ?, record = ? WHERE address = ? AND version = ? AND left_at = 0`, newVersion, record, address, prevVersion)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO record_history(address, version, record, stored) VALUES (?, ?, ?, ?)`, address, newVersion, record, now.Unix()); err != nil {
			return err
		}
		if err := s.ktRecordAdded(ctx, tx, address, newVersion, record, news.Change, now); err != nil {
			return err
		}
		keep := map[string]bool{}
		for _, d := range devices {
			keep[string(d)] = true
			if err := registerDevice(ctx, tx, d, address); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT device_id FROM devices WHERE address = ?`, address)
		if err != nil {
			return err
		}
		var gone [][]byte
		for rows.Next() {
			var id []byte
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			if !keep[string(id)] {
				gone = append(gone, id)
			}
		}
		rows.Close()
		for _, id := range gone {
			for _, q := range []string{
				`DELETE FROM devices WHERE device_id = ?`,
				`DELETE FROM prekeys WHERE device_id = ?`,
				`DELETE FROM push_handles WHERE device_id = ?`,
			} {
				if _, err := tx.ExecContext(ctx, q, id); err != nil {
					return err
				}
			}
			if err := w.dropDevice(id); err != nil {
				return err
			}
		}
		for _, id := range news.Settled {
			if err := w.dropItem(KindDevice, address, id); err != nil {
				return err
			}
		}
		for _, a := range news.Added {
			it := a.Item
			it.Kind, it.Address, it.Sender, it.Size, it.Warns = KindDevice, address, "", int64(len(it.Data)), true
			if err := w.putAlert(it, a.Devices); err != nil {
				return err
			}
		}
		return nil
	})
}

// registerDevice registers a device id for an address. An id that stands for a
// device of another address gives ErrDeviceInUse.
func registerDevice(ctx context.Context, tx *sql.Tx, id []byte, address string) error {
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO devices(device_id, address) VALUES (?, ?)`, id, address); err != nil {
		return err
	}
	var owner string
	if err := tx.QueryRowContext(ctx, `SELECT address FROM devices WHERE device_id = ?`, id).Scan(&owner); err != nil {
		return err
	}
	if owner != address {
		return ErrDeviceInUse
	}
	return nil
}

// DeviceAddress returns the address a device belongs to.
func (s *Store) DeviceAddress(ctx context.Context, deviceID []byte) (string, error) {
	var a string
	err := s.rs.deviceAddress.QueryRowContext(ctx, deviceID).Scan(&a)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return a, err
}

// RecordVersion returns the version of the current record of the address a
// device belongs to.
func (s *Store) RecordVersion(ctx context.Context, deviceID []byte) (uint64, error) {
	var v uint64
	err := s.rdb.QueryRowContext(ctx, `SELECT a.version FROM devices d JOIN addresses a ON a.address = d.address WHERE d.device_id = ?`, deviceID).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return v, err
}

// PruneHistory deletes record versions superseded before the cutoff, at
// most a batch per call; the current version has no successor and stays.
func (s *Store) PruneHistory(ctx context.Context, cutoff time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM record_history WHERE rowid IN
			(SELECT rowid FROM record_history WHERE superseded < ? LIMIT 5000)`, cutoff.Unix())
		return err
	})
}

// ----- Prekeys -----

// Prekey is a stored public prekey.
type Prekey struct {
	DeviceID []byte
	PrekeyID uint64
	Kind     string
	Expires  int64
	Data     []byte
}

// AddPrekeys stores prekeys, all or none: an id below the device's
// next_prekey_id or a one-time stock over maxOneTime refuses the whole
// request (prekeys.go). When a new last-resort prekey arrives, older ones
// beyond the newest two are removed.
func (s *Store) AddPrekeys(ctx context.Context, keys []Prekey, maxOneTime int) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return addPrekeysTx(ctx, tx, keys, maxOneTime) })
}

// addPrekeysTx admits prekeys against their devices' watermarks and stock
// limits (admitPrekeysTx) and stores them, all or none.
func addPrekeysTx(ctx context.Context, tx *sql.Tx, keys []Prekey, maxOneTime int) error {
	if err := admitPrekeysTx(ctx, tx, keys, maxOneTime); err != nil {
		return err
	}
	return insertPrekeysTx(ctx, tx, keys)
}

// ClaimPrekey hands out one prekey of a device: a one-time prekey, which is
// deleted at once, or the newest unexpired last-resort prekey.
func (s *Store) ClaimPrekey(ctx context.Context, deviceID []byte, now time.Time) ([]byte, error) {
	var data []byte
	err := s.sharedTx(ctx, func(w *wtx) error {
		tx := w.tx
		var id uint64
		err := tx.QueryRowContext(ctx, `SELECT prekey_id, data FROM prekeys WHERE device_id = ? AND kind = 'one-time' ORDER BY prekey_id LIMIT 1`, deviceID).Scan(&id, &data)
		if err == nil {
			_, err = tx.ExecContext(ctx, `DELETE FROM prekeys WHERE device_id = ? AND prekey_id = ?`, deviceID, id)
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT data FROM prekeys WHERE device_id = ? AND kind = 'last-resort' AND expires > ? ORDER BY prekey_id DESC LIMIT 1`, deviceID, now.Unix()).Scan(&data)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return data, err
}

// OneTimeCount returns the number of one-time prekeys left for a device.
func (s *Store) OneTimeCount(ctx context.Context, deviceID []byte) (int, error) {
	var n int
	err := s.rs.oneTimeCount.QueryRowContext(ctx, deviceID).Scan(&n)
	return n, err
}

// ----- Blocks -----

// MaxBlocks is the most senders a person blocks: ten new ones a day for
// almost three years. A block takes about 130 bytes, so a full list takes
// 1.3 MB.
const MaxBlocks = 10_000

// ErrBlocksFull means a person blocks MaxBlocks senders already.
var ErrBlocksFull = errors.New("store: the person blocks as many senders as one may")

// Block adds a sender hash to the block list of a person (PersonOf). One
// that comes while the person's address is being deleted is dropped: it
// would be left behind. One that is there already is never refused: every
// device of the person sends the same block.
func (s *Store) Block(ctx context.Context, person string, senderHash []byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if known, err := knownTx(ctx, tx, person); err != nil || !known {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO blocks(address, sender_hash) VALUES (?, ?)`, person, senderHash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		var blocks int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM blocks WHERE address = ?`, person).Scan(&blocks); err != nil {
			return err
		}
		if blocks > MaxBlocks {
			return ErrBlocksFull
		}
		return nil
	})
}

// Unblock removes the hashes of a sender's addresses from the block list
// of a person.
func (s *Store) Unblock(ctx context.Context, person string, senderHashes ...[]byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, h := range senderHashes {
			if _, err := tx.ExecContext(ctx, `DELETE FROM blocks WHERE address = ? AND sender_hash = ?`, person, h); err != nil {
				return err
			}
		}
		return nil
	})
}

// IsBlocked reports whether a person blocked the sender, under any of the
// sender's addresses. It looks for all of them whatever it finds, so the
// time it takes depends on the sender alone.
func (s *Store) IsBlocked(ctx context.Context, person string, senderHashes ...[]byte) (bool, error) {
	blocked := false
	for _, h := range senderHashes {
		var x int
		err := s.rs.isBlocked.QueryRowContext(ctx, person, h).Scan(&x)
		if err == nil {
			blocked = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	return blocked, nil
}

// ----- Federation -----

// OutboundReturn is a return notice waiting in the outbox. It does not
// name the envelope's recipient: the notice carries only the envelope id
// and the reason (PROTOCOL.md, sections 8.4 and 14).
type OutboundReturn struct {
	EnvelopeID []byte
	Sender     string // who gets the return
	Domain     string // the sender's domain: the queue the return is in
	Reason     string
	Attempts   int
	ref        int64 // the row in the outbox
}

// ReturnKeep is how long a return waits in the outbox for delivery, from
// the expiry of its envelope.
const ReturnKeep = dearpost.ReturnTTL

// returnUntil is when the outbox gives up a return, made at now for an
// envelope that expires at expires. A sender's device relies on it: it
// deletes its copy of the letter after dearpost.SentCopyKeep.
func returnUntil(expires int64, now time.Time) int64 {
	return max(expires+int64(ReturnKeep/time.Second), now.Add(dearpost.ReturnLeastTTL).Unix())
}

// The outbox is one queue per sender domain: outbox_domains says when each
// queue is due, so a post office that is slow or down holds up only its
// own returns. A queue that failed is put off as a whole (DeferDomain); a
// worker that ends its turn settles the queue (SettleDomain).

// QueueReturn queues a return notice for a sender. ExpireBatch queues the
// returns of the envelopes it removes itself.
func (s *Store) QueueReturn(ctx context.Context, r OutboundReturn, now time.Time, keep time.Duration) error {
	return s.wtx(ctx, func(w *wtx) error {
		domain := r.Domain
		if domain == "" {
			domain = domainOf(r.Sender)
		}
		_, err := w.exec(s.ws.outboxInsert, r.EnvelopeID, r.Sender, domain, r.Reason, now.Unix(), now.Add(keep).Unix())
		if err != nil {
			return err
		}
		return w.queueDomain(domain, now)
	})
}

// queueDomain makes a sender domain's queue due by now, unless it is put
// off after failures.
func (w *wtx) queueDomain(domain string, now time.Time) error {
	_, err := w.exec(w.s.ws.outboxDomainQueue, domain, now.Unix())
	return err
}

// ReturnDomains returns at most limit sender domains whose queues are due,
// longest due first, leaving out those in skip.
func (s *Store) ReturnDomains(ctx context.Context, now time.Time, limit int, skip map[string]bool) ([]string, error) {
	rows, err := s.rs.outboxDomainsDue.QueryContext(ctx, now.Unix(), limit+len(skip))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() && len(out) < limit {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		if !skip[d] {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// DueReturnsFor returns at most limit due returns of one sender domain,
// longest due first.
func (s *Store) DueReturnsFor(ctx context.Context, domain string, now time.Time, limit int) ([]OutboundReturn, error) {
	return s.scanReturns(s.rs.outboxDueOfDomain.QueryContext(ctx, domain, now.Unix(), limit))
}

// DueReturns returns at most limit due returns of any domain, longest due
// first, for tests and tools; the office works queue by queue.
func (s *Store) DueReturns(ctx context.Context, now time.Time, limit int) ([]OutboundReturn, error) {
	return s.scanReturns(s.rdb.QueryContext(ctx, `SELECT ref, envelope_id, sender, domain, reason, attempts FROM outbox_returns
		WHERE next_try <= ? AND expires > ? ORDER BY next_try LIMIT ?`, now.Unix(), now.Unix(), limit))
}

func (s *Store) scanReturns(rows *sql.Rows, err error) ([]OutboundReturn, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboundReturn
	for rows.Next() {
		var r OutboundReturn
		if err := rows.Scan(&r.ref, &r.EnvelopeID, &r.Sender, &r.Domain, &r.Reason, &r.Attempts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ExpireReturns drops at most limit returns kept for ReturnKeep without
// being delivered and returns how many it dropped.
func (s *Store) ExpireReturns(ctx context.Context, now time.Time, limit int) (int64, error) {
	var n int64
	err := s.wtx(ctx, func(w *wtx) error {
		res, err := w.exec(s.ws.outboxExpire, now.Unix(), limit)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}

// OutboxStats describes the outbox, for metrics.
type OutboxStats struct {
	Queued int64         // returns waiting
	Oldest time.Duration // how long ago the envelope of the oldest expired
}

// OutboxStats returns figures of the outbox. It counts the whole outbox,
// so it is for metrics, not for hot paths.
func (s *Store) OutboxStats(ctx context.Context, now time.Time) (OutboxStats, error) {
	var st OutboxStats
	var minExp sql.NullInt64
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*), MIN(expires) FROM outbox_returns`).Scan(&st.Queued, &minExp); err != nil {
		return st, err
	}
	if minExp.Valid {
		st.Oldest = max(0, now.Sub(time.Unix(minExp.Int64, 0).Add(-ReturnKeep)))
	}
	return st, nil
}

// ReturnSent removes a delivered (or definitely refused) return.
func (s *Store) ReturnSent(ctx context.Context, r OutboundReturn) error {
	return s.wtx(ctx, func(w *wtx) error {
		_, err := w.exec(s.ws.outboxDelete, r.ref)
		return err
	})
}

// ReturnLater schedules the next attempt at a return: its attempt count,
// its reason if set, and when.
func (s *Store) ReturnLater(ctx context.Context, r OutboundReturn, next time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		_, err := w.tx.ExecContext(w.ctx, `UPDATE outbox_returns SET attempts = ?, reason = COALESCE(NULLIF(?, ''), reason), next_try = ? WHERE ref = ?`,
			r.Attempts, r.Reason, next.Unix(), r.ref)
		return err
	})
}

// DeferDomain puts off a sender domain's whole queue until the given time,
// after its post office did not answer or asked to wait. It returns how
// often in a row the queue was put off.
func (s *Store) DeferDomain(ctx context.Context, domain string, until time.Time) (int, error) {
	var failures int
	err := s.wtx(ctx, func(w *wtx) error {
		return w.tx.QueryRowContext(w.ctx, `INSERT INTO outbox_domains(domain, next_try, failures) VALUES (?, ?, 1)
			ON CONFLICT(domain) DO UPDATE SET next_try = excluded.next_try, failures = failures + 1
			RETURNING failures`, domain, until.Unix()).Scan(&failures)
	})
	return failures, err
}

// DomainFailures returns how often in a row a sender domain's queue was put
// off.
func (s *Store) DomainFailures(ctx context.Context, domain string) (int, error) {
	var n int
	err := s.rdb.QueryRowContext(ctx, `SELECT failures FROM outbox_domains WHERE domain = ?`, domain).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

// SettleDomain ends a worker's turn on a sender domain whose post office
// answered: the queue is due again when its next return is, and not
// before now, so queues that waited longer come first; a queue with no
// return left is removed.
func (s *Store) SettleDomain(ctx context.Context, domain string, now time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		var next sql.NullInt64
		if err := w.row(s.ws.outboxNextOfDomain, domain).Scan(&next); err != nil {
			return err
		}
		if !next.Valid {
			_, err := w.tx.ExecContext(w.ctx, `DELETE FROM outbox_domains WHERE domain = ?`, domain)
			return err
		}
		_, err := w.tx.ExecContext(w.ctx, `INSERT INTO outbox_domains(domain, next_try, failures) VALUES (?, ?, 0)
			ON CONFLICT(domain) DO UPDATE SET next_try = excluded.next_try, failures = 0`, domain, max(next.Int64, now.Unix()))
		return err
	})
}

// DeliverReturn gives a queued return to the devices of a sender on this
// post office: it stores the return notice and takes the return out of
// the outbox in one transaction. Such returns have no cap: each follows an
// envelope that just left. With none of the devices left, the return is
// only taken out of the outbox.
func (s *Store) DeliverReturn(ctx context.Context, r OutboundReturn, it Item, devices [][]byte) error {
	return s.wtx(ctx, func(w *wtx) error {
		if len(devices) > 0 {
			err := w.putInline(it, devices, InlineQuota{})
			if err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		_, err := w.exec(s.ws.outboxDelete, r.ref)
		return err
	})
}
