package pushgw

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/DearPost/protocol/go/dearpost"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// StoredOffice is a known post office key as saved.
type StoredOffice struct {
	Domain     string
	Key        []byte // CBOR of the domain key; nil in SaveOffices: the keys did not change
	ValidUntil int64  // Unix time
	Fetched    int64
	LastUsed   int64
	Since      int64           // when Key became the current key
	Past       []StoredPastKey // keys it had before, still accepted
	// FirstSeen: when the post office became known; 0 if it was known
	// before this was kept, which counts as long ago.
	FirstSeen int64
	KeyUsed   int64   // the last request that verified with Key; 0: LastUsed
	Changes   []int64 // its changes of key within a week, Unix times
	// Pushes of its registrable domain that a push service accepted:
	// devices and days counted (up to what makes it established), and the
	// last day counted, in days since 1970. Counts only, never devices.
	ProofDevices, ProofDays, ProofDay int64
	// ProofOfName: the counts are the post office's own name's when it is
	// under a private suffix, as saved since such names are counted
	// apart. Rows saved before carry the counts of the whole suffix, which
	// such a name does not inherit: it starts unproven.
	ProofOfName bool
}

// StoredPastKey is a key a post office had before.
type StoredPastKey struct {
	Key   []byte `cbor:"key"` // CBOR of the domain key
	Since int64  `cbor:"since"`
	Ended int64  `cbor:"ended"` // when it stopped being the current key
	Until int64  `cbor:"until"` // accepted until
	Used  int64  `cbor:"used"`  // the last request that verified with it; 0: long ago
}

// OfficeStore keeps the keys of known post offices across restarts, so a
// restarted gateway needs no lookups for the post offices it served.
type OfficeStore interface {
	LoadOffices() ([]StoredOffice, error)
	SaveOffices(put []StoredOffice, remove []string) error
}

// OfficeDB is an OfficeStore in an SQLite file. The keys are public; the
// file holds no secrets and no device data. One gateway process uses it at
// a time: each would overwrite and delete what the other saved.
type OfficeDB struct {
	db     *sql.DB
	unlock func()
}

// ErrOfficeDBInUse: another gateway process has the store open.
var ErrOfficeDBInUse = errors.New("pushgw: the store of known post offices is in use by another gateway process")

// ErrOfficeDBCorrupt: the file is not an SQLite database, or it fails its
// integrity check. Only then may it be set aside and a new one started.
var ErrOfficeDBCorrupt = errors.New("pushgw: the store of known post offices is damaged")

var errLocked = errors.New("pushgw: locked")

// OpenOfficeDB opens or creates the store at path. It holds a lock on
// path.lock while open, and fails with ErrOfficeDBInUse if another process
// holds it.
func OpenOfficeDB(path string) (*OfficeDB, error) {
	unlock, err := lockFile(path+".lock", true)
	if errors.Is(err, errLocked) {
		return nil, fmt.Errorf("%w: %s; give each gateway process its own -data directory", ErrOfficeDBInUse, path)
	}
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		unlock()
		return nil, err
	}
	db.SetMaxOpenConns(1)
	err = checkOfficeDB(db)
	if err == nil {
		err = migrateOfficeDB(db)
	}
	if err != nil {
		db.Close()
		unlock()
		return nil, fmt.Errorf("pushgw: office store %s: %w", path, corruption(err))
	}
	return &OfficeDB{db: db, unlock: unlock}, nil
}

// checkOfficeDB runs SQLite's integrity check.
func checkOfficeDB(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA integrity_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			return err
		}
		if result != "ok" {
			return fmt.Errorf("%w: %s", ErrOfficeDBCorrupt, result)
		}
	}
	return rows.Err()
}

// corruption marks the SQLite errors that mean a damaged file as
// ErrOfficeDBCorrupt. Other errors, such as a missing permission or a
// database locked by another program, are left as they are.
func corruption(err error) error {
	var se *sqlite.Error
	if errors.As(err, &se) {
		switch se.Code() & 0xff {
		case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
			return fmt.Errorf("%w: %v", ErrOfficeDBCorrupt, err)
		}
	}
	return err
}

// officeColumns are the columns added after the first version, with their
// definitions; a store made by an earlier version gets them on open.
var officeColumns = [][2]string{
	{"since", "INTEGER NOT NULL DEFAULT 0"},
	{"past", "BLOB"},
	{"first_seen", "INTEGER NOT NULL DEFAULT 0"},
	{"key_used", "INTEGER NOT NULL DEFAULT 0"},
	{"changes", "BLOB"},
	{"proof_devices", "INTEGER NOT NULL DEFAULT 0"},
	{"proof_days", "INTEGER NOT NULL DEFAULT 0"},
	{"proof_day", "INTEGER NOT NULL DEFAULT 0"},
	{"proof_of_name", "INTEGER NOT NULL DEFAULT 0"},
}

// migrateOfficeDB creates the table, or adds the columns that a store made
// by an earlier version lacks.
func migrateOfficeDB(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS offices (
		domain      TEXT PRIMARY KEY,
		key         BLOB NOT NULL,
		valid_until INTEGER NOT NULL,
		fetched     INTEGER NOT NULL,
		last_used   INTEGER NOT NULL
	) WITHOUT ROWID`); err != nil {
		return err
	}
	for _, col := range officeColumns {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info('offices') WHERE name = ?`, col[0]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.Exec(`ALTER TABLE offices ADD COLUMN ` + col[0] + ` ` + col[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// LoadOffices returns every saved key.
func (s *OfficeDB) LoadOffices() ([]StoredOffice, error) {
	rows, err := s.db.Query(`SELECT domain, key, valid_until, fetched, last_used, since, past, first_seen, key_used, changes, proof_devices, proof_days, proof_day, proof_of_name FROM offices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredOffice
	for rows.Next() {
		var o StoredOffice
		var past, changes []byte
		if err := rows.Scan(&o.Domain, &o.Key, &o.ValidUntil, &o.Fetched, &o.LastUsed, &o.Since, &past, &o.FirstSeen, &o.KeyUsed, &changes, &o.ProofDevices, &o.ProofDays, &o.ProofDay, &o.ProofOfName); err != nil {
			return nil, err
		}
		if past != nil && dearpost.Unmarshal(past, &o.Past) != nil {
			o.Past = nil // the current key is what matters; past keys only widen it
		}
		if changes != nil && dearpost.Unmarshal(changes, &o.Changes) != nil {
			o.Changes = nil
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// SaveOffices deletes and then writes keys, in one transaction, so a domain
// in both lists is kept.
func (s *OfficeDB) SaveOffices(put []StoredOffice, remove []string) (err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, tx.Rollback())
		}
	}()
	for _, d := range remove {
		if _, err = tx.Exec(`DELETE FROM offices WHERE domain = ?`, d); err != nil {
			return err
		}
	}
	for _, o := range put {
		if o.Key == nil {
			if _, err = tx.Exec(`UPDATE offices SET valid_until = ?, fetched = ?, last_used = ?, key_used = ?,
				proof_devices = ?, proof_days = ?, proof_day = ?, proof_of_name = ? WHERE domain = ?`,
				o.ValidUntil, o.Fetched, o.LastUsed, o.KeyUsed, o.ProofDevices, o.ProofDays, o.ProofDay, o.ProofOfName, o.Domain); err != nil {
				return err
			}
			continue
		}
		var past, changes []byte
		if len(o.Past) > 0 {
			past = dearpost.MustMarshal(o.Past)
		}
		if len(o.Changes) > 0 {
			changes = dearpost.MustMarshal(o.Changes)
		}
		if _, err = tx.Exec(`INSERT INTO offices(domain, key, valid_until, fetched, last_used, since, past, first_seen, key_used, changes,
				proof_devices, proof_days, proof_day, proof_of_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(domain) DO UPDATE SET key = excluded.key, valid_until = excluded.valid_until,
			fetched = excluded.fetched, last_used = excluded.last_used,
			since = excluded.since, past = excluded.past, first_seen = excluded.first_seen,
			key_used = excluded.key_used, changes = excluded.changes,
			proof_devices = excluded.proof_devices, proof_days = excluded.proof_days, proof_day = excluded.proof_day,
			proof_of_name = excluded.proof_of_name`,
			o.Domain, o.Key, o.ValidUntil, o.Fetched, o.LastUsed, o.Since, past, o.FirstSeen, o.KeyUsed, changes,
			o.ProofDevices, o.ProofDays, o.ProofDay, o.ProofOfName); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Close closes the store and releases its lock.
func (s *OfficeDB) Close() error {
	err := s.db.Close()
	s.unlock()
	return err
}
