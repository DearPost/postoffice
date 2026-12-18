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
	"os"
	"time"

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
)

// Store is the SQLite-backed state of a post office.
type Store struct {
	db *sql.DB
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

// Open opens or creates the database at path.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrate(context.Background(), db); err != nil {
		db.Close()
		return nil, err
	}
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		os.Chmod(f, 0o600) // best effort; the data directory is 0700 as well
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ----- Addresses -----

// Record returns the current encoded address record and its version.
func (s *Store) Record(ctx context.Context, address string) ([]byte, uint64, error) {
	var rec []byte
	var v uint64
	err := s.db.QueryRowContext(ctx, `SELECT record, version FROM addresses WHERE address = ?`, address).Scan(&rec, &v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	return rec, v, err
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
		_, err = tx.ExecContext(ctx, `INSERT INTO devices(device_id, address) VALUES (?, ?)`, deviceID, address)
		return err
	})
}

// NameIssued reports whether a name hash was ever issued.
func (s *Store) NameIssued(ctx context.Context, nameHash []byte) (bool, error) {
	var x int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM issued_names WHERE hash = ?`, nameHash).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// UpdateRecord replaces the record of an address if the stored version is
// prevVersion. devices is the full list of device ids in the new record;
// removed devices lose their prekeys and pending items.
func (s *Store) UpdateRecord(ctx context.Context, address string, prevVersion, newVersion uint64, record []byte, devices [][]byte, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE addresses SET version = ?, record = ? WHERE address = ? AND version = ?`, newVersion, record, address, prevVersion)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO record_history(address, version, record, stored) VALUES (?, ?, ?, ?)`, address, newVersion, record, now.Unix()); err != nil {
			return err
		}
		keep := map[string]bool{}
		for _, d := range devices {
			keep[string(d)] = true
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO devices(device_id, address) VALUES (?, ?)`, d, address); err != nil {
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
				`DELETE FROM item_pending WHERE device_id = ?`,
				`DELETE FROM push_handles WHERE device_id = ?`,
			} {
				if _, err := tx.ExecContext(ctx, q, id); err != nil {
					return err
				}
			}
		}
		return deleteFinishedItems(ctx, tx)
	})
}

// DeviceAddress returns the address a device belongs to.
func (s *Store) DeviceAddress(ctx context.Context, deviceID []byte) (string, error) {
	var a string
	err := s.db.QueryRowContext(ctx, `SELECT address FROM devices WHERE device_id = ?`, deviceID).Scan(&a)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return a, err
}

// PruneHistory deletes record versions older than the cutoff, keeping the
// current version.
func (s *Store) PruneHistory(ctx context.Context, cutoff time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM record_history WHERE stored < ? AND version < (SELECT version FROM addresses a WHERE a.address = record_history.address)`, cutoff.Unix())
	return err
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

// AddPrekeys stores prekeys. maxOneTime caps the one-time stock per device;
// when a new last-resort prekey arrives, older ones beyond the newest two are
// removed.
func (s *Store) AddPrekeys(ctx context.Context, keys []Prekey, maxOneTime int) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return addPrekeysTx(ctx, tx, keys, maxOneTime) })
}

func addPrekeysTx(ctx context.Context, tx *sql.Tx, keys []Prekey, maxOneTime int) error {
	for _, k := range keys {
		if k.Kind == "one-time" {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM prekeys WHERE device_id = ? AND kind = 'one-time'`, k.DeviceID).Scan(&n); err != nil {
				return err
			}
			if n >= maxOneTime {
				continue
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO prekeys(device_id, prekey_id, kind, expires, data) VALUES (?, ?, ?, ?, ?)`,
			k.DeviceID, k.PrekeyID, k.Kind, k.Expires, k.Data); err != nil {
			return err
		}
		if k.Kind == "last-resort" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM prekeys WHERE device_id = ? AND kind = 'last-resort' AND prekey_id NOT IN
				(SELECT prekey_id FROM prekeys WHERE device_id = ? AND kind = 'last-resort' ORDER BY prekey_id DESC LIMIT 2)`, k.DeviceID, k.DeviceID); err != nil {
				return err
			}
		}
	}
	return nil
}

// ClaimPrekey hands out one prekey of a device: a one-time prekey, which is
// deleted at once, or the newest unexpired last-resort prekey.
func (s *Store) ClaimPrekey(ctx context.Context, deviceID []byte, now time.Time) ([]byte, error) {
	var data []byte
	err := s.tx(ctx, func(tx *sql.Tx) error {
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
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM prekeys WHERE device_id = ? AND kind = 'one-time'`, deviceID).Scan(&n)
	return n, err
}

// ----- Items (envelopes and returns waiting for devices) -----

// Item is an envelope or a return notice waiting for devices.
type Item struct {
	Kind    string
	ID      []byte
	Address string
	Sender  string
	Size    int64
	Expires int64
	Data    []byte
}

// Quota limits what one item may take from the cache.
type Quota struct {
	Total        int64 // whole cache
	SenderShare  int64 // max bytes for one sender address
	DomainShare  int64 // max bytes for one sending domain (0 = no limit)
	SenderDomain string
}

// PutItem stores an item for the given devices, within the quota.
func (s *Store) PutItem(ctx context.Context, it Item, devices [][]byte, q Quota) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return putItemTx(ctx, tx, it, devices, q) })
}

// putItemTx is the one path that writes items, so every item is counted
// against the cache the same way.
func putItemTx(ctx context.Context, tx *sql.Tx, it Item, devices [][]byte, q Quota) error {
	var used, bySender, byDomain int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM items`).Scan(&used); err != nil {
		return err
	}
	if used+it.Size > q.Total {
		return ErrCacheFull
	}
	if q.SenderShare > 0 {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM items WHERE sender = ?`, it.Sender).Scan(&bySender); err != nil {
			return err
		}
		if bySender+it.Size > q.SenderShare {
			return ErrCacheFull
		}
	}
	if q.DomainShare > 0 && q.SenderDomain != "" {
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM items WHERE sender LIKE ?`, "%@"+q.SenderDomain).Scan(&byDomain); err != nil {
			return err
		}
		if byDomain+it.Size > q.DomainShare {
			return ErrCacheFull
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO items(kind, id, address, sender, size, expires, data) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		it.Kind, it.ID, it.Address, it.Sender, it.Size, it.Expires, it.Data); err != nil {
		return err
	}
	for _, d := range devices {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO item_pending(kind, id, device_id) VALUES (?, ?, ?)`, it.Kind, it.ID, d); err != nil {
			return err
		}
	}
	return nil
}

// PendingFor returns the items a device has not acknowledged yet.
func (s *Store) PendingFor(ctx context.Context, deviceID []byte, limit int) ([]Item, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT i.kind, i.id, i.address, i.sender, i.size, i.expires, i.data
		FROM item_pending p JOIN items i ON i.kind = p.kind AND i.id = p.id
		WHERE p.device_id = ? ORDER BY i.expires LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.Kind, &it.ID, &it.Address, &it.Sender, &it.Size, &it.Expires, &it.Data); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Ack records that a device has stored an item. The item is deleted once no
// device is waiting for it.
func (s *Store) Ack(ctx context.Context, kind string, id, deviceID []byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM item_pending WHERE kind = ? AND id = ? AND device_id = ?`, kind, id, deviceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE items SET acked_any = 1 WHERE kind = ? AND id = ?`, kind, id); err != nil {
				return err
			}
		}
		return deleteFinishedItems(ctx, tx)
	})
}

func deleteFinishedItems(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM items WHERE NOT EXISTS
		(SELECT 1 FROM item_pending p WHERE p.kind = items.kind AND p.id = items.id)`)
	return err
}

// Expired removes items past their expiry and returns the envelopes that no
// device picked up, so the caller can send returns.
func (s *Store) Expired(ctx context.Context, now time.Time) ([]Item, error) {
	var unpicked []Item
	err := s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT kind, id, address, sender, acked_any FROM items WHERE expires <= ?`, now.Unix())
		if err != nil {
			return err
		}
		type key struct {
			kind string
			id   []byte
		}
		var all []key
		for rows.Next() {
			var it Item
			var acked int
			if err := rows.Scan(&it.Kind, &it.ID, &it.Address, &it.Sender, &acked); err != nil {
				rows.Close()
				return err
			}
			all = append(all, key{it.Kind, it.ID})
			if it.Kind == KindEnvelope && acked == 0 {
				unpicked = append(unpicked, it)
			}
		}
		rows.Close()
		for _, k := range all {
			if _, err := tx.ExecContext(ctx, `DELETE FROM item_pending WHERE kind = ? AND id = ?`, k.kind, k.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM items WHERE kind = ? AND id = ?`, k.kind, k.id); err != nil {
				return err
			}
		}
		return nil
	})
	return unpicked, err
}

// CacheUsed returns the bytes held in the cache.
func (s *Store) CacheUsed(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM items`).Scan(&n)
	return n, err
}

// ----- Blocks -----

// Block adds a sender hash to an address's block list.
func (s *Store) Block(ctx context.Context, address string, senderHash []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO blocks(address, sender_hash) VALUES (?, ?)`, address, senderHash)
	return err
}

// Unblock removes a sender hash from an address's block list.
func (s *Store) Unblock(ctx context.Context, address string, senderHash []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blocks WHERE address = ? AND sender_hash = ?`, address, senderHash)
	return err
}

// IsBlocked reports whether address blocked the sender.
func (s *Store) IsBlocked(ctx context.Context, address string, senderHash []byte) (bool, error) {
	var x int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM blocks WHERE address = ? AND sender_hash = ?`, address, senderHash).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ----- Federation -----

// PinDomainKey remembers a domain key on first contact (trust on first use).
// It returns false if a different key was pinned before.
func (s *Store) PinDomainKey(ctx context.Context, domain string, fingerprint []byte, now time.Time) (bool, error) {
	var fp []byte
	err := s.db.QueryRowContext(ctx, `SELECT fingerprint FROM domain_keys WHERE domain = ?`, domain).Scan(&fp)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = s.db.ExecContext(ctx, `INSERT INTO domain_keys(domain, fingerprint, first_seen) VALUES (?, ?, ?)`, domain, fingerprint, now.Unix())
		return err == nil, err
	}
	if err != nil {
		return false, err
	}
	return string(fp) == string(fingerprint), nil
}

// ForgetDomainKey removes a pinned domain key (operator action after a
// confirmed key change).
func (s *Store) ForgetDomainKey(ctx context.Context, domain string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM domain_keys WHERE domain = ?`, domain)
	return err
}

// OutboundReturn is a return notice waiting to be sent to another office.
type OutboundReturn struct {
	EnvelopeID []byte
	Sender     string
	Reason     string
	Attempts   int
}

// QueueReturn queues a return notice for a sender on another office.
func (s *Store) QueueReturn(ctx context.Context, r OutboundReturn, now time.Time, keep time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO outbox_returns(envelope_id, sender, reason, next_try, expires) VALUES (?, ?, ?, ?, ?)`,
		r.EnvelopeID, r.Sender, r.Reason, now.Unix(), now.Add(keep).Unix())
	return err
}

// DueReturns returns queued returns ready to send and drops expired ones.
func (s *Store) DueReturns(ctx context.Context, now time.Time) ([]OutboundReturn, error) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM outbox_returns WHERE expires <= ?`, now.Unix()); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT envelope_id, sender, reason, attempts FROM outbox_returns WHERE next_try <= ? LIMIT 100`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboundReturn
	for rows.Next() {
		var r OutboundReturn
		if err := rows.Scan(&r.EnvelopeID, &r.Sender, &r.Reason, &r.Attempts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReturnSent removes a delivered return from the outbox.
func (s *Store) ReturnSent(ctx context.Context, envelopeID []byte) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM outbox_returns WHERE envelope_id = ?`, envelopeID)
	return err
}

// ReturnFailed schedules another attempt with exponential backoff.
func (s *Store) ReturnFailed(ctx context.Context, envelopeID []byte, attempts int, now time.Time) error {
	delay := time.Minute << min(attempts, 10)
	_, err := s.db.ExecContext(ctx, `UPDATE outbox_returns SET attempts = ?, next_try = ? WHERE envelope_id = ?`, attempts+1, now.Add(delay).Unix(), envelopeID)
	return err
}

// ----- Push handles -----

// SetPushHandle stores an opaque push handle for a device.
func (s *Store) SetPushHandle(ctx context.Context, deviceID, handle []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO push_handles(device_id, handle) VALUES (?, ?)`, deviceID, handle)
	return err
}

// PushHandles returns the push handles of the given devices.
func (s *Store) PushHandles(ctx context.Context, deviceIDs [][]byte) ([][]byte, error) {
	var out [][]byte
	for _, id := range deviceIDs {
		var h []byte
		err := s.db.QueryRowContext(ctx, `SELECT handle FROM push_handles WHERE device_id = ?`, id).Scan(&h)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}
