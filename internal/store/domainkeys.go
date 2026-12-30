package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// The domain keys of other post offices (PROTOCOL.md, section 5.1):
// remembered on first contact, and replaced by a key the old one signed, by
// one the domain has shown for 72 hours, or by the operator.

func init() {
	register("0800_domain_key_waits", `
CREATE TABLE domain_key_waits (
	domain      TEXT PRIMARY KEY,
	registrable TEXT NOT NULL,    -- the domain's registrable domain, for its share of the table
	fingerprint BLOB NOT NULL,    -- of the new key the domain shows
	since       INTEGER NOT NULL, -- Unix time: every look since found this key
	seen        INTEGER NOT NULL  -- Unix time of the last look
) WITHOUT ROWID;
CREATE INDEX domain_key_waits_registrable ON domain_key_waits(registrable);
`)
	// The time of first contact is kept to the day.
	register("0801_domain_key_day", `UPDATE domain_keys SET first_seen = first_seen - first_seen % 86400;`)
}

// maxPendingPins bounds the keys pinned in memory and not yet written.
const maxPendingPins = 1024

// ErrPinsBusy means too many keys of other post offices wait to be
// pinned: the post office that called is asked to come back.
var ErrPinsBusy = errors.New("store: too many domain keys waiting to be pinned")

type pendingPin struct {
	fingerprint []byte
	firstSeen   int64 // the start of the day (UTC)
}

// flushPins writes the keys pinned in memory.
func (s *Store) flushPins(ctx context.Context) error {
	if s.pinsWaiting.Load() == 0 {
		return nil
	}
	return s.wtx(ctx, func(*wtx) error { return nil }) // wtx writes them first
}

// writePins writes the keys pinned in memory in w. Every writer
// transaction does so first while any wait, so nothing another post
// office's request causes is committed before its key is pinned.
func (w *wtx) writePins() error {
	s := w.s
	s.pinMu.Lock()
	batch := make(map[string]pendingPin, len(s.pins))
	for d, p := range s.pins {
		batch[d] = p
	}
	s.pinMu.Unlock()
	for d, p := range batch {
		if _, err := w.exec(s.ws.pinInsert, d, p.fingerprint, p.firstSeen); err != nil {
			return err
		}
	}
	w.afterCommit(func() {
		s.pinMu.Lock()
		for d, p := range batch {
			if q, ok := s.pins[d]; ok && string(q.fingerprint) == string(p.fingerprint) {
				delete(s.pins, d)
			}
		}
		s.pinsWaiting.Store(int32(len(s.pins)))
		s.pinMu.Unlock()
	})
	return nil
}

// PinDomainKey remembers a domain key on first contact (trust on first use).
// It returns false if a different key was pinned before.
//
// It runs before the request's body is read, so it does not wait for the
// database writer: a key seen for the first time is pinned in memory at
// once, where every later contact finds it, and written in the
// background. A crash before that write loses only the pin of a domain
// that was first seen in the moment before. While maxPendingPins keys
// wait, a new one gets ErrPinsBusy.
func (s *Store) PinDomainKey(ctx context.Context, domain string, fingerprint []byte, now time.Time) (bool, error) {
	pinned := func() ([]byte, error) {
		var fp []byte
		err := s.rdb.QueryRowContext(ctx, `SELECT fingerprint FROM domain_keys WHERE domain = ?`, domain).Scan(&fp)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return fp, err
	}
	fp, err := pinned()
	if err != nil || fp != nil {
		return err == nil && string(fp) == string(fingerprint), err
	}
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	if p, ok := s.pins[domain]; ok {
		return string(p.fingerprint) == string(fingerprint), nil
	}
	// A pin written and taken out of memory since the first look.
	if fp, err := pinned(); err != nil || fp != nil {
		return err == nil && string(fp) == string(fingerprint), err
	}
	if len(s.pins) >= maxPendingPins {
		s.kick(&s.pinJob)
		return false, ErrPinsBusy
	}
	s.pins[domain] = pendingPin{fingerprint: bytes.Clone(fingerprint), firstSeen: now.Unix() - now.Unix()%86400}
	s.seenOn(domain, s.pins[domain].firstSeen)
	s.pinsWaiting.Store(int32(len(s.pins)))
	s.kick(&s.pinJob)
	return true, nil
}

// DomainKey returns the fingerprint of the remembered key of a domain, or
// nil if there is none, and whether a new key of it waits.
func (s *Store) DomainKey(ctx context.Context, domain string) (fingerprint []byte, waits bool, err error) {
	s.pinMu.Lock()
	p, ok := s.pins[domain]
	s.pinMu.Unlock()
	if ok {
		return p.fingerprint, false, nil
	}
	err = s.rdb.QueryRowContext(ctx, `SELECT fingerprint, EXISTS(SELECT 1 FROM domain_key_waits w WHERE w.domain = k.domain)
		FROM domain_keys k WHERE domain = ?`, domain).Scan(&fingerprint, &waits)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return fingerprint, waits, err
}

// ReplaceDomainKey remembers the key next for a domain in place of old, and
// ends its wait. It changes nothing if the remembered key is not old any
// more.
func (s *Store) ReplaceDomainKey(ctx context.Context, domain string, old, next []byte) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return replaceDomainKey(ctx, tx, domain, old, next) })
}

func replaceDomainKey(ctx context.Context, tx *sql.Tx, domain string, old, next []byte) error {
	if _, err := tx.ExecContext(ctx, `UPDATE domain_keys SET fingerprint = ? WHERE domain = ? AND fingerprint = ?`, next, domain, old); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM domain_key_waits WHERE domain = ?`, domain)
	return err
}

// KeyWait is a domain whose new key waits to count.
type KeyWait struct {
	Domain string
	dearpost.WaitingKey
}

// Bounds of the domains whose new keys wait, in all and per registrable
// domain, and how long after a look the next one is recorded.
const (
	maxKeyWaits         = 4096
	maxKeyWaitsPerOwner = 16
	keyLookEvery        = time.Hour
)

// ErrKeyWaitsFull means no more domains may wait for a new key now.
var ErrKeyWaitsFull = errors.New("store: too many domains with a new key waiting")

// LookDomainKey records that a domain showed the key next, which nothing
// vouches for, at the time at, while old is remembered. It reports whether
// next has waited long enough: then it is the remembered key from now on. A
// look soon after the last one, or a little before it, writes nothing: two
// requests may be answered from two fetches in either order.
func (s *Store) LookDomainKey(ctx context.Context, domain, registrable string, old, next []byte, at time.Time) (taken bool, err error) {
	w, err := keyWait(ctx, s.rdb, domain)
	if err != nil {
		return false, err
	}
	if w != nil && bytes.Equal(w.Fingerprint, next) {
		since, seen := time.Unix(int64(w.Since), 0), time.Unix(int64(w.Seen), 0)
		if d := at.Sub(seen); d > -keyLookEvery && d < keyLookEvery && at.Sub(since) < dearpost.KeyChangeWait {
			return false, nil
		}
	}
	err = s.tx(ctx, func(tx *sql.Tx) error {
		taken = false
		w, err := keyWait(ctx, tx, domain)
		if err != nil {
			return err
		}
		if w == nil {
			var all, owner int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(CASE WHEN registrable = ? THEN 1 END) FROM domain_key_waits`, registrable).Scan(&all, &owner); err != nil {
				return err
			}
			if all >= maxKeyWaits || owner >= maxKeyWaitsPerOwner {
				return ErrKeyWaitsFull
			}
			w = &dearpost.WaitingKey{}
		}
		if w.Look(next, at) {
			taken = true
			return replaceDomainKey(ctx, tx, domain, old, next)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO domain_key_waits(domain, registrable, fingerprint, since, seen) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(domain) DO UPDATE SET fingerprint = excluded.fingerprint, since = excluded.since, seen = excluded.seen`,
			domain, registrable, w.Fingerprint, w.Since, w.Seen)
		return err
	})
	return taken && err == nil, err
}

func keyWait(ctx context.Context, q rowQuerier, domain string) (*dearpost.WaitingKey, error) {
	var w dearpost.WaitingKey
	err := q.QueryRowContext(ctx, `SELECT fingerprint, since, seen FROM domain_key_waits WHERE domain = ?`, domain).Scan(&w.Fingerprint, &w.Since, &w.Seen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

// EndKeyWait forgets the waiting key of a domain, which shows its
// remembered key again.
func (s *Store) EndKeyWait(ctx context.Context, domain string) error {
	_, err := s.execW(ctx, `DELETE FROM domain_key_waits WHERE domain = ?`, domain)
	return err
}

// KeyWaits returns the domains whose new key waits, in the order of their
// last look.
func (s *Store) KeyWaits(ctx context.Context) ([]KeyWait, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT domain, fingerprint, since, seen FROM domain_key_waits ORDER BY seen`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeyWait
	for rows.Next() {
		var w KeyWait
		if err := rows.Scan(&w.Domain, &w.Fingerprint, &w.Since, &w.Seen); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// PruneKeyWaits forgets the waits whose last look is too long ago to go on.
func (s *Store) PruneKeyWaits(ctx context.Context, now time.Time) error {
	_, err := s.execW(ctx, `DELETE FROM domain_key_waits WHERE seen < ?`, now.Add(-dearpost.KeyChangeGap).Unix())
	return err
}

// DomainKeyState is what a post office knows of the key of a domain: the
// remembered key, and the new one that waits, if any.
type DomainKeyState struct {
	Known []byte
	Waits *dearpost.WaitingKey
}

// ErrNoDomainKey means the post office remembers no key of the domain.
var ErrNoDomainKey = errors.New("store: no key of this domain is remembered")

// DomainKeyAt reads what the database at path, of a post office that may be
// running, knows of a domain's key. With accept, it first makes accept the
// remembered key and ends the wait. Like GrantNameAt, it takes neither the
// office's lock nor its cache area and runs no migration.
func DomainKeyAt(ctx context.Context, path, domain string, accept []byte) (DomainKeyState, error) {
	var st DomainKeyState
	if _, err := os.Stat(path); err != nil {
		return st, err // opening a missing path would make an empty database
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=synchronous(FULL)")
	if err != nil {
		return st, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return st, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT fingerprint FROM domain_keys WHERE domain = ?`, domain).Scan(&st.Known)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrNoDomainKey
	}
	if err != nil {
		return st, err
	}
	if accept != nil {
		if err := replaceDomainKey(ctx, tx, domain, st.Known, accept); err != nil {
			return st, err
		}
		st.Known = accept
	}
	if st.Waits, err = keyWait(ctx, tx, domain); err != nil {
		return st, err
	}
	return st, tx.Commit()
}
