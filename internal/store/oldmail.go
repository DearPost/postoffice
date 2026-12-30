package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	"github.com/DearPost/postoffice/internal/regdomain"
)

// ----- Address settings (PROTOCOL.md, section 12.2) -----

// Settings are the stored settings of an address.
type Settings struct {
	Version  uint64
	OldEmail bool
	Language string
	Data     []byte // the signed object as received
}

// AddressSettings returns the settings of an address, or ErrNotFound when
// the owner never stored any.
func (s *Store) AddressSettings(ctx context.Context, address string) (Settings, error) {
	var st Settings
	var on int
	err := s.rdb.QueryRowContext(ctx, `SELECT version, old_email, language, data FROM address_settings WHERE address = ?`, address).
		Scan(&st.Version, &on, &st.Language, &st.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return Settings{}, ErrNotFound
	}
	st.OldEmail = on != 0
	return st, err
}

// PutAddressSettings stores settings whose version is exactly one above
// the stored version (or 1 for the first settings). Otherwise it returns
// ErrConflict.
func (s *Store) PutAddressSettings(ctx context.Context, address string, st Settings) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if in, err := inUseTx(ctx, tx, address); err != nil {
			return err
		} else if !in {
			return ErrConflict // left or deleted meanwhile
		}
		var cur uint64
		err := tx.QueryRowContext(ctx, `SELECT version FROM address_settings WHERE address = ?`, address).Scan(&cur)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if st.Version != cur+1 {
			return ErrConflict
		}
		return putSettingsTx(ctx, tx, address, st)
	})
}

func putSettingsTx(ctx context.Context, tx *sql.Tx, address string, st Settings) error {
	on := 0
	if st.OldEmail {
		on = 1
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO address_settings(address, version, old_email, language, data) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(address) DO UPDATE SET version = excluded.version, old_email = excluded.old_email,
		language = excluded.language, data = excluded.data`, address, st.Version, on, st.Language, st.Data)
	return err
}

// ----- Standing (section 13) -----

// StandingHalfLife is the half-life of standing counters: old reports and
// old replies fade, so standing follows recent behaviour.
const StandingHalfLife = 30 * 24 * time.Hour

const halfLifeDays = 30

// standingKeepDays is how long an untouched counter is kept: after six
// half-lives it is below 2% of its value.
const standingKeepDays = 6 * halfLifeDays

// day is the day number of t: standing keeps no finer time.
func day(t time.Time) int64 { return t.Unix() / 86400 }

func decay(v float64, updated, today int64) float64 {
	if today <= updated {
		return v
	}
	return v * math.Exp2(-float64(today-updated)/halfLifeDays)
}

// Standing is a pair of decayed counters.
type Standing struct {
	Accepted float64 // replies: letters that arrived with the recipient's acceptance
	Reports  float64 // reports about first letters, at most one per reporter
}

func standing(ctx context.Context, q rowQuerier, table string, key any, now time.Time) (Standing, error) {
	var st Standing
	var updated int64
	err := q.QueryRowContext(ctx, `SELECT accepted, reports, updated FROM `+table+` WHERE `+standingKey(table)+` = ?`, key).
		Scan(&st.Accepted, &st.Reports, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Standing{}, nil
	}
	if err != nil {
		return Standing{}, err
	}
	st.Accepted = decay(st.Accepted, updated, day(now))
	st.Reports = decay(st.Reports, updated, day(now))
	return st, nil
}

func addStanding(ctx context.Context, tx *sql.Tx, table string, key any, d Standing, now time.Time) error {
	st, err := standing(ctx, tx, table, key, now)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO `+table+`(`+standingKey(table)+`, accepted, reports, updated) VALUES (?, ?, ?, ?)
		ON CONFLICT(`+standingKey(table)+`) DO UPDATE SET accepted = excluded.accepted, reports = excluded.reports, updated = excluded.updated`,
		key, st.Accepted+d.Accepted, st.Reports+d.Reports, day(now))
	return err
}

func standingKey(table string) string {
	if table == "domain_standing" {
		return "domain"
	}
	return "sender"
}

// SenderStanding returns the decayed counters of a sender. The key is a
// keyed hash of the address made by the post office: the table holds no
// addresses.
func (s *Store) SenderStanding(ctx context.Context, key []byte, now time.Time) (Standing, error) {
	return standing(ctx, s.db, "sender_standing", key, now)
}

// AddSenderStanding adds to the counters of a sender.
func (s *Store) AddSenderStanding(ctx context.Context, key []byte, d Standing, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return addStanding(ctx, tx, "sender_standing", key, d, now) })
}

// DomainStanding returns the decayed counters of a sending domain.
func (s *Store) DomainStanding(ctx context.Context, domain string, now time.Time) (Standing, error) {
	return standing(ctx, s.db, "domain_standing", domain, now)
}

// AddDomainStanding adds to the counters of a sending domain.
func (s *Store) AddDomainStanding(ctx context.Context, domain string, d Standing, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return addStanding(ctx, tx, "domain_standing", domain, d, now) })
}

// DomainFirstSeen returns the start of the day (UTC) on which this post
// office first verified a request from the registrable domain of domain or
// its name under a private suffix (regdomain.Unit), under any subdomain, or
// the zero time if never. Nothing finer is kept.
//
// It is asked for every first letter of another post office, so the days
// are kept in memory: the first call reads them, and PinDomainKey adds the
// domains seen from then on, also before the writer has them.
func (s *Store) DomainFirstSeen(ctx context.Context, domain string) (time.Time, error) {
	unit := regdomain.Unit(domain)
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	if !s.seenLoaded {
		if err := s.loadSeenDays(ctx); err != nil {
			return time.Time{}, err
		}
		s.seenLoaded = true
	}
	first, ok := s.seenDays[unit]
	if !ok {
		return time.Time{}, nil
	}
	return time.Unix(first, 0), nil
}

func (s *Store) loadSeenDays(ctx context.Context) error {
	rows, err := s.rdb.QueryContext(ctx, `SELECT domain, first_seen FROM domain_keys`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var domain string
		var day int64
		if err := rows.Scan(&domain, &day); err != nil {
			return err
		}
		s.seenOn(domain, day)
	}
	return rows.Err()
}

// seenOn notes that domain was first seen on a day. The caller holds pinMu.
func (s *Store) seenOn(domain string, day int64) {
	unit := regdomain.Unit(domain)
	if first, ok := s.seenDays[unit]; !ok || day < first {
		s.seenDays[unit] = day
	}
}

// ----- Reports (section 13.3) -----

// MaxQueuedReports bounds the report outbox.
const MaxQueuedReports = 100000

// OutboundReport is a report waiting to be sent to another post office.
type OutboundReport struct {
	ID       []byte
	Domain   string // the sender's domain, whose post office gets the report
	Signer   string // the reporter's domain, which signs the request
	Body     []byte
	Attempts int
	NextTry  time.Time // the first attempt; chosen with a random delay
	Expires  time.Time // given up after this
}

// ReportEffect is what one report changes. Every hash is a keyed hash made
// by the post office, so the tables hold no addresses.
type ReportEffect struct {
	// Envelope identifies the reported envelope: a second report of it
	// changes nothing.
	Envelope []byte
	// Expires is when the hashes of this report may be forgotten.
	Expires time.Time
	// Weight is added to the reports of the sender and the domain.
	Weight float64
	// Sender is the standing key of the sender. Its reports grow only if
	// one of SenderOnce is new, which caps what one reporter, or one
	// reporting post office, adds about one sender.
	Sender     []byte
	SenderOnce [][]byte
	// Domain, if set, is the sending domain whose reports grow too, but
	// only if DomainOnce is new: one reporter counts once per domain.
	Domain     string
	DomainOnce []byte
	// Outbox, if set, is queued when the sender's reports grew.
	Outbox *OutboundReport
	Now    time.Time
}

// ReportOutcome tells what a report changed.
type ReportOutcome struct {
	Fresh  bool // the envelope was not reported before
	Sender bool // the sender's reports grew
	Domain bool // the domain's reports grew
	Queued bool // a report for another post office was queued
}

// RecordReport applies a report in one transaction, so that a crash never
// leaves a report counted without its hashes or the other way round.
func (s *Store) RecordReport(ctx context.Context, e ReportEffect) (ReportOutcome, error) {
	var out ReportOutcome
	err := s.tx(ctx, func(tx *sql.Tx) error {
		out = ReportOutcome{}
		fresh, err := insertSeen(ctx, tx, e.Envelope, e.Expires, e.Now)
		if err != nil || !fresh {
			return err
		}
		out.Fresh = true
		for _, h := range e.SenderOnce {
			if out.Sender, err = insertSeen(ctx, tx, h, e.Expires, e.Now); err != nil {
				return err
			}
			if out.Sender {
				break
			}
		}
		if out.Sender {
			if err := addStanding(ctx, tx, "sender_standing", e.Sender, Standing{Reports: e.Weight}, e.Now); err != nil {
				return err
			}
		}
		if e.Domain != "" {
			if out.Domain, err = insertSeen(ctx, tx, e.DomainOnce, e.Expires, e.Now); err != nil {
				return err
			}
			if out.Domain {
				if err := addStanding(ctx, tx, "domain_standing", e.Domain, Standing{Reports: e.Weight}, e.Now); err != nil {
					return err
				}
			}
		}
		if out.Sender && e.Outbox != nil {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox_reports`).Scan(&n); err != nil {
				return err
			}
			if n < MaxQueuedReports { // reports are advisory: a full outbox drops them
				r := e.Outbox
				res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO outbox_reports(id, domain, signer, body, next_try, expires) VALUES (?, ?, ?, ?, ?, ?)`,
					r.ID, r.Domain, r.Signer, r.Body, r.NextTry.Unix(), r.Expires.Unix())
				if err != nil {
					return err
				}
				k, _ := res.RowsAffected()
				out.Queued = k == 1
			}
		}
		return nil
	})
	return out, err
}

// insertSeen records a hash until expires and reports whether it is new:
// absent, or present but expired and not yet pruned.
func insertSeen(ctx context.Context, tx *sql.Tx, hash []byte, expires, now time.Time) (bool, error) {
	if len(hash) == 0 {
		return false, nil
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO seen_hashes(hash, expires) VALUES (?, ?)
		ON CONFLICT(hash) DO UPDATE SET expires = excluded.expires WHERE seen_hashes.expires <= ?`, hash, expires.Unix(), now.Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// freeSeen returns the first of hashes that is not held now, or nil.
func freeSeen(ctx context.Context, tx *sql.Tx, hashes [][]byte, now time.Time) ([]byte, error) {
	for _, h := range hashes {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM seen_hashes WHERE hash = ? AND expires > ?`, h, now.Unix()).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			return h, nil
		}
	}
	return nil, nil
}

// ----- Replies (section 13.2) -----

// ReplyEffect is what one reply changes: the standing of its sender grows
// by one, and that of the sending domain too, but each only if its hash is
// new. Every hash is a keyed hash made by the post office.
type ReplyEffect struct {
	// Sender is the standing key of the sender. It grows if SenderOnce, a
	// hash of the two people, is new and, when SenderSlots is set, one of
	// the slots is new too: that caps what the people of one other post
	// office add to a sender here.
	Sender      []byte
	SenderOnce  []byte
	SenderSlots [][]byte
	// TotalSlots, if set, caps what all other post offices together add
	// to the sender: a reply counts only if one of them is new too.
	TotalSlots [][]byte
	// Domain, if set, is the sending domain, which grows if DomainOnce, a
	// hash of the person here and the domain, is new.
	Domain     string
	DomainOnce []byte
	Expires    time.Time // when the hashes may be forgotten
	Now        time.Time
}

// CountReply applies a reply in one transaction and reports whether the
// sender's and the domain's standing grew.
func (s *Store) CountReply(ctx context.Context, e ReplyEffect) (sender, domain bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		sender, domain = false, false
		fresh, err := insertSeen(ctx, tx, e.SenderOnce, e.Expires, e.Now)
		if err != nil {
			return err
		}
		if fresh {
			// A slot of the post office is taken only if a slot of the
			// total is free, and the total slot only with it.
			var total []byte
			sender = true
			if len(e.TotalSlots) > 0 {
				if total, err = freeSeen(ctx, tx, e.TotalSlots, e.Now); err != nil {
					return err
				}
				sender = total != nil
			}
			if sender && len(e.SenderSlots) > 0 {
				sender = false
				for _, h := range e.SenderSlots {
					if sender, err = insertSeen(ctx, tx, h, e.Expires, e.Now); err != nil || sender {
						break
					}
				}
				if err != nil {
					return err
				}
			}
			if sender && total != nil {
				if _, err := insertSeen(ctx, tx, total, e.Expires, e.Now); err != nil {
					return err
				}
			}
			if sender {
				if err := addStanding(ctx, tx, "sender_standing", e.Sender, Standing{Accepted: 1}, e.Now); err != nil {
					return err
				}
			}
		}
		if e.Domain == "" {
			return nil
		}
		if domain, err = insertSeen(ctx, tx, e.DomainOnce, e.Expires, e.Now); err != nil || !domain {
			return err
		}
		return addStanding(ctx, tx, "domain_standing", e.Domain, Standing{Accepted: 1}, e.Now)
	})
	return sender, domain, err
}

// DueReports returns queued reports ready to send, oldest first, and drops
// expired ones.
func (s *Store) DueReports(ctx context.Context, now time.Time, limit int) ([]OutboundReport, error) {
	if _, err := s.execW(ctx, `DELETE FROM outbox_reports WHERE expires <= ?`, now.Unix()); err != nil {
		return nil, err
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT id, domain, signer, body, attempts, next_try, expires FROM outbox_reports WHERE next_try <= ? ORDER BY next_try LIMIT ?`, now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboundReport
	for rows.Next() {
		var r OutboundReport
		var next, exp int64
		if err := rows.Scan(&r.ID, &r.Domain, &r.Signer, &r.Body, &r.Attempts, &next, &exp); err != nil {
			return nil, err
		}
		r.NextTry, r.Expires = time.Unix(next, 0), time.Unix(exp, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReportSent removes a delivered (or undeliverable) report.
func (s *Store) ReportSent(ctx context.Context, id []byte) error {
	_, err := s.execW(ctx, `DELETE FROM outbox_reports WHERE id = ?`, id)
	return err
}

// ReportFailed schedules another attempt with exponential backoff.
func (s *Store) ReportFailed(ctx context.Context, id []byte, attempts int, now time.Time) error {
	delay := time.Minute << min(attempts, 10)
	_, err := s.execW(ctx, `UPDATE outbox_reports SET attempts = ?, next_try = ? WHERE id = ?`, attempts+1, now.Add(delay).Unix(), id)
	return err
}

// ----- Old email (section 12) -----

// LastResortPrekey returns the newest unexpired last-resort prekey of a
// device without touching its one-time prekeys.
func (s *Store) LastResortPrekey(ctx context.Context, deviceID []byte, now time.Time) ([]byte, error) {
	var data []byte
	err := s.rdb.QueryRowContext(ctx, `SELECT data FROM prekeys WHERE device_id = ? AND kind = 'last-resort' AND expires > ? ORDER BY prekey_id DESC LIMIT 1`, deviceID, now.Unix()).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return data, err
}

// OldEmailParty is the domain all old email is charged to together, as
// Quota.SenderDomain: one party of its own, in the cache's charges like
// the domain of a sender (section 12.6). It is no domain name, so no
// sender's domain is charged with it.
const OldEmailParty = "old email"

// OldEmailBytes returns the bytes of old email cached for an address, and
// what all old email is charged now: until each message expires, and the
// uploads of old email in flight. Old email is the envelopes without a
// sender; both sums go through indexes.
func (s *Store) OldEmailBytes(ctx context.Context, address string) (forAddress, total int64, err error) {
	if err := s.rs.oldEmailOf.QueryRowContext(ctx, address).Scan(&forAddress); err != nil {
		return 0, 0, err
	}
	err = s.snapshot(ctx, func(q *rsnap) error {
		charged, _, err := q.chargeSum(s.party(partyDomain, OldEmailParty), s.now().Unix())
		if err != nil {
			return err
		}
		reserved, _, err := q.usageOf("d:" + OldEmailParty)
		total = charged + reserved
		return err
	})
	return forAddress, total, err
}

// OldEmailDelivered reports whether a message with this keyed hash was
// delivered recently, so a retried message is not sealed again.
func (s *Store) OldEmailDelivered(ctx context.Context, hash []byte, now time.Time) (bool, error) {
	var n int
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM oldmail_delivered WHERE hash = ? AND expires > ?`, hash, now.Unix()).Scan(&n)
	return n > 0, err
}

// MaxDeliveredOldEmail caps the remembered old email. Past the cap the
// oldest go first: a retry of such a message is sealed again, and clients
// discard the duplicate (section 7.3).
const MaxDeliveredOldEmail = 1000000

// MarkOldEmailDelivered remembers a delivered message until expires.
func (s *Store) MarkOldEmailDelivered(ctx context.Context, hash []byte, expires time.Time) error {
	return s.markDelivered(ctx, hash, expires, MaxDeliveredOldEmail)
}

func (s *Store) markDelivered(ctx context.Context, hash []byte, expires time.Time, limit int) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO oldmail_delivered(hash, expires) VALUES (?, ?)`, hash, expires.Unix())
		if err != nil {
			return err
		}
		seq, err := res.LastInsertId()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM oldmail_delivered WHERE seq <= ?`, seq-int64(limit))
		return err
	})
}

// ----- Prekeys (section 13.5) -----

// ClaimPrekeyKeeping hands out a one-time prekey of a device only while it
// has more than keep of them, and its newest unexpired last-resort prekey
// otherwise: the last keep are kept for claims that ClaimPrekey serves.
func (s *Store) ClaimPrekeyKeeping(ctx context.Context, deviceID []byte, keep int, now time.Time) ([]byte, error) {
	var data []byte
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM prekeys WHERE device_id = ? AND kind = 'one-time'`, deviceID).Scan(&n); err != nil {
			return err
		}
		if n > keep {
			var id uint64
			if err := tx.QueryRowContext(ctx, `SELECT prekey_id, data FROM prekeys WHERE device_id = ? AND kind = 'one-time' ORDER BY prekey_id LIMIT 1`, deviceID).Scan(&id, &data); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM prekeys WHERE device_id = ? AND prekey_id = ?`, deviceID, id)
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT data FROM prekeys WHERE device_id = ? AND kind = 'last-resort' AND expires > ? ORDER BY prekey_id DESC LIMIT 1`, deviceID, now.Unix()).Scan(&data)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return data, err
}

// ----- Pruning -----

// PruneAbuse deletes faded standing counters and expired hashes.
func (s *Store) PruneAbuse(ctx context.Context, now time.Time) error {
	cutoff := day(now) - standingKeepDays
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM sender_standing WHERE updated < ?`, []any{cutoff}},
		{`DELETE FROM domain_standing WHERE updated < ?`, []any{cutoff}},
		{`DELETE FROM seen_hashes WHERE expires <= ?`, []any{now.Unix()}},
		{`DELETE FROM oldmail_delivered WHERE expires <= ?`, []any{now.Unix()}},
		{`DELETE FROM acceptance_keys WHERE expires <= ?`, []any{now.Unix()}},
	} {
		if _, err := s.execW(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return nil
}

// ----- Acceptance keys (section 13.2) -----

// AcceptanceKey returns the stored key of an acceptance key epoch, as the
// caller wrapped it. With fresh set and no key stored yet, it stores fresh
// (to keep until expires) and returns it, so that concurrent callers agree
// on one key. Without fresh it returns ErrNotFound for an epoch that has
// no key.
func (s *Store) AcceptanceKey(ctx context.Context, epoch uint32, fresh []byte, expires time.Time) ([]byte, error) {
	var key []byte
	err := s.tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT key FROM acceptance_keys WHERE epoch = ?`, epoch).Scan(&key)
		if err == nil || !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if fresh == nil {
			return ErrNotFound
		}
		key = fresh
		_, err = tx.ExecContext(ctx, `INSERT INTO acceptance_keys(epoch, key, expires) VALUES (?, ?, ?)`, epoch, fresh, expires.Unix())
		return err
	})
	return key, err
}
