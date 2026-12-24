package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// ----- Push handles and the push outbox (migrate_push.go) -----

// SetPushHandle stores the push handle of a device, replacing an older one.
// A wake-up already waiting for the device stays and uses the new handle.
// It fails with ErrNotFound if the device is no longer in its address
// record (it may have been removed while the gateway was asked).
func (s *Store) SetPushHandle(ctx context.Context, deviceID []byte, gateway string, handle []byte, expires time.Time) error {
	return s.SetPushHandleOf(ctx, deviceID, "", gateway, handle, expires)
}

// SetPushHandleOf is SetPushHandle for a handle issued to domain, which
// stays the domain of its signals if the person changes the address to
// another domain (PROTOCOL.md, section 6.8).
func (s *Store) SetPushHandleOf(ctx context.Context, deviceID []byte, domain, gateway string, handle []byte, expires time.Time) error {
	res, err := s.execW(ctx, `INSERT INTO push_handles(device_id, handle, gateway, expires, domain)
		SELECT device_id, ?, ?, ?, ? FROM devices WHERE device_id = ?
		ON CONFLICT(device_id) DO UPDATE SET handle = excluded.handle, gateway = excluded.gateway, expires = excluded.expires, domain = excluded.domain`,
		// An expiry: in whole seconds as the gateway gives it; were it
		// finer, rounding down would end the handle early, never late.
		handle, gateway, expires.Unix(), domain, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RemovePushHandle forgets the push handle of a device and any wake-up
// waiting for it.
func (s *Store) RemovePushHandle(ctx context.Context, deviceID []byte) error {
	_, err := s.execW(ctx, `DELETE FROM push_handles WHERE device_id = ?`, deviceID)
	return err
}

// PushHandle returns the gateway, handle and expiry of a device's handle.
func (s *Store) PushHandle(ctx context.Context, deviceID []byte) (string, []byte, time.Time, error) {
	var gw string
	var h []byte
	var exp int64
	err := s.rdb.QueryRowContext(ctx, `SELECT gateway, handle, expires FROM push_handles WHERE device_id = ?`, deviceID).Scan(&gw, &h, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, time.Time{}, ErrNotFound
	}
	return gw, h, time.Unix(exp, 0), err
}

// QueueRefill asks to wake devices so they upload prekeys. Devices without
// a push handle are skipped.
func (s *Store) QueueRefill(ctx context.Context, deviceIDs [][]byte) error {
	if len(deviceIDs) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range deviceIDs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO push_outbox(device_id, due, gen, refill)
				SELECT h.device_id, 0, 1, 1 FROM push_handles h JOIN devices d ON d.device_id = h.device_id WHERE h.device_id = ?
				ON CONFLICT(device_id) DO UPDATE SET gen = gen + 1, refill = 1`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// PushTarget is a device whose wake-up is due.
type PushTarget struct {
	DeviceID []byte
	Address  string
	Domain   string // the domain the handle was issued to
	Gateway  string
	Handle   []byte
	Expires  time.Time
	Gen      int64
	Attempts int
	Since    time.Time // zero until the sender first saw the row
	// Pending: the device has items it has not acknowledged.
	Pending bool
	// Refill: the device was asked to upload prekeys and still has fewer
	// one-time prekeys than the threshold given to DuePushes.
	Refill bool
	// Notice is what the signal shows the person (dearpost.NoticeLetters
	// or NoticeSecurity), or "": still true as this was read. Rest is for
	// the PushDone of this signal: the notices that remain to be given.
	Notice string
	Rest   int
}

// DuePushes returns up to limit devices whose wake-up is due. lowPrekeys is
// the one-time prekey count below which a refill wake-up still matters.
func (s *Store) DuePushes(ctx context.Context, now time.Time, lowPrekeys, limit int) ([]PushTarget, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT o.device_id, d.address, h.domain, h.gateway, h.handle, h.expires,
			o.gen, o.attempts, o.since,
			EXISTS (SELECT 1 FROM item_pending p WHERE p.device_id = o.device_id),
			o.refill = 1 AND (SELECT COUNT(*) FROM prekeys k WHERE k.device_id = o.device_id AND k.kind = 'one-time') < ?,
			CASE WHEN o.notice = 0 THEN 0 ELSE o.notice & (
				SELECT COALESCE(MAX(i.kind = 'envelope'), 0) * `+strconv.Itoa(noticeLetters)+` + COALESCE(MAX(i.kind != 'envelope'), 0) * `+strconv.Itoa(noticeSecurity)+`
				FROM items i JOIN item_pending p ON p.kind = i.kind AND p.address = i.address AND p.id = i.id AND p.device_id = o.device_id
				WHERE i.address = d.address AND i.notice < 0) END
		FROM push_outbox o
		JOIN push_handles h ON h.device_id = o.device_id
		JOIN devices d ON d.device_id = o.device_id
		WHERE o.due <= ?
		ORDER BY o.due LIMIT ?`, lowPrekeys, now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PushTarget
	for rows.Next() {
		var t PushTarget
		var exp, since int64
		var notices int
		if err := rows.Scan(&t.DeviceID, &t.Address, &t.Domain, &t.Gateway, &t.Handle, &exp, &t.Gen, &t.Attempts, &since, &t.Pending, &t.Refill, &notices); err != nil {
			return nil, err
		}
		t.Notice, t.Rest = noticeName(notices)
		t.Expires = time.Unix(exp, 0)
		if t.Domain == "" {
			t.Domain = domainOf(t.Address)
		}
		if since > 0 {
			t.Since = time.Unix(since, 0)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// NextPushDue returns when the next wake-up that DuePushes would return is
// due.
func (s *Store) NextPushDue(ctx context.Context) (time.Time, bool, error) {
	var due sql.NullInt64
	if err := s.rdb.QueryRowContext(ctx, `SELECT MIN(o.due) FROM push_outbox o
		JOIN push_handles h ON h.device_id = o.device_id
		JOIN devices d ON d.device_id = o.device_id`).Scan(&due); err != nil {
		return time.Time{}, false, err
	}
	if !due.Valid {
		return time.Time{}, false, nil
	}
	return time.Unix(due.Int64, 0), true, nil
}

// PushAction says what to do with a wake-up after an attempt.
type PushAction int

const (
	// PushDone: the device was woken, or there is nothing to wake it for.
	// The row goes unless a new reason arrived meanwhile (gen changed) or
	// a notice remains to be given (Rest); then it is due again at once, as
	// a new row.
	PushDone PushAction = iota
	// PushGone: the gateway reported the handle dead. The handle goes, with
	// the row. If the device registered a new handle meanwhile, the row is
	// due again at once, as a new row.
	PushGone
	// PushAt: try again at Due.
	PushAt
)

// PushUpdate is the outcome for one device.
type PushUpdate struct {
	DeviceID []byte
	Gen      int64
	Action   PushAction
	Handle   []byte    // PushGone: the handle that was sent
	Due      time.Time // PushAt
	Since    time.Time // PushAt: kept if the row already has one
	// Attempt (PushAt): the device was not woken although it was tried
	// (a failure or a "later"); counted for backoff. Otherwise the count
	// resets.
	Attempt bool
	// Rest (PushDone): the notices that remain, from PushTarget. Only
	// RaiseNotices adds any, and it does not run between DuePushes and
	// UpdatePushes.
	Rest int
}

// UpdatePushes applies the outcomes of one round in one transaction.
func (s *Store) UpdatePushes(ctx context.Context, updates []PushUpdate) error {
	if len(updates) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, u := range updates {
			switch u.Action {
			case PushDone:
				res, err := tx.ExecContext(ctx, `DELETE FROM push_outbox WHERE device_id = ? AND gen = ? AND ? = 0`, u.DeviceID, u.Gen, u.Rest)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					if _, err := tx.ExecContext(ctx, `UPDATE push_outbox SET due = 0, attempts = 0, since = 0, notice = ? WHERE device_id = ?`, u.Rest, u.DeviceID); err != nil {
						return err
					}
				}
			case PushGone:
				res, err := tx.ExecContext(ctx, `DELETE FROM push_handles WHERE device_id = ? AND handle = ?`, u.DeviceID, u.Handle)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					if _, err := tx.ExecContext(ctx, `UPDATE push_outbox SET due = 0, attempts = 0, since = 0 WHERE device_id = ?`, u.DeviceID); err != nil {
						return err
					}
				}
			case PushAt:
				attempt := 0
				if u.Attempt {
					attempt = 1
				}
				if _, err := tx.ExecContext(ctx, `UPDATE push_outbox SET due = ?,
					since = CASE WHEN since = 0 THEN ? ELSE since END,
					attempts = CASE WHEN ? = 1 THEN attempts + 1 ELSE 0 END
					WHERE device_id = ?`, ceilUnix(u.Due), ceilUnix(u.Since), attempt, u.DeviceID); err != nil {
					return err
				}
			default:
				return errors.New("store: unknown push action")
			}
		}
		return nil
	})
}

// ceilUnix is t in whole seconds, rounded up, for the times that set how
// long to wait: a wait must never come out shorter than the one computed.
// A wake-up's due time; and its since, from which a later round measures
// the stream grace, and pruning the age it is given up at, so that both
// end at worst a second late, never early.
func ceilUnix(t time.Time) int64 {
	if t.Nanosecond() > 0 {
		return t.Unix() + 1
	}
	return t.Unix()
}

// Pruning deletes in batches, each in its own short transaction and found
// through an index, so writers wait at most one batch. A call stops after
// pruneBatches batches per kind; the rest waits for the next call.
const (
	pruneBatch   = 1000
	pruneBatches = 100
)

// pushTicketAge is how long a gateway ticket that was not renewed is kept;
// gateways renew theirs within days.
const pushTicketAge = 90 * 24 * time.Hour

// noticePushAge is how long a wake-up with a notice is tried: as long as
// the item can wait. Nothing else reaches an app that is closed.
const noticePushAge = dearpost.EnvelopeTTL

// PrunePush drops expired handles, with their wake-ups, wake-ups that
// could not be delivered for longer than maxAge (those with a notice for
// longer than an item waits at all), and old gateway tickets. A device's handle goes with
// the device (migration 0401), so there are no orphans to look for.
func (s *Store) PrunePush(ctx context.Context, now time.Time, maxAge time.Duration) error {
	for _, q := range []struct {
		sql string
		arg int64
	}{
		{`DELETE FROM push_handles WHERE device_id IN
			(SELECT device_id FROM push_handles WHERE expires <= ? LIMIT ` + strconv.Itoa(pruneBatch) + `)`, now.Unix()},
		{`DELETE FROM push_outbox WHERE device_id IN
			(SELECT device_id FROM push_outbox WHERE since > 0 AND since < ? AND notice = 0 LIMIT ` + strconv.Itoa(pruneBatch) + `)`, now.Add(-maxAge).Unix()},
		{`DELETE FROM push_outbox WHERE device_id IN
			(SELECT device_id FROM push_outbox WHERE since > 0 AND since < ? LIMIT ` + strconv.Itoa(pruneBatch) + `)`, now.Add(-max(maxAge, noticePushAge)).Unix()},
		// Tickets of gateways or domains no longer used.
		{`DELETE FROM push_tickets WHERE updated < ?`, now.Add(-pushTicketAge).Unix()},
	} {
		for range pruneBatches {
			res, err := s.execW(ctx, q.sql, q.arg)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n < pruneBatch {
				break
			}
		}
	}
	return nil
}

// PushTicket returns the ticket a gateway gave for domain, or "".
func (s *Store) PushTicket(ctx context.Context, gateway, domain string) (string, error) {
	var t string
	err := s.rdb.QueryRowContext(ctx, `SELECT ticket FROM push_tickets WHERE gateway = ? AND domain = ?`, gateway, domain).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return t, err
}

// SetPushTicket keeps the ticket a gateway gave for domain.
func (s *Store) SetPushTicket(ctx context.Context, gateway, domain, ticket string, now time.Time) error {
	_, err := s.execW(ctx, `INSERT INTO push_tickets(gateway, domain, ticket, updated) VALUES (?, ?, ?, ?)
		ON CONFLICT(gateway, domain) DO UPDATE SET ticket = excluded.ticket, updated = excluded.updated`,
		// When it was last renewed, for pruning: rounded down, a ticket
		// unused for pushTicketAge goes at worst a second early, and the
		// next request goes without one and gets a new one.
		gateway, domain, ticket, now.Unix())
	return err
}

// PushOutboxSize returns the number of devices waiting for a wake-up.
func (s *Store) PushOutboxSize(ctx context.Context) (int, error) {
	var n int
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM push_outbox`).Scan(&n)
	return n, err
}
