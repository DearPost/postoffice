package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// Deleting an address (PROTOCOL.md, section 6.9): a device asks, the
// deletion waits, and any active device can cancel it until then.

// Deletion is a deletion that waits.
type Deletion struct {
	At time.Time // when the address is deleted
	// PlaceAt is when its place comes back to the account, the zero time
	// if it holds none.
	PlaceAt time.Time
}

func readDeletion(ctx context.Context, q rowQuerier, person string) (d Deletion, asked time.Time, err error) {
	var at, ask, place int64
	if err := q.QueryRowContext(ctx, `SELECT at, asked, place_at FROM address_deletions WHERE person = ?`, person).Scan(&at, &ask, &place); err != nil {
		return Deletion{}, time.Time{}, err
	}
	d.At = time.Unix(at, 0)
	if place != 0 {
		d.PlaceAt = time.Unix(place, 0)
	}
	return d, time.Unix(ask, 0), nil
}

// AskDeletion records that a person wants the address deleted at, and
// warns the other devices: each that has not fetched the item after a while
// gets a visible notice (notices.go). If a deletion waits already, its times stay and
// nobody is told again. It fails with ErrConflict while a rebind is on
// hold, and with ErrNotFound if the person has nothing here.
func (s *Store) AskDeletion(ctx context.Context, person string, at time.Time, f Freeing, notice Item, address string, devices [][]byte, now time.Time) (Deletion, error) {
	var d Deletion
	err := s.wtx(ctx, func(w *wtx) error {
		rows, err := addressesOf(ctx, w.tx, person)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return ErrNotFound
		}
		d, _, err = readDeletion(ctx, w.tx, person)
		if err == nil || !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		for _, r := range rows {
			var n int
			if err := w.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_rebinds WHERE address = ? AND state = ?`, r.Address, RebindPending).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return ErrConflict
			}
		}
		account, _, back, err := w.placeBack(person, f, at, now)
		if err != nil {
			return err
		}
		d = Deletion{At: time.Unix(at.Unix(), 0)}
		placeAt := int64(0)
		if account != nil {
			placeAt = back.Unix()
			d.PlaceAt = time.Unix(placeAt, 0)
		}
		if _, err := w.tx.ExecContext(ctx, `INSERT INTO address_deletions(person, at, asked, place_at) VALUES (?, ?, ?, ?)`, person, at.Unix(), now.Unix(), placeAt); err != nil {
			return err
		}
		notice.Warns = true
		return w.putNotice(notice, address, devices)
	})
	return d, err
}

// CancelDeletion keeps the address after all, and tells the other devices.
// It reports whether a deletion waited.
func (s *Store) CancelDeletion(ctx context.Context, person string, notice Item, address string, devices [][]byte) (bool, error) {
	waited := false
	err := s.wtx(ctx, func(w *wtx) error {
		res, err := w.tx.ExecContext(ctx, `DELETE FROM address_deletions WHERE person = ?`, person)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if waited = n > 0; !waited {
			return nil
		}
		// The item may be stored under another address the person left than
		// the one this request is made for.
		rows, err := addressesOf(ctx, w.tx, person)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if err := w.warnedInTime(KindAddress, r.Address); err != nil {
				return err
			}
		}
		return w.putNotice(notice, address, devices)
	})
	return waited, err
}

// DeletionAt returns the deletion of a person's address that waits, or the
// zero value if nobody asked for one.
func (s *Store) DeletionAt(ctx context.Context, person string) (Deletion, error) {
	d, _, err := readDeletion(ctx, s.rdb, person)
	if errors.Is(err, sql.ErrNoRows) {
		return Deletion{}, nil
	}
	return d, err
}

// DueDeletions lists people whose deletion is due. A person with a rebind
// on hold is left out: either the rebind ends the deletion, or its cancel
// lets it go on.
func (s *Store) DueDeletions(ctx context.Context, now time.Time, limit int) ([]string, error) {
	return s.people(ctx, `SELECT d.person FROM address_deletions d WHERE d.at <= ? AND NOT EXISTS (
			SELECT 1 FROM reg_rebinds r WHERE r.state = 'pending' AND (r.address = d.person
				OR r.address IN (SELECT a.address FROM addresses a WHERE a.person = d.person AND a.person != '')))
		ORDER BY d.at LIMIT ?`, now.Unix(), limit)
}

// Deleted is what a deletion changed for the running office.
type Deleted struct {
	Addresses []string // every address the person had here
	Domains   []string // hosted domains whose claim was dropped
}

// DeletePerson deletes everything kept for a person whose deletion is due,
// in one transaction:
//
//   - the records and their versions, the devices with their prekeys and
//     push handles, the settings, the blocks, the rebinds, the pointers,
//     the link to the account, the counts (standing: the keyed hashes the
//     caller gives), and what the log keeps outside the tree;
//   - envelopes that still wait go back to their senders (ReasonClosed);
//   - of the domains the person hosts, one with open addresses of other
//     people is served as before under a random name in place of the owner,
//     and the other claims go.
//
// What stays are issued_names and reg_skeletons, the leaves of the log, and
// per account, for as long as they count, address_changes and the time its
// place comes back (reg_places_freed): the one the device was told, or 30
// days from the request if the address was reported since. What the person
// sent stays until it expires, with its charge, as for anyone.
//
// It does nothing if the deletion was cancelled, or a rebind came.
func (s *Store) DeletePerson(ctx context.Context, person string, f Freeing, now time.Time) (Deleted, error) {
	var d Deleted
	err := s.wtx(ctx, func(w *wtx) error {
		d = Deleted{}
		tx := w.tx
		del, asked, err := readDeletion(ctx, tx, person)
		if errors.Is(err, sql.ErrNoRows) || err == nil && del.At.After(now) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM address_deletions WHERE person = ?`, person); err != nil {
			return err
		}
		rows, err := addressesOf(ctx, tx, person)
		if err != nil {
			return err
		}
		for _, r := range rows {
			var pending int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_rebinds WHERE address = ? AND state = ?`, r.Address, RebindPending).Scan(&pending); err != nil {
				return err
			}
			if pending > 0 {
				return ErrConflict
			}
		}
		if !del.PlaceAt.IsZero() {
			var account []byte
			var place int
			if err := tx.QueryRowContext(ctx, `SELECT account, place FROM reg_address_accounts WHERE address = ?`, person).Scan(&account, &place); err != nil {
				return err
			}
			back, err := f.heldBack(ctx, tx, del.PlaceAt, asked, now)
			if err != nil {
				return err
			}
			if err := w.freePlace(account, place, asked, back); err != nil {
				return err
			}
		}
		for _, r := range rows {
			if err := w.deleteAddress(r.Address, now); err != nil {
				return err
			}
			d.Addresses = append(d.Addresses, r.Address)
		}
		if err := w.dropUploads(person); err != nil {
			return err
		}
		if d.Domains, err = w.disownDomains(person); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM blocks WHERE address = ?`,
			`DELETE FROM reg_address_accounts WHERE address = ?`,
			`DELETE FROM address_people WHERE person = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, person); err != nil {
				return err
			}
		}
		// Without an account the counts are the person's own.
		for _, q := range []string{
			`DELETE FROM reg_claim_adds WHERE account = ?`,
			`DELETE FROM address_changes WHERE account = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, []byte("address:"+person)); err != nil {
				return err
			}
		}
		for _, h := range f.Standing {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sender_standing WHERE sender = ?`, h); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Deleted{}, err
	}
	return d, nil
}

// deleteAddress deletes what is kept under one address.
func (w *wtx) deleteAddress(address string, now time.Time) error {
	if err := w.closeItems(address, now); err != nil {
		return err
	}
	ids, err := devicesTx(w.ctx, w.tx, address)
	if err != nil {
		return err
	}
	if err := w.removeDevices(ids); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM addresses WHERE address = ?`,
		`DELETE FROM record_history WHERE address = ?`,
		`DELETE FROM address_left WHERE address = ?`,
		`DELETE FROM address_settings WHERE address = ?`,
		`DELETE FROM reg_rebinds WHERE address = ?`,
		`DELETE FROM reg_moves WHERE address = ?`,
		`DELETE FROM reg_hosted_addresses WHERE address = ?`,
		`DELETE FROM kt_inbox WHERE address = ?`,
		`DELETE FROM kt_stuck WHERE address = ?`,
		`DELETE FROM kt_former_devices WHERE address = ?`,
		`UPDATE kt_queue SET address = NULL WHERE address = ?`,
	} {
		if _, err := w.tx.ExecContext(w.ctx, q, address); err != nil {
			return err
		}
	}
	return nil
}

// disownDomains ends a person's part in the domains they host, and returns
// those whose claim was dropped.
func (w *wtx) disownDomains(person string) (dropped []string, err error) {
	ctx, tx := w.ctx, w.tx
	rows, err := tx.QueryContext(ctx, `SELECT domain, state FROM reg_domains WHERE owner = ?`, person)
	if err != nil {
		return nil, err
	}
	type claim struct{ domain, state string }
	var claims []claim
	for rows.Next() {
		var c claim
		if err := rows.Scan(&c.domain, &c.state); err != nil {
			rows.Close()
			return nil, err
		}
		claims = append(claims, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, c := range claims {
		n := 0
		if c.state != DomainPending {
			// The person's own addresses are gone already.
			if n, err = openHosted(ctx, tx, c.domain, person); err != nil {
				return nil, err
			}
		}
		queries := []string{
			`DELETE FROM reg_grants WHERE domain = ?1 AND owner = ?2`,
			`DELETE FROM reg_domains WHERE domain = ?1 AND owner = ?2`,
		}
		nobody := ""
		if n > 0 {
			id := make([]byte, 16)
			rand.Read(id)
			nobody = hex.EncodeToString(id) // no address: it has no "@"
			queries = []string{
				`DELETE FROM reg_grants WHERE domain = ?1 AND owner = ?2`,
				`UPDATE reg_domains SET owner = ?3, rev = rev + 1 WHERE domain = ?1 AND owner = ?2`,
				`UPDATE reg_hosted_addresses SET owner = ?3 WHERE domain = ?1 AND owner = ?2`,
			}
		} else {
			dropped = append(dropped, c.domain)
		}
		for _, q := range queries {
			args := []any{c.domain, person}
			if nobody != "" && q != queries[0] {
				args = append(args, nobody)
			}
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				return nil, err
			}
		}
	}
	// Addresses they gave out on a domain that is not theirs any more, or
	// that nobody has an address on now, name nobody either.
	_, err = tx.ExecContext(ctx, `UPDATE reg_hosted_addresses SET owner = lower(hex(randomblob(16))) WHERE owner = ?`, person)
	return dropped, err
}
