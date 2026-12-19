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

// AskDeletion records that a person wants the address deleted at, and
// tells the other devices. If a deletion waits already, its time stays and
// nobody is told again. It fails with ErrConflict while a rebind is on
// hold, and with ErrNotFound if the person has nothing here.
func (s *Store) AskDeletion(ctx context.Context, person string, at time.Time, notice Item, address string, devices [][]byte) (time.Time, error) {
	var when int64
	err := s.wtx(ctx, func(w *wtx) error {
		rows, err := addressesOf(ctx, w.tx, person)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return ErrNotFound
		}
		err = w.tx.QueryRowContext(ctx, `SELECT at FROM address_deletions WHERE person = ?`, person).Scan(&when)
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
		when = at.Unix()
		if _, err := w.tx.ExecContext(ctx, `INSERT INTO address_deletions(person, at) VALUES (?, ?)`, person, when); err != nil {
			return err
		}
		return w.putNotice(notice, address, devices)
	})
	return time.Unix(when, 0), err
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
		return w.putNotice(notice, address, devices)
	})
	return waited, err
}

// DeletionAt returns when the address of a person will be deleted, or the
// zero time if nobody asked.
func (s *Store) DeletionAt(ctx context.Context, person string) (time.Time, error) {
	var at int64
	err := s.rdb.QueryRowContext(ctx, `SELECT at FROM address_deletions WHERE person = ?`, person).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return time.Unix(at, 0), err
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
// per account reg_accounts and address_changes. What the person sent stays
// until it expires, with its charge, as for anyone.
//
// It does nothing if the deletion was cancelled, or a rebind came.
func (s *Store) DeletePerson(ctx context.Context, person string, standing [][]byte, now time.Time) (Deleted, error) {
	var d Deleted
	err := s.wtx(ctx, func(w *wtx) error {
		d = Deleted{}
		tx := w.tx
		res, err := tx.ExecContext(ctx, `DELETE FROM address_deletions WHERE person = ? AND at <= ?`, person, now.Unix())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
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
		if _, err := tx.ExecContext(ctx, `DELETE FROM reg_claim_adds WHERE account = ?`, []byte("address:"+person)); err != nil {
			return err
		}
		for _, h := range standing {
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
	return dropped, nil
}
