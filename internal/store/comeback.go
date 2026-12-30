package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// Return is what brings a person who moved to another post office back to an
// address they left here (section 6.8).
type Return struct {
	Registration          // Record, DeviceID, Prekeys, Proof, Account, Places and NameGrant, and the hosted domain with its limit
	Version      uint64   // of Record: the one after the last version of the address
	Devices      [][]byte // the devices of Record that are not revoked
}

// ComeBack gives an address back to the person who left it and has none
// here now. Everything kept under the person counts on; the versions of the
// address and its key transparency history go on after the last one.
//
// The address takes a place of the account that registers it, of the kind
// it had if the account is the same. If the place it gave up is still held
// for it, it takes that one. With the operator's grant beyond the limits it
// takes none, and the one still held comes back when it would have.
//
// The device that registers starts with the prekeys it sends: letters that
// still wait here for its former ones go back as lost, and their senders'
// apps seal them again. Those of the other devices stay.
//
// It fails with ErrConflict if the person has an address here, or a deletion
// or a rebind waits; and with the errors of a registration.
func (s *Store) ComeBack(ctx context.Context, r Return, now time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		tx := w.tx
		if err := useProofTx(ctx, tx, r.Proof, now); err != nil {
			return err
		}
		person, err := personTx(ctx, tx, r.Address)
		if err != nil {
			return err
		}
		rows, err := addressesOf(ctx, tx, person)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(rows, func(a AddressRow) bool { return a.Address == r.Address })
		if i < 0 || !rows[0].Left() || rows[i].Version+1 != r.Version {
			return ErrConflict
		}
		last := rows[0] // the address the person had here last, with the devices and what waits for them
		var busy int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM reg_rebinds WHERE address = ? AND state = ?) + (SELECT COUNT(*) FROM address_deletions WHERE person = ?)`,
			last.Address, RebindPending, person).Scan(&busy); err != nil {
			return err
		}
		if busy > 0 {
			return ErrConflict
		}
		if r.HostedDomain != "" {
			if err := w.roomForReturn(AddressChange{To: r.Address, HostedDomain: r.HostedDomain, MaxHostedAddresses: r.MaxHostedAddresses}); err != nil {
				return err
			}
		}
		beyond, err := useNameGrant(ctx, tx, r.NameGrant, now)
		if err != nil {
			return err
		}
		if r.Account != nil {
			if err := w.placeAgain(person, r.Registration, last.LeftAt, beyond, now); err != nil {
				return err
			}
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE addresses SET version = ?, record = ?, left_at = 0 WHERE address = ?`, []any{r.Version, r.Record, r.Address}},
			{`DELETE FROM address_left WHERE address = ?`, []any{r.Address}},
			// The devices stay, and the change that led away is not
			// answered again.
			{`UPDATE address_people SET forget_at = 0, last_change = NULL WHERE person = ?`, []any{person}},
			{`INSERT INTO record_history(address, version, record, stored) VALUES (?, ?, ?, ?)`, []any{r.Address, r.Version, r.Record, now.Unix()}},
			// The settings start anew, as at a registration.
			{`DELETE FROM address_settings WHERE address IN (?, ?)`, []any{last.Address, r.Address}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		if err := s.ktRecordAdded(ctx, tx, r.Address, r.Version, r.Record, RecordChanged, now); err != nil {
			return err
		}
		old, err := devicesTx(ctx, tx, last.Address)
		if err != nil {
			return err
		}
		gone := slices.DeleteFunc(old, func(id []byte) bool {
			stays := func(d []byte) bool { return bytes.Equal(d, id) }
			return !bytes.Equal(id, r.DeviceID) && slices.ContainsFunc(r.Devices, stays)
		})
		if err := w.removeDevices(gone); err != nil {
			return err
		}
		if last.Address != r.Address {
			if err := w.moveMailbox(last.Address, r.Address); err != nil {
				return err
			}
		}
		for _, id := range r.Devices {
			if err := registerDevice(ctx, tx, id, r.Address); err != nil {
				return err
			}
		}
		return addPrekeysTx(ctx, tx, r.Prekeys, r.MaxOneTime)
	})
}

// placeAgain takes a place for an address its person left at left and comes
// back to, in the name of the account that registers it now.
func (w *wtx) placeAgain(person string, r Registration, left int64, beyond bool, now time.Time) error {
	var account []byte
	place := placeAccount
	err := w.tx.QueryRowContext(w.ctx, `SELECT account, place FROM reg_address_accounts WHERE address = ?`, person).Scan(&account, &place)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	switch {
	case beyond:
		place = placeNone
	case account != nil && bytes.Equal(account, r.Account):
		// The place given up when the person left, if it has not come back
		// yet: it was never empty.
		if _, err := w.tx.ExecContext(w.ctx, `DELETE FROM reg_places_freed WHERE rowid IN (
				SELECT rowid FROM reg_places_freed WHERE account = ? AND place = ? AND at = ? AND back > ? LIMIT 1)`,
			account, place, left, now.Unix()); err != nil {
			return err
		}
	default:
		place = placeAccount
		if r.HostedDomain != "" {
			owner, err := hostedOwnerTx(w.ctx, w.tx, r.HostedDomain)
			if err != nil {
				return err
			}
			if own, err := ownedBy(w.ctx, w.tx, owner, r.Account); err != nil {
				return err
			} else if own {
				place = placeOwnDomain
			}
		}
	}
	if _, err := w.tx.ExecContext(w.ctx, `DELETE FROM reg_address_accounts WHERE address = ?`, person); err != nil {
		return err
	}
	return usePlace(w.ctx, w.tx, person, r.Account, place, r.Places, now)
}
