package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// Changing the address (PROTOCOL.md, section 6.8).
//
// A person is who holds the identity key; the address only says where
// letters go. The first address a person had at this post office names the
// person here (AddressRow.Person) for as long as they stay. A change
// therefore moves only what says where letters go, and leaves everything
// that is counted for or held for the person where it is, so that it can
// neither be shed nor forgotten. What each table does:
//
//	follows the address (its rows are updated by ChangeAddress)
//	  devices, items, item_pending   the devices and what waits for them;
//	                                 prekeys, prekey_state, push_handles and
//	                                 push_outbox name only devices
//	  address_settings               replaced by the settings of the change
//	  reg_rebinds                    the time of the last cancelled rebind
//	stays under the person (the first address here)
//	  blocks, reg_address_accounts, reg_domains.owner, reg_grants.owner,
//	  reg_hosted_addresses.owner, reg_claim_adds, address_deletions,
//	  sender_standing and seen_hashes (by keyed hash), and as the sender:
//	  items.sender, unfinished uploads, cache_charges, cache_repeats,
//	  uploads_finished, outbox_returns
//	stays with the address left, for proofs and for good
//	  addresses, record_history, kt_versions and the rest of the log,
//	  kt_former_devices, issued_names, reg_skeletons, reg_hosted_addresses,
//	  reg_moves; new: address_left
//
// What the office keeps in memory follows the same rule (office/person.go).
// What a deletion does with each is said at DeletePerson (delete.go).

// KindAddress is the kind of the items that tell the devices of a person
// what happened to the address.
const KindAddress = "address"

// ErrChangeLimit means the account used up its changes of address of the
// kind asked for: those to a new name, or those to a new name on a domain
// the person hosts here, which are counted apart.
var ErrChangeLimit = errors.New("store: the account reached its limit of address changes")

// AddressRow is an address this post office issued and did not delete.
type AddressRow struct {
	Address string
	Record  []byte
	Version uint64
	// Person names who the address belongs to: the first address the
	// person had here, the address itself if it never changed.
	Person string
	// LeftAt is when the person left the address (Unix time); 0 if it is
	// the person's address.
	LeftAt int64
}

// Left reports whether the person left the address.
func (r AddressRow) Left() bool { return r.LeftAt != 0 }

// Address returns an address with its current or last record.
func (s *Store) Address(ctx context.Context, address string) (AddressRow, error) {
	r := AddressRow{Address: address}
	err := s.rs.record.QueryRowContext(ctx, address).Scan(&r.Record, &r.Version, &r.Person, &r.LeftAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if r.Person == "" {
		r.Person = address
	}
	return r, err
}

// PersonOf returns the name under which everything is kept for the person
// of an address: the first address they had here, or the address itself if
// it never changed or is not known here.
func (s *Store) PersonOf(ctx context.Context, address string) (string, error) {
	var p string
	err := s.rs.personOf.QueryRowContext(ctx, address).Scan(&p)
	if errors.Is(err, sql.ErrNoRows) {
		return address, nil
	}
	return p, err
}

// AddressesOf returns the addresses of a person, without their records:
// the one they have, if they have one here, then those they left, newest
// first. person is a name PersonOf returned.
func (s *Store) AddressesOf(ctx context.Context, person string) ([]AddressRow, error) {
	return addressesOf(ctx, s.rdb, person)
}

func addressesOf(ctx context.Context, q querier, person string) ([]AddressRow, error) {
	rows, err := q.QueryContext(ctx, `SELECT address, version, person, left_at FROM addresses WHERE person = ?1 AND person != ''
		UNION SELECT address, version, person, left_at FROM addresses WHERE address = ?1 AND person = ''`, person)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AddressRow
	for rows.Next() {
		var r AddressRow
		if err := rows.Scan(&r.Address, &r.Version, &r.Person, &r.LeftAt); err != nil {
			return nil, err
		}
		r.Person = person
		out = append(out, r)
	}
	slices.SortStableFunc(out, func(a, b AddressRow) int {
		switch {
		case a.Left() != b.Left():
			if b.Left() {
				return -1
			}
			return 1
		case a.LeftAt != b.LeftAt:
			return int(b.LeftAt - a.LeftAt)
		}
		return 0
	})
	return out, rows.Err()
}

// homeSQL finds the address the person of an address has here now, empty
// if the person moved to another post office. There is no row for an
// address whose person never changed, or that is not known here.
const homeSQL = `SELECT CASE WHEN a.left_at = 0 THEN a.address ELSE
	COALESCE((SELECT b.address FROM addresses b WHERE b.person = a.person AND b.person != '' AND b.left_at = 0), '') END
	FROM addresses a WHERE a.address = ? AND a.person != ''`

// home runs homeSQL: cur is the address the person of address has here,
// "" if none; known tells whether this store has the address.
func home(ctx context.Context, q rowQuerier, st *sql.Stmt, address string) (cur string, known bool, err error) {
	err = st.QueryRowContext(ctx, address).Scan(&cur)
	if !errors.Is(err, sql.ErrNoRows) {
		return cur, err == nil, err
	}
	var x int
	err = q.QueryRowContext(ctx, `SELECT 1 FROM addresses WHERE address = ?`, address).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return address, err == nil, err
}

// CurrentAddress returns the address a person has here now, given any of
// their addresses, or ErrNotFound if they have none: the address is not
// known here, or the person moved to another post office.
func (s *Store) CurrentAddress(ctx context.Context, address string) (string, error) {
	cur, _, err := home(ctx, s.rdb, s.rs.homeOf, address)
	if err == nil && cur == "" {
		err = ErrNotFound
	}
	return cur, err
}

// Deleted reports whether an address was issued here and deleted: the hash
// of its name is all that is left (PROTOCOL.md, section 6.9).
func (s *Store) Deleted(ctx context.Context, address string) (bool, error) {
	if _, known, err := home(ctx, s.rdb, s.rs.homeOf, address); err != nil || known {
		return false, err
	}
	return nameIssued(ctx, s.rdb, address)
}

// knownTx reports whether something may still be kept under an address:
// not once it was deleted. inUseTx also says no for one its person left.
func knownTx(ctx context.Context, tx *sql.Tx, address string) (bool, error) {
	_, known, err := addressState(ctx, tx, address)
	return known, err
}

func inUseTx(ctx context.Context, tx *sql.Tx, address string) (bool, error) {
	left, known, err := addressState(ctx, tx, address)
	return known && !left, err
}

// addressState looks an address up. One this store never issued counts as
// known: tests and other components keep their own.
func addressState(ctx context.Context, tx *sql.Tx, address string) (left, known bool, err error) {
	var at int64
	err = tx.QueryRowContext(ctx, `SELECT left_at FROM addresses WHERE address = ?`, address).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		gone, err := nameIssued(ctx, tx, address)
		return false, !gone, err
	}
	return at != 0, true, err
}

// placeOf returns the address an item for address is stored under: the
// one its person has now, so that an item that was on its way while the
// person changed the address reaches the devices. For someone who moved to
// another post office it is the address left, whose devices take what still
// arrives. gone means the address was deleted: nobody is left to give the
// item to. An address this store never issued (items of tests and of
// components that keep their own addresses) is kept.
func (w *wtx) placeOf(address string) (place string, gone bool, err error) {
	cur, known, err := home(w.ctx, w.tx, w.tx.StmtContext(w.ctx, w.s.ws.homeOf), address)
	switch {
	case err != nil:
		return "", false, err
	case !known:
		gone, err = nameIssued(w.ctx, w.tx, address)
		return address, gone, err
	case cur == "":
		return address, false, nil
	}
	return cur, false, nil
}

func nameIssued(ctx context.Context, q rowQuerier, address string) (bool, error) {
	h := sha256.Sum256([]byte(address))
	var x int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM issued_names WHERE hash = ?`, h[:]).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// LeftPointer returns the move pointer of an address the person left and
// whether it is shown to whoever asks; ErrNotFound for any other address.
func (s *Store) LeftPointer(ctx context.Context, address string) (pointer []byte, show bool, err error) {
	err = s.rs.leftPointer.QueryRowContext(ctx, address).Scan(&pointer, &show)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrNotFound
	}
	return pointer, show, err
}

// LastChange returns the SHA-256 of the body of a person's last change, or
// nil.
func (s *Store) LastChange(ctx context.Context, person string) ([]byte, error) {
	var h []byte
	err := s.rdb.QueryRowContext(ctx, `SELECT last_change FROM address_people WHERE person = ?`, person).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return h, err
}

// ChangesMade returns how many changes of address to a new name count
// against a person: those of the registration account, or the person's own
// without one. Changes to a new name on a domain the person hosts here are
// counted apart (OwnDomainChangesMade).
func (s *Store) ChangesMade(ctx context.Context, person string) (int, error) {
	c, _, err := changesMade(ctx, s.rdb, person)
	return c.others, err
}

// OwnDomainChangesMade returns how many changes to a new name on a domain
// the person hosts here count against them, counted like ChangesMade.
func (s *Store) OwnDomainChangesMade(ctx context.Context, person string) (int, error) {
	c, _, err := changesMade(ctx, s.rdb, person)
	return c.ownDomain, err
}

// changeCounts are the two numbers of changes of a person (section 6.8).
type changeCounts struct {
	others    int // to a new name anywhere but on a domain the person hosts here
	ownDomain int // to a new name on a domain the person hosts here
}

// changesMade also returns the account the changes are counted under, nil
// for a person without one.
func changesMade(ctx context.Context, q rowQuerier, person string) (changeCounts, []byte, error) {
	var account []byte
	err := q.QueryRowContext(ctx, `SELECT account FROM reg_address_accounts WHERE address = ?`, person).Scan(&account)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return changeCounts{}, nil, err
	}
	var c changeCounts
	if account != nil {
		err = q.QueryRowContext(ctx, `SELECT changes, own_domain_changes FROM address_changes WHERE account = ?`, account).Scan(&c.others, &c.ownDomain)
	} else {
		err = q.QueryRowContext(ctx, `SELECT changes, own_domain_changes FROM address_people WHERE person = ?`, person).Scan(&c.others, &c.ownDomain)
	}
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return c, account, err
}

// countChange counts one change against a person, within limit (below 0:
// none): one to a new name on a domain the person hosts here if ownDomain,
// any other to a new name otherwise.
func (w *wtx) countChange(person string, limit int, ownDomain bool) error {
	c, account, err := changesMade(w.ctx, w.tx, person)
	if err != nil {
		return err
	}
	n, others, own := c.others, 1, 0
	if ownDomain {
		n, others, own = c.ownDomain, 0, 1
	}
	if limit >= 0 && n >= limit {
		return ErrChangeLimit
	}
	if account != nil {
		_, err = w.tx.ExecContext(w.ctx, `INSERT INTO address_changes(account, changes, own_domain_changes) VALUES (?, ?, ?)
			ON CONFLICT(account) DO UPDATE SET changes = changes + excluded.changes, own_domain_changes = own_domain_changes + excluded.own_domain_changes`,
			account, others, own)
		return err
	}
	_, err = w.tx.ExecContext(w.ctx, `UPDATE address_people SET changes = changes + ?, own_domain_changes = own_domain_changes + ? WHERE person = ?`, others, own, person)
	return err
}

// Leaving is what every change records about the address left.
type Leaving struct {
	Address string
	Version uint64 // the version of its record; another one is ErrConflict
	Pointer []byte // the signed move pointer
	Issued  int64
	Show    bool
	Body    []byte // SHA-256 of the body of the change
	// Notice tells the person's other devices (Kind, Address and Size are
	// filled in).
	Notice  Item
	Devices [][]byte
}

// AddressChange is a change to another address at this post office.
type AddressChange struct {
	Leaving
	To      string
	Record  []byte
	Version uint64 // of Record: 1, or for an address taken back the one after its last
	// Settings, if set, are the settings of the new address; otherwise it
	// starts with the defaults.
	Settings *Settings
	Limit    int // changes to a new name per account; below 0: none
	// OwnDomainLimit is the limit of changes to a new name on a domain the
	// person hosts here, which are counted apart; below 0: none.
	OwnDomainLimit int

	// For an address the person does not take back, as in a Registration.
	NameHash           []byte
	Skeleton           []byte
	GrantHash          []byte
	HostedDomain       string // also for an address taken back
	MaxHostedAddresses int
	NameGrant          *NameGrant
}

// leaveAddress marks an address left and remembers the change. It fails with
// ErrConflict if the record changed since it was read, a rebind is on hold
// or a deletion waits, and returns the person.
func (w *wtx) leaveAddress(l Leaving, now time.Time) (string, error) {
	ctx, tx := w.ctx, w.tx
	var person string
	var version uint64
	var left int64
	err := tx.QueryRowContext(ctx, `SELECT version, person, left_at FROM addresses WHERE address = ?`, l.Address).Scan(&version, &person, &left)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (left != 0 || version != l.Version) {
		return "", ErrConflict
	}
	if err != nil {
		return "", err
	}
	if person == "" {
		person = l.Address
	}
	var busy int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM reg_rebinds WHERE address = ? AND state = ?) + (SELECT COUNT(*) FROM address_deletions WHERE person = ?)`,
		l.Address, RebindPending, person).Scan(&busy); err != nil {
		return "", err
	}
	if busy > 0 {
		return "", ErrConflict
	}
	show := 0
	if l.Show {
		show = 1
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		// left_at grows with every change of a person, also within one
		// second: it orders the addresses they left.
		{`UPDATE addresses SET person = ?1, left_at = MAX(?2, (SELECT COALESCE(MAX(left_at), 0) + 1 FROM addresses WHERE person = ?1)) WHERE address = ?3`,
			[]any{person, now.Unix(), l.Address}},
		{`INSERT INTO address_left(address, pointer, issued, show) VALUES (?, ?, ?, ?)`, []any{l.Address, l.Pointer, l.Issued, show}},
		{`INSERT INTO address_people(person, last_change) VALUES (?, ?) ON CONFLICT(person) DO UPDATE SET last_change = excluded.last_change`, []any{person, l.Body}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return "", err
		}
	}
	// Letters of uploads that are not finished are sealed under the
	// certificate for the address left: the client seals them again.
	return person, w.dropUploads(person)
}

// dropUploads deletes the unfinished resumable uploads of a sender. One a
// request is writing just now stays; its request ends it.
func (w *wtx) dropUploads(sender string) error {
	rows, err := w.tx.QueryContext(w.ctx, `SELECT ref FROM items WHERE kind = ? AND address = ? AND state = ?`, KindUpload, sender, stateUploading)
	if err != nil {
		return err
	}
	var refs []int64
	for rows.Next() {
		var ref int64
		if err := rows.Scan(&ref); err != nil {
			rows.Close()
			return err
		}
		refs = append(refs, ref)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, ref := range refs {
		if w.claimForDelete(ref) {
			if err := w.dropUnready(ref); err != nil {
				return err
			}
		}
	}
	return nil
}

// itemKinds are the kinds of items that wait for the devices of an
// address. Every query names them, so that it uses the key (kind, address,
// id) of items and item_pending.
const itemKinds = `('envelope', 'return', 'rebind', 'domain', 'address')`

// ChangeAddress gives a person another address at this post office, in one
// transaction (see the top of this file). It fails with ErrConflict as
// leaveAddress does, or if an address to take back changed; with
// ErrChangeLimit, which an address taken back never gets; and with the
// errors of a registration: ErrNameTaken, ErrGrant and ErrDomainFull. A new
// name on a domain whose served claim is the person's own counts against
// OwnDomainLimit, any other against Limit.
func (s *Store) ChangeAddress(ctx context.Context, c AddressChange, now time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		tx := w.tx
		person, err := w.leaveAddress(c.Leaving, now)
		if err != nil {
			return err
		}
		// Taking back an address the person left uses up no name, and
		// does not count: it undoes a change (PROTOCOL.md, section 6.8).
		var owner string
		var left int64
		err = tx.QueryRowContext(ctx, `SELECT person, left_at FROM addresses WHERE address = ?`, c.To).Scan(&owner, &left)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if back := err == nil && owner == person && left != 0; !back {
			own, err := w.hostsDomain(person, c.HostedDomain)
			if err != nil {
				return err
			}
			limit := c.Limit
			if own {
				limit = c.OwnDomainLimit
			}
			if err := w.countChange(person, limit, own); err != nil {
				return err
			}
		}
		if err := w.takeName(c, person, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO record_history(address, version, record, stored) VALUES (?, ?, ?, ?)`, c.To, c.Version, c.Record, now.Unix()); err != nil {
			return err
		}
		if err := s.ktRecordAdded(ctx, tx, c.To, c.Version, c.Record, now); err != nil {
			return err
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE devices SET address = ? WHERE address = ?`, []any{c.To, c.Address}},
			{`UPDATE items SET address = ? WHERE kind IN ` + itemKinds + ` AND address = ?`, []any{c.To, c.Address}},
			{`UPDATE item_pending SET address = ? WHERE kind IN ` + itemKinds + ` AND address = ?`, []any{c.To, c.Address}},
			{`DELETE FROM address_settings WHERE address IN (?, ?)`, []any{c.Address, c.To}},
			{`UPDATE OR REPLACE reg_rebinds SET address = ? WHERE address = ?`, []any{c.To, c.Address}},
			// A push handle goes on working for the domain it was issued to.
			{`UPDATE push_handles SET domain = ? WHERE domain = '' AND device_id IN (SELECT device_id FROM devices WHERE address = ?)`, []any{domainOf(c.Address), c.To}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		if c.Settings != nil {
			if err := putSettingsTx(ctx, tx, c.To, *c.Settings); err != nil {
				return err
			}
		}
		return w.putNotice(c.Notice, c.To, c.Devices)
	})
}

// hostsDomain reports whether the served claim of a hosted domain is the
// person's own: a new name there uses up only a name of their own domain
// (section 6.8). A domain nobody serves now is ErrGrant, as its grant is.
func (w *wtx) hostsDomain(person, domain string) (bool, error) {
	if domain == "" {
		return false, nil
	}
	owner, err := hostedOwnerTx(w.ctx, w.tx, domain)
	return owner == person, err
}

// takeName makes the new address the person's: one they left before, or a
// new name by the rules of a registration. In both cases an address on a
// hosted domain needs room there.
func (w *wtx) takeName(c AddressChange, person string, now time.Time) error {
	ctx, tx := w.ctx, w.tx
	var owner string
	var left int64
	var version uint64
	err := tx.QueryRowContext(ctx, `SELECT version, person, left_at FROM addresses WHERE address = ?`, c.To).Scan(&version, &owner, &left)
	if err == nil {
		if owner != person {
			return ErrNameTaken
		}
		if left == 0 || version+1 != c.Version {
			return ErrConflict
		}
		if c.HostedDomain != "" {
			if err := w.roomForReturn(c); err != nil {
				return err
			}
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE addresses SET version = ?, record = ?, left_at = 0 WHERE address = ?`, []any{c.Version, c.Record, c.To}},
			{`DELETE FROM address_left WHERE address = ?`, []any{c.To}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if c.Version != 1 {
		return ErrConflict // an address to take back that was deleted meanwhile
	}
	if c.HostedDomain != "" {
		owner, err := checkGrantTx(ctx, tx, c.GrantHash, c.HostedDomain, c.To, c.MaxHostedAddresses, now)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM reg_grants WHERE hash = ?`, c.GrantHash); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO reg_hosted_addresses(address, domain, owner) VALUES (?, ?, ?)`, c.To, c.HostedDomain, owner); err != nil {
			return err
		}
	}
	if g := c.NameGrant; g != nil {
		code, err := nameGrantTx(ctx, tx, g.Name, now)
		if err != nil {
			return err
		}
		if code == nil || !hmac.Equal(code, g.Code) {
			return ErrNameTaken
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM reg_name_grants WHERE name = ?`, g.Name); err != nil {
			return err
		}
	}
	for _, q := range []struct {
		sql  string
		hash []byte
	}{
		{`INSERT OR IGNORE INTO issued_names(hash) VALUES (?)`, c.NameHash},
		{`INSERT OR IGNORE INTO reg_skeletons(hash) VALUES (?)`, c.Skeleton},
	} {
		res, err := tx.ExecContext(ctx, q.sql, q.hash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNameTaken
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO addresses(address, version, record, created, person) VALUES (?, 1, ?, ?, ?)`, c.To, c.Record, now.Unix(), person)
	return err
}

// roomForReturn checks that an address on a hosted domain may be taken
// back: its domain still belongs to the owner who gave it out and has room
// for one more.
func (w *wtx) roomForReturn(c AddressChange) error {
	var owner string
	var closed int64
	err := w.tx.QueryRowContext(w.ctx, `SELECT owner, closed FROM reg_hosted_addresses WHERE address = ? AND domain = ?`, c.To, c.HostedDomain).Scan(&owner, &closed)
	if errors.Is(err, sql.ErrNoRows) || err == nil && closed != 0 {
		return ErrGrant
	}
	if err != nil {
		return err
	}
	if cur, err := hostedOwnerTx(w.ctx, w.tx, c.HostedDomain); err != nil {
		return err
	} else if cur != owner {
		return ErrGrant
	}
	n, err := openHosted(w.ctx, w.tx, c.HostedDomain, owner)
	if err != nil {
		return err
	}
	if n >= c.MaxHostedAddresses {
		return ErrDomainFull
	}
	return nil
}

// openHosted counts the addresses an owner gave out on a hosted domain
// that are in use: neither closed nor left for another address.
func openHosted(ctx context.Context, q rowQuerier, domain, owner string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_hosted_addresses h WHERE h.domain = ? AND h.owner = ? AND h.closed = 0
		AND NOT EXISTS (SELECT 1 FROM addresses a WHERE a.address = h.address AND a.left_at != 0)`, domain, owner).Scan(&n)
	return n, err
}

// putNotice stores an item of kind address for devices of a person.
func (w *wtx) putNotice(it Item, address string, devices [][]byte) error {
	it.Kind, it.Address, it.Sender, it.Size = KindAddress, address, "", int64(len(it.Data))
	return w.putAlert(it, devices)
}

// MoveAway records that a person moved to another post office: the address
// keeps its last record and the pointer, and its devices take what still
// waits for them until forget (DueForget). It uses up no name, so it does
// not count as a change. It fails with ErrConflict as ChangeAddress does.
func (s *Store) MoveAway(ctx context.Context, l Leaving, forget, now time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		person, err := w.leaveAddress(l, now)
		if err != nil {
			return err
		}
		if _, err := w.tx.ExecContext(ctx, `UPDATE address_people SET forget_at = ? WHERE person = ?`, forget.Unix(), person); err != nil {
			return err
		}
		return w.putNotice(l.Notice, l.Address, l.Devices)
	})
}

// DueForget lists people who moved to another post office long enough ago.
func (s *Store) DueForget(ctx context.Context, now time.Time, limit int) ([]string, error) {
	return s.people(ctx, `SELECT person FROM address_people WHERE forget_at > 0 AND forget_at <= ? ORDER BY forget_at LIMIT ?`, now.Unix(), limit)
}

func (s *Store) people(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ForgetDevices removes the devices of a person who moved to another post
// office, what still waits for them, and the settings and blocks. It
// returns the address whose streams end. Envelopes no device took go back
// to their senders, who then find the pointer.
func (s *Store) ForgetDevices(ctx context.Context, person string, now time.Time) (address string, err error) {
	err = s.wtx(ctx, func(w *wtx) error {
		address = ""
		res, err := w.tx.ExecContext(ctx, `UPDATE address_people SET forget_at = 0 WHERE person = ? AND forget_at > 0 AND forget_at <= ?`, person, now.Unix())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		rows, err := addressesOf(ctx, w.tx, person)
		if err != nil {
			return err
		}
		for _, r := range rows {
			ids, err := devicesTx(ctx, w.tx, r.Address)
			if err != nil {
				return err
			}
			if len(ids) == 0 {
				continue
			}
			address = r.Address
			if err := w.closeItems(r.Address, now); err != nil {
				return err
			}
			if err := w.removeDevices(ids); err != nil {
				return err
			}
			if _, err := w.tx.ExecContext(ctx, `DELETE FROM address_settings WHERE address = ?`, r.Address); err != nil {
				return err
			}
		}
		if err := w.dropUploads(person); err != nil {
			return err
		}
		_, err = w.tx.ExecContext(ctx, `DELETE FROM blocks WHERE address = ?`, person)
		return err
	})
	return address, err
}

func devicesTx(ctx context.Context, tx *sql.Tx, address string) ([][]byte, error) {
	rows, err := tx.QueryContext(ctx, `SELECT device_id FROM devices WHERE address = ?`, address)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetMove stores the pointer of an address a person left and whether it is
// shown. to is the address the pointer names: while the person has an open
// address here, it must be that one (ErrConflict otherwise: another device
// changed it again). Of two pointers the one issued later stays.
// ErrNotFound means the address was not left.
func (s *Store) SetMove(ctx context.Context, address, to string, pointer []byte, issued int64, show bool) error {
	return s.wtx(ctx, func(w *wtx) error {
		var cur string
		var left int
		if err := w.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM address_left WHERE address = ?`, address).Scan(&left); err != nil {
			return err
		}
		if left == 0 {
			return ErrNotFound
		}
		if err := w.row(s.ws.homeOf, address).Scan(&cur); err != nil {
			return err
		}
		if cur != "" && cur != to {
			var closed int64
			err := w.tx.QueryRowContext(ctx, `SELECT closed FROM reg_hosted_addresses WHERE address = ?`, cur).Scan(&closed)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if closed == 0 {
				return ErrConflict
			}
		}
		on := 0
		if show {
			on = 1
		}
		_, err := w.tx.ExecContext(ctx, `UPDATE address_left SET
				pointer = CASE WHEN ?2 >= issued THEN ?3 ELSE pointer END,
				issued = MAX(issued, ?2), show = ?4 WHERE address = ?1`, address, issued, pointer, on)
		return err
	})
}

// RemoveMovePointer takes away the pointer of a closed address.
func (s *Store) RemoveMovePointer(ctx context.Context, address string) error {
	_, err := s.execW(ctx, `DELETE FROM reg_moves WHERE address = ?`, address)
	return err
}
