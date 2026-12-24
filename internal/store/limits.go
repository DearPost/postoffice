package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// The limits of a registration account (PROTOCOL.md, sections 6.8 and 9.1):
// how many addresses it holds, and how often a person changes the address.
// Neither is ever used up for good. What was used comes back by the same
// steps (stepWait), counted over the last year, so that the first two of
// them cover whatever happens to a person, and only somebody who takes name
// after name waits a year.

// limitYear is how far back the steps count. What is older counts for
// nothing and is forgotten (PruneRegistration).
const limitYear = 365 * 24 * time.Hour

// stepWaits are the steps: how long the first, the second and every
// further set of a year takes to come back.
var stepWaits = [...]time.Duration{7 * 24 * time.Hour, 30 * 24 * time.Hour, limitYear}

// stepWait returns how long it takes until what was used comes back, if
// before of the same kind were used in the year before it and set of them
// make a step.
func stepWait(before, set int) time.Duration {
	return stepWaits[min(before/max(set, 1), len(stepWaits)-1)]
}

// limitGrace is the least time a refusal names: what comes back at a
// deletion comes when the sweep makes it, a moment after its time.
const limitGrace = time.Minute

// LimitError is ErrAccountLimit or ErrChangeLimit with the time from which
// the same request passes; the zero time if none is known.
type LimitError struct {
	Err   error
	Until time.Time
}

func (e *LimitError) Error() string { return e.Err.Error() }
func (e *LimitError) Unwrap() error { return e.Err }

// Room is what a limit leaves.
type Room struct {
	Left int
	// Next is when more comes back, the zero time if nothing does: for
	// addresses the next place that has not come back yet, for changes the
	// next set while none is left.
	Next time.Time
}

func (r Room) refusal(err error) error { return &LimitError{Err: err, Until: r.Next} }

// ----- Changes of address (section 6.8) -----

// ChangeLimits are the changes to a new name a person has at once: on a
// domain they host here (OwnDomain), and anywhere else (Others). Below 0
// there is no limit, and nothing is counted.
type ChangeLimits struct{ Others, OwnDomain int }

func (l ChangeLimits) of(ownDomain bool) int {
	if ownDomain {
		return l.OwnDomain
	}
	return l.Others
}

// accountOf returns who the changes of a person count against, and the
// claims of domains: the registration account, or the person if there is
// none.
func accountOf(ctx context.Context, q rowQuerier, person string) ([]byte, error) {
	var account []byte
	err := q.QueryRowContext(ctx, `SELECT account FROM reg_address_accounts WHERE address = ?`, person).Scan(&account)
	if errors.Is(err, sql.ErrNoRows) {
		return []byte("address:" + person), nil
	}
	return account, err
}

// ChangesLeft returns how often a person may change the address to a new
// name now, on a domain they host here or anywhere else.
func (s *Store) ChangesLeft(ctx context.Context, person string, ownDomain bool, l ChangeLimits, now time.Time) (Room, error) {
	account, err := accountOf(ctx, s.rdb, person)
	if err != nil {
		return Room{}, err
	}
	r, _, err := changesLeft(ctx, s.rdb, account, ownDomain, l.of(ownDomain), now)
	return r, err
}

// changesLeft also returns how many changes of the current set were made.
// The last change says it all: how many of its set were used and, if it
// was the last one, when the next set comes.
func changesLeft(ctx context.Context, q rowQuerier, account []byte, ownDomain bool, limit int, now time.Time) (Room, int, error) {
	var used int
	var next int64
	err := q.QueryRowContext(ctx, `SELECT used, next FROM address_changes WHERE account = ? AND own_domain = ? AND at > ? ORDER BY at DESC, rowid DESC LIMIT 1`,
		account, ownDomain, now.Add(-limitYear).Unix()).Scan(&used, &next)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Room{}, 0, err
	}
	switch {
	case used < limit:
		return Room{Left: limit - used}, used, nil
	case next > now.Unix():
		return Room{Next: time.Unix(next, 0)}, used, nil
	}
	return Room{Left: limit}, 0, nil
}

// countChange counts one change against a person, or refuses it.
func (w *wtx) countChange(person string, l ChangeLimits, ownDomain bool, now time.Time) error {
	limit := l.of(ownDomain)
	if limit < 0 {
		return nil
	}
	account, err := accountOf(w.ctx, w.tx, person)
	if err != nil {
		return err
	}
	room, used, err := changesLeft(w.ctx, w.tx, account, ownDomain, limit, now)
	if err != nil {
		return err
	}
	if room.Left == 0 {
		return room.refusal(ErrChangeLimit)
	}
	used++
	next := int64(0)
	if used >= limit {
		var before int
		if err := w.tx.QueryRowContext(w.ctx, `SELECT COUNT(*) FROM address_changes WHERE account = ? AND own_domain = ? AND at > ?`,
			account, ownDomain, now.Add(-limitYear).Unix()).Scan(&before); err != nil {
			return err
		}
		next = now.Add(stepWait(before, limit)).Unix()
	}
	_, err = w.tx.ExecContext(w.ctx, `INSERT INTO address_changes(account, own_domain, at, used, next) VALUES (?, ?, ?, ?, ?)`, account, ownDomain, now.Unix(), used, next)
	return err
}

// ----- Places for addresses (sections 5.3 and 9.1) -----

// The places an address can hold (reg_address_accounts.place). An address
// keeps the kind it was registered with through every change: otherwise a
// change to a name on the person's own domain would free a place, and the
// name left stays theirs.
const (
	placeAccount   = 0 // one of the places of its account
	placeOwnDomain = 1 // one of those for addresses on domains the account hosts here
	placeNone      = 2 // none: the operator let it in beyond the limits (GrantNameAt)
)

// PlaceLimits are the addresses an account may hold: on domains hosted here
// for a person of the same account (OwnDomain), and any others (Account).
type PlaceLimits struct{ Account, OwnDomain int }

func (l PlaceLimits) of(place int) int {
	if place == placeOwnDomain {
		return l.OwnDomain
	}
	return l.Account
}

// countedReports is the standing from which an address counts as reported
// when its place is freed: a single report of an unwanted letter counts for
// 30 days, one of abuse for 60.
const countedReports = 0.25

// reportedWait is the least wait for the place of a reported address: a
// week would make deleting it a cheap way to shed the reports.
const reportedWait = 30 * 24 * time.Hour

// Freeing is what the store needs to free the place of an address.
type Freeing struct {
	Limits   PlaceLimits
	Standing [][]byte // the keyed hashes the reports about the person are counted under
}

// liveSQL is true for a row p of reg_address_accounts whose person has an
// address here, also a closed one or one that waits for its deletion.
const liveSQL = `(EXISTS (SELECT 1 FROM addresses a WHERE a.address = p.address AND a.person = '' AND a.left_at = 0)
	OR EXISTS (SELECT 1 FROM addresses a WHERE a.person = p.address AND a.person != '' AND a.left_at = 0))`

// AccountPlaces returns how many more addresses an account may register now
// (section 9.1): on domains hosted here for a person of the same account,
// or any others.
func (s *Store) AccountPlaces(ctx context.Context, account []byte, ownDomain bool, l PlaceLimits, now time.Time) (Room, error) {
	place := placeAccount
	if ownDomain {
		place = placeOwnDomain
	}
	return places(ctx, s.rdb, account, place, l.of(place), now)
}

func places(ctx context.Context, q querier, account []byte, place, limit int, now time.Time) (Room, error) {
	var live int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_address_accounts p WHERE p.account = ? AND p.place = ? AND `+liveSQL, account, place).Scan(&live); err != nil {
		return Room{}, err
	}
	rows, err := q.QueryContext(ctx, `SELECT 0, back FROM reg_places_freed WHERE account = ?1 AND place = ?2 AND back > ?3
		UNION ALL SELECT 1, d.place_at FROM address_deletions d JOIN reg_address_accounts p ON p.address = d.person
			WHERE p.account = ?1 AND p.place = ?2 AND d.place_at != 0`, account, place, now.Unix())
	if err != nil {
		return Room{}, err
	}
	defer rows.Close()
	used := live
	var back []int64
	for rows.Next() {
		var waiting bool // the address is live until its deletion
		var at int64
		if err := rows.Scan(&waiting, &at); err != nil {
			return Room{}, err
		}
		if !waiting {
			used++
		}
		back = append(back, max(at, now.Add(limitGrace).Unix()))
	}
	if err := rows.Err(); err != nil {
		return Room{}, err
	}
	// Normally the first to come back is the next one. An account over its
	// limit, which the operator may lower, waits for more of them.
	slices.Sort(back)
	r := Room{Left: max(0, limit-used)}
	if i := max(0, used-limit); i < len(back) {
		r.Next = time.Unix(back[i], 0)
	}
	return r, nil
}

// usePlace takes a place for a new address of an account.
func usePlace(ctx context.Context, tx *sql.Tx, address string, account []byte, place int, l PlaceLimits, now time.Time) error {
	if place != placeNone {
		room, err := places(ctx, tx, account, place, l.of(place), now)
		if err != nil {
			return err
		}
		if room.Left == 0 {
			return room.refusal(ErrAccountLimit)
		}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO reg_address_accounts(address, account, place) VALUES (?, ?, ?)`, address, account, place)
	return err
}

// ownedBy reports whether the owner of a hosted domain registered with an
// account: whoever hosts a domain gives out names nobody else could take,
// so the addresses of the same account there have limits of their own.
func ownedBy(ctx context.Context, q rowQuerier, owner string, account []byte) (bool, error) {
	if account == nil {
		return false, nil
	}
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_address_accounts WHERE address = ? AND account = ?`, owner, account).Scan(&n)
	return n > 0, err
}

// HostsDomainOf reports whether the served claim of a hosted domain belongs
// to a person who registered with an account.
func (s *Store) HostsDomainOf(ctx context.Context, domain string, account []byte) (bool, error) {
	var owner string
	err := s.rdb.QueryRowContext(ctx, `SELECT owner FROM reg_domains WHERE domain = ? AND state = ?`, domain, DomainActive).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return ownedBy(ctx, s.rdb, owner, account)
}

// placeBack returns when the place of a person comes back who gives up
// their address now, and under which account and kind it is held; account
// is nil if they hold none. The first set of places freed in a year comes
// back after a week, the second after 30 days, the others after a year
// (stepWait), and the place of a reported address after 30 days at least.
// It never comes back before earliest.
func (w *wtx) placeBack(person string, f Freeing, earliest, now time.Time) (account []byte, place int, back time.Time, err error) {
	err = w.tx.QueryRowContext(w.ctx, `SELECT p.account, p.place FROM reg_address_accounts p WHERE p.address = ? AND p.place != ? AND `+liveSQL, person, placeNone).Scan(&account, &place)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, time.Time{}, nil
	}
	if err != nil {
		return nil, 0, time.Time{}, err
	}
	// Those freed in the last year, and those whose deletion waits.
	var before int
	if err := w.tx.QueryRowContext(w.ctx, `SELECT (SELECT COUNT(*) FROM reg_places_freed WHERE account = ?1 AND place = ?2 AND at > ?3)
		+ (SELECT COUNT(*) FROM address_deletions d JOIN reg_address_accounts p ON p.address = d.person WHERE p.account = ?1 AND p.place = ?2 AND d.place_at != 0)`,
		account, place, now.Add(-limitYear).Unix()).Scan(&before); err != nil {
		return nil, 0, time.Time{}, err
	}
	back = later(earliest, now.Add(stepWait(before, f.Limits.of(place))))
	back, err = f.heldBack(w.ctx, w.tx, back, now, now)
	return account, place, back, err
}

// heldBack returns back, or for a reported address 30 days from the time
// its place was given up, if that is later.
func (f Freeing) heldBack(ctx context.Context, q rowQuerier, back, at, now time.Time) (time.Time, error) {
	for _, k := range f.Standing {
		st, err := standing(ctx, q, "sender_standing", k, now)
		if err != nil {
			return back, err
		}
		if st.Reports >= countedReports {
			back = later(back, at.Add(reportedWait))
		}
	}
	return back, nil
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// freePlace records that a place was given up at at and is held until back.
func (w *wtx) freePlace(account []byte, place int, at, back time.Time) error {
	_, err := w.tx.ExecContext(w.ctx, `INSERT INTO reg_places_freed(account, place, at, back) VALUES (?, ?, ?, ?)`, account, place, at.Unix(), back.Unix())
	return err
}
