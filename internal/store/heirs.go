package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Hosted domains that change hands without closing anybody's address
// (PROTOCOL.md, section 5.3): the owner hands one over to somebody with an
// address on it (HandOverDomain), or deletes the address, and then the
// domain waits without an owner for somebody with an address on it to claim
// it (DomainOwnerless).

// DomainOwnerless is OtherClaim.State for somebody with an address on a
// domain whose owner deleted theirs, served or suspended: their claim may
// take the domain by TakeoverRule, and everybody's address stays open. To
// anybody else such a claim is active or suspended like any other.
const DomainOwnerless = "ownerless"

// isOwnerless reports whether the owner of a claim is the random name that
// takes the place of a person who deleted the address (disownDomains).
func isOwnerless(owner string) bool { return !strings.Contains(owner, "@") }

// heirSQL is true if the claim x of reg_domains has no owner and person, an
// SQL expression, has an open address on the domain that its owner gave
// out.
func heirSQL(person string) string {
	const open = ` JOIN reg_hosted_addresses h ON h.address = a.address
		WHERE h.domain = x.domain AND h.owner = x.owner AND h.closed = 0 AND a.left_at = 0 AND `
	return `(instr(x.owner, '@') = 0 AND (
		EXISTS (SELECT 1 FROM addresses a` + open + `a.address = ` + person + ` AND a.person = '')
		OR EXISTS (SELECT 1 FROM addresses a` + open + `a.person = ` + person + ` AND a.person != '')))`
}

// ErrNotOnDomain means the address that is to get a domain is none on it
// that its owner gave out and somebody else holds now.
var ErrNotOnDomain = errors.New("store: no address of somebody else on the domain")

// ErrDomainPending means the records of a claim were never checked out.
var ErrDomainPending = errors.New("store: the domain is not verified")

// HandOverDomain makes the person who has the address to on a domain its
// owner in place of owner, with everything that hangs on it: the token, so
// that the DNS records stay valid, the state of the checks, the addresses
// given out and the open grants. A claim of the domain the new owner had
// goes. If the domain was the new owner's before, the addresses they gave
// out then are served again. alerts are stored with it. It fails with ErrNotFound if owner has
// no claim of the domain, with ErrDomainPending, with ErrNotOnDomain, and
// with ErrConflict if a rebind of either address is on hold or the new
// owner's address waits for its deletion.
func (s *Store) HandOverDomain(ctx context.Context, domain, owner, to string, alerts []Alert) error {
	return s.wtx(ctx, func(w *wtx) error {
		tx := w.tx
		var state string
		err := tx.QueryRowContext(ctx, `SELECT state FROM reg_domains WHERE domain = ? AND owner = ?`, domain, owner).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state == DomainPending {
			return ErrDomainPending
		}
		var heir string
		err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(a.person, ''), a.address) FROM addresses a JOIN reg_hosted_addresses h ON h.address = a.address
			WHERE a.address = ? AND a.left_at = 0 AND h.domain = ? AND h.owner = ? AND h.closed = 0`, to, domain, owner).Scan(&heir)
		if errors.Is(err, sql.ErrNoRows) || err == nil && heir == owner {
			return ErrNotOnDomain
		}
		if err != nil {
			return err
		}
		var busy int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM address_deletions WHERE person = ?1)
			+ (SELECT COUNT(*) FROM reg_rebinds r JOIN addresses a ON a.address = r.address WHERE r.state = ?3 AND (a.address IN (?1, ?2) OR a.person IN (?1, ?2)))`,
			heir, owner, RebindPending).Scan(&busy); err != nil {
			return err
		}
		if busy > 0 {
			return ErrConflict
		}
		if _, err := w.reopenHosted(domain, heir); err != nil {
			return err
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM reg_domains WHERE domain = ? AND owner = ?`, []any{domain, heir}},
			{`UPDATE reg_domains SET owner = ?, rev = rev + 1 WHERE domain = ? AND owner = ?`, []any{heir, domain, owner}},
			{`UPDATE reg_hosted_addresses SET owner = ? WHERE domain = ? AND owner = ?`, []any{heir, domain, owner}},
			{`UPDATE reg_grants SET owner = ? WHERE domain = ? AND owner = ?`, []any{heir, domain, owner}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return w.putDomainAlerts(alerts)
	})
}

// OthersOnDomain reports whether anybody but the owner of a claim has an
// address in use on the domain that the owner gave out.
func (s *Store) OthersOnDomain(ctx context.Context, domain, owner string) (bool, error) {
	var others bool
	err := s.rdb.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM reg_hosted_addresses h JOIN addresses a ON a.address = h.address
		WHERE h.domain = ?1 AND h.owner = ?2 AND h.closed = 0 AND a.left_at = 0 AND COALESCE(NULLIF(a.person, ''), a.address) != ?2)`, domain, owner).Scan(&others)
	return others, err
}

// putDomainAlerts stores alerts about a hosted domain for their devices.
func (w *wtx) putDomainAlerts(alerts []Alert) error {
	for _, a := range alerts {
		it := a.Item
		it.Kind, it.Sender, it.Size = KindDomain, "", int64(len(it.Data))
		if err := w.putAlert(it, a.Devices); err != nil {
			return err
		}
	}
	return nil
}

// dropOwnerless drops the claims without an owner of domains where nobody
// has an address any more, so that the domain is free again.
func (s *Store) dropOwnerless(ctx context.Context) error {
	_, err := s.execW(ctx, `DELETE FROM reg_domains WHERE instr(owner, '@') = 0 AND NOT EXISTS (
		SELECT 1 FROM reg_hosted_addresses h WHERE h.domain = reg_domains.domain AND h.owner = reg_domains.owner AND h.closed = 0
			AND NOT EXISTS (SELECT 1 FROM addresses a WHERE a.address = h.address AND a.left_at != 0))`)
	return err
}

// ----- Addresses closed with their domain -----

// freeChange reports whether a change from address does not count: the
// address was closed because its domain passed to another owner, which its
// person could not help. That holds once for an address (changed), however
// often its domain passes to and fro, and not for one on a domain of the
// person's own account, which holds none of the account's places: passing
// one's own domain on would otherwise make names of it into any others.
func freeChange(ctx context.Context, q rowQuerier, address string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_hosted_addresses h JOIN addresses a ON a.address = h.address
		WHERE h.address = ? AND h.closed != 0 AND h.changed = 0 AND a.left_at = 0
			AND NOT EXISTS (SELECT 1 FROM reg_address_accounts p WHERE p.address = COALESCE(NULLIF(a.person, ''), a.address) AND p.place = ?)`,
		address, placeOwnDomain).Scan(&n)
	return n > 0, err
}

// FreeChange reports whether a change from address does not count as one
// (PROTOCOL.md, sections 5.3 and 6.8).
func (s *Store) FreeChange(ctx context.Context, address string) (bool, error) {
	return freeChange(ctx, s.rdb, address)
}
