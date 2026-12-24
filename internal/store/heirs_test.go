package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// Hosted domains that pass on without closing anybody's address
// (PROTOCOL.md, section 5.3).

// onDomain registers name on a domain owner hosts here.
func onDomain(t testing.TB, s *Store, owner, domain, name string, now time.Time) string {
	t.Helper()
	a := name + "@" + domain
	if err := s.AddGrant(ctx, []byte("grant "+a), domain, owner, a, now.Add(time.Hour).Unix(), 50, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Register(ctx, Registration{Address: a, NameHash: nameOf(a), Skeleton: nameOf("skeleton " + a), Record: []byte("record 1 of " + a), DeviceID: devOf(a),
		GrantHash: []byte("grant " + a), HostedDomain: domain, MaxHostedAddresses: 100}, now); err != nil {
		t.Fatal(err)
	}
	return a
}

func claim(t testing.TB, s *Store, domain, owner string, now time.Time) HostedDomain {
	t.Helper()
	d, err := s.AddDomain(ctx, HostedDomain{Domain: domain, Owner: owner, Token: randBytes(16), State: DomainPending, Created: now.Unix()}, ClaimLimits{PerOwner: 5, Pending: 5}, now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// ownerless makes a domain with the given people on it and deletes its
// owner; it returns the claim without an owner.
func ownerless(t testing.TB, s *Store, domain string, now time.Time, names ...string) HostedDomain {
	t.Helper()
	person(t, s, "owner@b.test", nil, now)
	hostDomain(t, s, "owner@b.test", domain, now)
	for _, n := range names {
		onDomain(t, s, "owner@b.test", domain, n, now)
	}
	ask(t, s, "owner@b.test", "owner@b.test", now)
	if _, err := s.DeletePerson(ctx, "owner@b.test", freeing(), now); err != nil {
		t.Fatal(err)
	}
	ds, err := s.queryDomains(ctx, `WHERE domain = ?`, domain)
	if err != nil || len(ds) != 1 || !isOwnerless(ds[0].Owner) || ds[0].State != DomainActive {
		t.Fatalf("claims of a domain without an owner: %+v %v", ds, err)
	}
	return ds[0]
}

func TestInheritADomain(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now().Truncate(time.Second)
	rule := TakeoverRule{Checks: 3, Span: 72 * time.Hour}
	nobody := ownerless(t, s, "used.test", now, "carl", "dora", "gone")
	person(t, s, "stranger@b.test", nil, now)
	mustChange(t, s, changeTo("gone@used.test", 1, "gone@b.test", 1), now)
	// Dora has another address on the domain by now.
	if err := s.AddGrant(ctx, []byte("grant dora2@used.test"), "used.test", nobody.Owner, "dora2@used.test", now.Add(time.Hour).Unix(), 50, now); err != nil {
		t.Fatal(err)
	}
	mustChange(t, s, onHosted("dora@used.test", 1, "dora2@used.test"), now)

	for _, c := range []struct{ owner, state string }{
		{"carl@used.test", DomainOwnerless}, {"dora@used.test", DomainOwnerless},
		{"gone@used.test", DomainActive}, {"stranger@b.test", DomainActive}, {nobody.Owner, ""},
	} {
		if o, err := s.OtherClaim(ctx, "used.test", c.owner); err != nil || o.State != c.state {
			t.Fatalf("for %s the domain is %q, %v", c.owner, o.State, err)
		}
	}
	heir, stranger := claim(t, s, "used.test", "dora@used.test", now), claim(t, s, "used.test", "stranger@b.test", now)
	due, err := s.DueDomains(ctx, now, 100, 4)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, d := range due {
		kinds[d.Owner] = d.Kind
	}
	if kinds[heir.Owner] != DueWaiting || kinds[stranger.Owner] != DueLookup || kinds[nobody.Owner] != DueHeld {
		t.Fatalf("kinds of the checks: %v", kinds)
	}

	save := func(d HostedDomain, at time.Time, waiting bool) (DomainChange, error) {
		t.Helper()
		o, err := s.OtherClaim(ctx, d.Domain, d.Owner)
		if err != nil {
			t.Fatal(err)
		}
		opt := DomainSave{Other: o, Rule: rule}
		if waiting {
			opt.Waiting = func() (string, int64, int64) { return "waits", 1, 2 }
		}
		return s.SaveDomain(ctx, d, opt, at)
	}
	stored := func(owner string) HostedDomain {
		t.Helper()
		d, err := s.Domain(ctx, "used.test", owner)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	// In the middle of the heir's run the claim without an owner is
	// suspended, as its record is gone, and served again. The run goes on.
	heir.StreakChecks, heir.StreakFirst = 2, now.Unix()
	if _, err := save(heir, now, false); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{DomainSuspended, DomainActive} {
		d := stored(nobody.Owner)
		d.State = state
		if ch, err := save(d, now, true); err != nil || len(ch.Closed) > 0 {
			t.Fatalf("%s: %+v %v", state, ch, err)
		}
		if h := stored(heir.Owner); h.StreakChecks != 2 || h.Problem != "" {
			t.Fatalf("%s: the heir's claim %+v", state, h)
		}
		if x := stored(stranger.Owner); x.Problem != "waits" {
			t.Fatalf("%s: the stranger's claim %+v", state, x)
		}
	}
	// Nor does it pass before the rule allows it, or to somebody who left
	// the domain meanwhile.
	heir = stored(heir.Owner)
	heir.State, heir.StreakChecks = DomainActive, 3
	if _, err := save(heir, now.Add(71*time.Hour), false); !errors.Is(err, ErrTakeoverWait) {
		t.Fatalf("too early: %v", err)
	}
	was, _ := s.OtherClaim(ctx, "used.test", heir.Owner)
	mustChange(t, s, changeTo("dora2@used.test", 1, "dora@b.test", 1), now)
	if _, err := s.SaveDomain(ctx, heir, DomainSave{Other: was, Rule: rule}, now.Add(73*time.Hour)); !errors.Is(err, ErrStale) {
		t.Fatalf("for somebody who left: %v", err)
	}
	back := changeTo("dora@b.test", 1, "dora2@used.test", 2)
	back.HostedDomain, back.MaxHostedAddresses = "used.test", 100
	mustChange(t, s, back, now)

	ch, err := save(heir, now.Add(73*time.Hour), false)
	if err != nil || len(ch.Closed) > 0 {
		t.Fatalf("inherited: %+v %v", ch, err)
	}
	ds, err := s.queryDomains(ctx, `WHERE domain = 'used.test'`)
	if err != nil || len(ds) != 1 || ds[0].Owner != "dora@used.test" || ds[0].State != DomainActive || !slices.Equal(ds[0].Token, heir.Token) {
		t.Fatalf("claims: %+v %v", ds, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM reg_hosted_addresses WHERE domain = 'used.test' AND owner = 'dora@used.test' AND closed = 0`); n != 4 {
		t.Fatalf("%d addresses of the new owner", n)
	}
	checkInvariants(t, s)
}

// A claim without an owner goes with the last address on its domain,
// whether that is deleted or left.
func TestOwnerlessClaimGoesWithTheLastAddress(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	ownerless(t, s, "used.test", now, "carl")
	prune := func() []string {
		t.Helper()
		if err := s.PruneRegistration(ctx, now, time.Hour, time.Hour, time.Hour); err != nil {
			t.Fatal(err)
		}
		served, err := s.ServedDomains(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return served
	}
	if served := prune(); !slices.Equal(served, []string{"used.test"}) {
		t.Fatalf("with an address on it: %v", served)
	}
	mustChange(t, s, changeTo("carl@used.test", 1, "carl@b.test", 1), now)
	if served := prune(); len(served) != 0 {
		t.Fatalf("with none: %v", served)
	}
}

func TestHandOverRefuses(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	person(t, s, "owner@b.test", nil, now)
	person(t, s, "carl@b.test", nil, now)
	hostDomain(t, s, "owner@b.test", "used.test", now, "self")
	dora, erin := onDomain(t, s, "owner@b.test", "used.test", "dora", now), onDomain(t, s, "owner@b.test", "used.test", "erin", now)
	mustChange(t, s, onHosted("owner@b.test", 1, "self@used.test"), now)
	claim(t, s, "new.test", "owner@b.test", now)
	mustChange(t, s, changeTo(erin, 1, "erin@b.test", 1), now)
	for _, c := range []struct {
		what, domain, owner, to string
		want                    error
	}{
		{"not the owner", "used.test", "carl@b.test", dora, ErrNotFound},
		{"never verified", "new.test", "owner@b.test", dora, ErrDomainPending},
		{"an address elsewhere", "used.test", "owner@b.test", "carl@b.test", ErrNotOnDomain},
		{"an address its person left", "used.test", "owner@b.test", erin, ErrNotOnDomain},
		{"the owner's own address", "used.test", "owner@b.test", "self@used.test", ErrNotOnDomain},
		{"nobody", "used.test", "owner@b.test", "x@used.test", ErrNotOnDomain},
	} {
		if err := s.HandOverDomain(ctx, c.domain, c.owner, c.to, nil); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", c.what, err)
		}
	}
	// While a rebind of either address is on hold, whoever holds the old
	// devices may be the one it is meant to stop.
	for _, a := range []string{"self@used.test", dora} {
		if _, err := s.execW(ctx, `INSERT INTO reg_rebinds(address, version, requested, active_from, state) VALUES (?, 2, 0, 0, ?)`, a, RebindPending); err != nil {
			t.Fatal(err)
		}
		if err := s.HandOverDomain(ctx, "used.test", "owner@b.test", dora, nil); !errors.Is(err, ErrConflict) {
			t.Fatalf("a rebind of %s on hold: %v", a, err)
		}
		if _, err := s.execW(ctx, `DELETE FROM reg_rebinds`); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.HandOverDomain(ctx, "used.test", "owner@b.test", dora, nil); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM reg_hosted_addresses WHERE domain = 'used.test' AND owner = ?`, dora); n != 3 {
		t.Fatalf("%d addresses of the new owner", n)
	}
	checkInvariants(t, s)
}

// TestOwnersAreForgotten: the address of whoever gave out addresses on a
// domain goes when they delete it, also from those of a domain that is not
// theirs any more, or on which nobody has an address now.
func TestOwnersAreForgotten(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now().Truncate(time.Second)
	person(t, s, "owner@b.test", nil, now)
	person(t, s, "next@b.test", nil, now)
	for _, d := range []string{"sold.test", "empty.test", "used.test"} {
		hostDomain(t, s, "owner@b.test", d, now)
		onDomain(t, s, "owner@b.test", d, "carl", now)
	}
	// One domain passed to another owner, who gave an address out too; the
	// only person on the second left it; on the third there is somebody.
	d := claim(t, s, "sold.test", "next@b.test", now)
	if _, err := s.execW(ctx, `UPDATE reg_domains SET state = ? WHERE domain = 'sold.test' AND owner = 'owner@b.test'`, DomainSuspended); err != nil {
		t.Fatal(err)
	}
	was, err := s.OtherClaim(ctx, d.Domain, d.Owner)
	if err != nil {
		t.Fatal(err)
	}
	d.State, d.StreakChecks, d.StreakFirst = DomainActive, 1, now.Unix()
	if _, err := s.SaveDomain(ctx, d, DomainSave{Other: was, Rule: TakeoverRule{Checks: 1}}, now); err != nil {
		t.Fatal(err)
	}
	onDomain(t, s, "next@b.test", "sold.test", "dora", now)
	mustChange(t, s, changeTo("carl@empty.test", 1, "carl@b.test", 1), now)

	ask(t, s, "owner@b.test", "owner@b.test", now)
	if _, err := s.DeletePerson(ctx, "owner@b.test", freeing(), now); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"reg_hosted_addresses", "reg_domains", "reg_grants"} {
		if n := count(t, s, `SELECT COUNT(*) FROM `+table+` WHERE owner = 'owner@b.test'`); n != 0 {
			t.Errorf("%s names the owner %d times", table, n)
		}
	}
	// The rest is as it was: the next owner's address, the closed one, and
	// the claim somebody on the third domain can take.
	if n := count(t, s, `SELECT COUNT(*) FROM reg_hosted_addresses WHERE domain = 'sold.test' AND (owner = 'next@b.test') = (closed = 0)`); n != 2 {
		t.Errorf("%d addresses on the domain that passed on", n)
	}
	if o, err := s.OtherClaim(ctx, "used.test", "carl@used.test"); err != nil || o.State != DomainOwnerless {
		t.Errorf("the domain somebody is on: %+v %v", o, err)
	}
	checkInvariants(t, s)
}
