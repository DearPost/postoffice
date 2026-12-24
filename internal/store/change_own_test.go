package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Changes to a new name on a domain the person hosts here are counted apart
// from the others, in the same way, with a limit of their own (PROTOCOL.md,
// section 6.8).

// hostDomain makes owner the holder of a served domain, with a grant for
// each of names there.
func hostDomain(t testing.TB, s *Store, owner, domain string, now time.Time, names ...string) {
	t.Helper()
	if _, err := s.AddDomain(ctx, HostedDomain{Domain: domain, Owner: owner, Token: randBytes(16), State: DomainPending}, ClaimLimits{PerOwner: 5, Pending: 5}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.execW(ctx, `UPDATE reg_domains SET state = ? WHERE domain = ? AND owner = ?`, DomainActive, domain, owner); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := s.AddGrant(ctx, []byte("grant "+n+"@"+domain), domain, owner, n+"@"+domain, now.Add(time.Hour).Unix(), 50, now); err != nil {
			t.Fatal(err)
		}
	}
}

// onHosted is a change to a new name on a hosted domain, with its grant.
func onHosted(from string, fromVersion uint64, to string) AddressChange {
	c := changeTo(from, fromVersion, to, 1)
	_, domain, _ := strings.Cut(to, "@")
	c.GrantHash, c.HostedDomain, c.MaxHostedAddresses = []byte("grant "+to), domain, 100
	return c
}

func TestOwnDomainChangesCountApart(t *testing.T) {
	s, clk, dir := openTest(t)
	now := clk.Now()
	account := []byte("one person")
	person(t, s, "anna@b.test", account, now)
	person(t, s, "second@b.test", account, now)
	person(t, s, "carl@b.test", nil, now) // registered without an account
	hostDomain(t, s, "anna@b.test", "anna.test", now, "one", "two", "three", "four")
	hostDomain(t, s, "carl@b.test", "carl.test", now, "one", "two")
	counts := func(p string) (int, int) {
		t.Helper()
		return changes(t, s, p, false, now), changes(t, s, p, true, now)
	}

	// The general changes are used up; those on the own domain are not.
	mustChange(t, s, changeTo("anna@b.test", 1, "anna1@b.test", 1), now)
	mustChange(t, s, changeTo("second@b.test", 1, "second1@b.test", 1), now)
	mustChange(t, s, changeTo("anna1@b.test", 1, "anna2@b.test", 1), now)
	if n, own := counts("anna@b.test"); n != 3 || own != 0 {
		t.Fatalf("after three changes: %d, %d on the own domain", n, own)
	}
	c := onHosted("anna2@b.test", 1, "one@anna.test")
	c.Limits.OwnDomain = 2
	mustChange(t, s, c, now)
	// Another address of the same account counts on the same account.
	c = changeTo("second1@b.test", 1, "second2@b.test", 1)
	if err := s.ChangeAddress(ctx, c, now); !errors.Is(err, ErrChangeLimit) {
		t.Fatalf("a fourth change on the post office's domain: %v", err)
	}
	// A domain the person hosts counts apart only while its claim is theirs
	// and served: carl's domain counts like any other for anna.
	if err := s.AddGrant(ctx, []byte("grant carla@carl.test"), "carl.test", "carl@b.test", "carla@carl.test", now.Add(time.Hour).Unix(), 50, now); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeAddress(ctx, onHosted("one@anna.test", 1, "carla@carl.test"), now); !errors.Is(err, ErrChangeLimit) {
		t.Fatalf("onto another owner's domain with no changes left: %v", err)
	}
	c = onHosted("one@anna.test", 1, "two@anna.test")
	c.Limits.OwnDomain = 2
	mustChange(t, s, c, now)
	if n, own := counts("anna@b.test"); n != 3 || own != 2 {
		t.Fatalf("after two changes on the own domain: %d, %d", n, own)
	}
	c = onHosted("two@anna.test", 1, "three@anna.test")
	c.Limits.OwnDomain = 2
	if err := s.ChangeAddress(ctx, c, now); !errors.Is(err, ErrChangeLimit) {
		t.Fatalf("over the limit of the own domain: %v", err)
	}
	if used, _ := s.NameIssued(ctx, nameOf(c.To)); used {
		t.Fatal("a refused change used up the name")
	}
	// Taking back counts on neither, and a higher limit lets one more in.
	mustChange(t, s, changeTo("two@anna.test", 1, "one@anna.test", 2), now)
	mustChange(t, s, changeTo("one@anna.test", 2, "anna1@b.test", 2), now)
	mustChange(t, s, onHosted("anna1@b.test", 2, "three@anna.test"), now) // of 10 by default
	if n, own := counts("anna@b.test"); n != 3 || own != 3 {
		t.Fatalf("after taking back and one more: %d, %d", n, own)
	}
	c = onHosted("three@anna.test", 1, "four@anna.test")
	c.Limits.OwnDomain = -1 // no limit: not counted either
	mustChange(t, s, c, now)

	// Without an account the person counts for themselves.
	mustChange(t, s, onHosted("carl@b.test", 1, "one@carl.test"), now)
	mustChange(t, s, changeTo("one@carl.test", 1, "carl1@b.test", 1), now)
	if n, own := counts("carl@b.test"); n != 1 || own != 1 {
		t.Fatalf("without an account: %d, %d", n, own)
	}
	// The domain is the person's only while its claim is served.
	if _, err := s.execW(ctx, `UPDATE reg_domains SET state = ? WHERE domain = 'carl.test'`, DomainSuspended); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeAddress(ctx, onHosted("carl1@b.test", 1, "two@carl.test"), now); !errors.Is(err, ErrGrant) {
		t.Fatalf("onto a suspended domain: %v", err)
	}

	s.Close()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	if n, own := counts("anna@b.test"); n != 3 || own != 3 {
		t.Fatalf("after a restart: %d, %d", n, own)
	}
	checkInvariants(t, s)
}

// A deletion forgets the changes of a person without an account, and keeps
// those of an account.
func TestDeletionAndOwnDomainChanges(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	account := []byte("one person")
	person(t, s, "anna@b.test", account, now)
	person(t, s, "carl@b.test", nil, now)
	hostDomain(t, s, "anna@b.test", "anna.test", now, "one")
	hostDomain(t, s, "carl@b.test", "carl.test", now, "one")
	mustChange(t, s, onHosted("anna@b.test", 1, "one@anna.test"), now)
	mustChange(t, s, onHosted("carl@b.test", 1, "one@carl.test"), now)
	for _, p := range []struct{ person, address string }{{"anna@b.test", "one@anna.test"}, {"carl@b.test", "one@carl.test"}} {
		ask(t, s, p.person, p.address, now)
	}
	clk.Advance(7 * 24 * time.Hour)
	for _, p := range []string{"anna@b.test", "carl@b.test"} {
		if _, err := s.DeletePerson(ctx, p, freeing(), clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM address_changes WHERE account = ? AND own_domain = 1`, account); n != 1 {
		t.Errorf("own domain changes of the account: %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM address_changes`); n != 1 {
		t.Errorf("the changes of a person without an account stayed")
	}
	checkInvariants(t, s)
}
