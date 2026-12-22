package office

import (
	"context"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Changes to a new name on a domain the person hosts here use up only names
// of their own domain: they are counted apart, with a limit of their own
// (PROTOCOL.md, section 6.8).

// ownChangesLeft returns both numbers of the settings answer, -1 for one
// without a limit.
func ownChangesLeft(t *testing.T, c *client.Client) (others, own int) {
	t.Helper()
	_, s, err := c.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	others, own = -1, -1
	if s.ChangesLeft != nil {
		others = int(*s.ChangesLeft)
	}
	if s.OwnDomainChangesLeft != nil {
		own = int(*s.OwnDomainChangesLeft)
	}
	return others, own
}

func TestChangesOnOwnDomainsCountApart(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := owner.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(st)
	if st, err = owner.VerifyDomain(ctx, testHostedName); err != nil || st.State != dearpost.DomainActive {
		t.Fatalf("verify: %+v %v", st, err)
	}
	if others, own := ownChangesLeft(t, owner); others != 3 || own != 10 {
		t.Fatalf("at first: %d, %d on own domains", others, own)
	}
	grant := func(name string) []byte {
		t.Helper()
		g, err := owner.GrantAddress(ctx, name+"@"+testHostedName)
		if err != nil {
			t.Fatal(err)
		}
		return g.Grant
	}

	// The changes on the post office's domains are used up.
	for _, to := range []string{"holder.one@a.test", "holder.two@a.test", "holder.three@a.test"} {
		w.clk.Advance(10 * time.Minute)
		mustMove(t, owner, to, client.ChangeOptions{})
	}
	if _, err := owner.ChangeAddress(ctx, "holder.four@a.test", client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeChangeLimit {
		t.Fatalf("a fourth name on the post office's domain: %v", err)
	}
	// On the owner's own domain a new name still goes, counted apart.
	mustMove(t, owner, "moritz@"+testHostedName, client.ChangeOptions{Grant: grant("moritz")})
	if others, own := ownChangesLeft(t, owner); others != 0 || own != 9 {
		t.Fatalf("after a change on the own domain: %d, %d", others, own)
	}
	// Someone else with the owner's grant counts with the others: the
	// domain is not theirs. The limit is told before anything about the
	// name.
	for _, to := range []string{"bob.one@a.test", "bob.two@a.test", "bob.three@a.test"} {
		w.clk.Advance(10 * time.Minute)
		mustMove(t, bob, to, client.ChangeOptions{})
	}
	if _, err := bob.ChangeAddress(ctx, "bob@"+testHostedName, client.ChangeOptions{Grant: grant("bob")}); errCode(err) != dearpost.ErrCodeChangeLimit {
		t.Fatalf("onto another owner's domain: %v", err)
	}
	if others, own := ownChangesLeft(t, bob); others != 0 || own != 10 {
		t.Fatalf("bob: %d, %d", others, own)
	}

	// Their own limit holds too, and survives a restart; taking back is
	// free on either.
	w.restart("a.test", func(c *Config) { c.MaxOwnDomainChanges = 2 })
	w.clk.Advance(10 * time.Minute)
	mustMove(t, owner, "max@"+testHostedName, client.ChangeOptions{Grant: grant("max")})
	if others, own := ownChangesLeft(t, owner); others != 0 || own != 0 {
		t.Fatalf("at the own limit: %d, %d", others, own)
	}
	for _, name := range []string{"lena", "admin"} {
		if _, err := owner.ChangeAddress(ctx, name+"@"+testHostedName, client.ChangeOptions{Grant: grant(name)}); errCode(err) != dearpost.ErrCodeChangeLimit {
			t.Fatalf("%s over the own limit: %v", name, err)
		}
	}
	for _, back := range []string{"moritz@" + testHostedName, "holder@a.test"} {
		w.clk.Advance(time.Hour) // each change also renews the pointers of the addresses left
		mustMove(t, owner, back, client.ChangeOptions{})
	}

	// Without limits neither number is given.
	w.restart("a.test", func(c *Config) { c.MaxAddressChanges, c.MaxOwnDomainChanges = -1, -1 })
	if others, own := ownChangesLeft(t, owner); others != -1 || own != -1 {
		t.Fatalf("without limits: %d, %d", others, own)
	}
	mustMove(t, owner, "lena@"+testHostedName, client.ChangeOptions{Grant: grant("lena")})
}

// Changes on own domains without a limit go only with no limit on the
// others: apps count them with the others where no number is given.
func TestOwnDomainChangesConfig(t *testing.T) {
	for _, c := range []struct {
		others, own, wantOwn int
		ok                   bool
	}{
		{0, 0, defaultOwnDomainChanges, true},
		{3, 25, 25, true},
		{-1, -1, -1, true},
		{-1, 0, defaultOwnDomainChanges, true},
		{3, -1, 0, false},
		{0, -1, 0, false},
	} {
		cfg := Config{MaxAddressChanges: c.others, MaxOwnDomainChanges: c.own}
		err := checkChangeConfig(&cfg)
		if (err == nil) != c.ok || c.ok && cfg.MaxOwnDomainChanges != c.wantOwn {
			t.Errorf("%d and %d: %d, %v", c.others, c.own, cfg.MaxOwnDomainChanges, err)
		}
	}
}
