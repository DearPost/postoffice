package office

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// TestClaimAddLimit: an account adds at most maxClaimAdds claims within
// claimAddWindow, across its addresses and however many it removed
// meanwhile; adding a claim it already has adds nothing. Another account
// is not affected, and the account may add again once the window is over.
func TestClaimAddLimit(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	var anna []*client.Client
	for _, name := range []string{"anna@a.test", "anna.two@a.test"} {
		c, err := w.register(name, p.ios(w.clk, "anna-apple"), nil)
		if err != nil {
			t.Fatal(err)
		}
		anna = append(anna, c)
	}
	start := w.clk.Now()
	for i := range maxClaimAdds {
		c := anna[i%2]
		d := fmt.Sprintf("claim%d.org", i)
		if _, err := c.AddDomain(ctx, d); err != nil {
			t.Fatalf("claim %d: %v", i, err)
		}
		if _, err := c.AddDomain(ctx, d); err != nil {
			t.Fatalf("claim %d again: %v", i, err)
		}
		if err := c.RemoveDomain(ctx, d); err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(time.Minute)
	}
	_, err := anna[1].AddDomain(ctx, "one-more.org")
	var e *client.APIError
	if !errors.As(err, &e) || e.Status != http.StatusTooManyRequests || e.Code != dearpost.ErrCodeRateLimited {
		t.Fatalf("claim %d: %v", maxClaimAdds+1, err)
	}
	if want := start.Add(claimAddWindow).Sub(w.clk.Now()); e.RetryAfter < want-time.Second || e.RetryAfter > want+time.Second {
		t.Fatalf("Retry-After %v, the window ends in %v", e.RetryAfter, want)
	}
	boris, err := w.register("boris@a.test", p.ios(w.clk, "boris-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boris.AddDomain(ctx, "one-more.org"); err != nil {
		t.Fatalf("another account: %v", err)
	}
	w.clk.advanceTo(start.Add(claimAddWindow))
	if _, err := anna[0].AddDomain(ctx, "next-day.org"); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

// TestClaimAddsFollowHostedLimit: an office that lets each owner host more
// domains than maxClaimAdds lets an account add that many in a day, so an
// owner can set all of them up at once.
func TestClaimAddsFollowHostedLimit(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	a.cfg.MaxHostedDomains = maxClaimAdds + 4
	anna, err := w.register("anna@a.test", p.ios(w.clk, "anna-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range a.cfg.MaxHostedDomains {
		d := fmt.Sprintf("site%d.org", i)
		st, err := anna.AddDomain(ctx, d)
		if err != nil {
			t.Fatalf("domain %d: %v", i+1, err)
		}
		p.dns.set(st)
		if st, err := anna.VerifyDomain(ctx, d); err != nil || st.State != dearpost.DomainActive {
			t.Fatalf("domain %d: %+v, %v", i+1, st, err)
		}
		w.clk.Advance(time.Minute)
	}
	_, err = anna.AddDomain(ctx, "one-more.org")
	var e *client.APIError
	if !errors.As(err, &e) || e.Status != http.StatusForbidden || e.Code != dearpost.ErrCodeForbidden {
		t.Fatalf("a domain over the hosted limit: %v", err)
	}
}

// TestDueDomainsCountingFirst: the checks that may count are loaded
// before the others, however many others are due and however long ago, by
// kind: an owner's check that may bring a domain back before a takeover,
// a run toward a takeover, a claim waiting to start one, then the domains
// held for their owners; and each account's oldest check before any
// account's second.
func TestDueDomainsCountingFirst(t *testing.T) {
	ctx := context.Background()
	w, _ := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	now := w.clk.Now()
	reg := func(addr, account string) {
		if err := a.store.Register(ctx, store.Registration{
			Address: addr, NameHash: dearpost.AddressHash(addr), Skeleton: dearpost.SkeletonHash(addr),
			Record: []byte("record"), DeviceID: []byte(addr), Account: []byte(account), Places: store.PlaceLimits{Account: 3, OwnDomain: 10},
		}, now); err != nil {
			t.Fatal(err)
		}
	}
	add := func(domain, owner, state string, due time.Time) {
		if _, err := a.store.AddDomain(ctx, store.HostedDomain{Domain: domain, Owner: owner, Token: []byte(domain), State: state,
			Created: now.Unix(), NextCheck: due.Unix()}, store.ClaimLimits{PerOwner: 3, Pending: 2}, now); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 50 {
		addr := fmt.Sprintf("load%d@a.test", i)
		reg(addr, fmt.Sprintf("load account %d", i))
		add(fmt.Sprintf("a%d.silent.test", i), addr, store.DomainPending, now.Add(-2*time.Hour))
		add(fmt.Sprintf("b%d.silent.test", i), addr, store.DomainPending, now.Add(-2*time.Hour))
	}
	reg("served@a.test", "served account")
	add("served.org", "served@a.test", store.DomainActive, now.Add(-time.Hour))
	reg("held@a.test", "held account")
	add("held.org", "held@a.test", store.DomainSuspended, now.Add(-time.Hour))
	reg("waiting@a.test", "waiting account")
	add("held.org", "waiting@a.test", store.DomainPending, now.Add(-time.Minute))
	reg("runner@a.test", "runner account")
	add("run.org", "runner@a.test", store.DomainPending, now)
	reg("restorer@a.test", "restorer account")
	add("run.org", "restorer@a.test", store.DomainSuspended, now)
	run, err := a.store.Domain(ctx, "run.org", "runner@a.test")
	if err != nil {
		t.Fatal(err)
	}
	run.StreakChecks, run.StreakFirst = 3, now.Add(-12*time.Hour).Unix()
	if _, err := a.store.SaveDomain(ctx, run, store.DomainSave{Other: store.OtherClaim{State: store.DomainSuspended, Owner: "restorer@a.test"}}, now); err != nil {
		t.Fatal(err)
	}

	due, err := a.store.DueDomains(ctx, now, 6, 4)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range due {
		got = append(got, fmt.Sprintf("%s/%s/%d/%v", d.Domain, d.Owner, d.Kind, d.Counting))
	}
	want := []string{
		fmt.Sprintf("run.org/restorer@a.test/%d/true", store.DueRestore),
		fmt.Sprintf("run.org/runner@a.test/%d/true", store.DueRun),
		fmt.Sprintf("held.org/waiting@a.test/%d/true", store.DueWaiting),
		fmt.Sprintf("held.org/held@a.test/%d/true", store.DueHeld),
		fmt.Sprintf("served.org/served@a.test/%d/true", store.DueHeld),
	}
	if len(got) != 6 || fmt.Sprint(got[:5]) != fmt.Sprint(want) || due[5].Counting || due[5].Kind != store.DueLookup {
		t.Fatalf("loaded %v", got)
	}
	// The office takes them in that order too.
	order := a.fair.order(due, now)
	for i := range due {
		if order[i].Domain != due[i].Domain || order[i].Owner != due[i].Owner {
			t.Fatalf("started in another order: %v", order)
		}
	}
	// Each account's first before any account's second.
	due, err = a.store.DueDomains(ctx, now, 55, 4)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, d := range due[5:] {
		if seen[d.Owner] {
			t.Fatalf("a second claim of %s before every account's first", d.Owner)
		}
		seen[d.Owner] = true
	}
}
