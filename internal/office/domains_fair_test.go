package office

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/resolver"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// silentLookups is a lookup resolver for which the zones under slow never
// answer: each lookup of them holds a worker until its deadline, which the
// clock shows shared out between the workers that lookups may use.
type silentLookups struct {
	*fakeDNS
	clk     *clock
	slow    string
	workers int // workers lookups may use
	n       atomic.Int64
}

func (d *silentLookups) hold(ctx context.Context, name string) (bool, error) {
	if !strings.HasSuffix(strings.TrimSuffix(name, "."), d.slow) {
		return false, nil
	}
	dl, _ := ctx.Deadline()
	d.clk.Advance(time.Until(dl) / time.Duration(d.workers))
	d.n.Add(1)
	return true, &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true, IsTemporary: true}
}

func (d *silentLookups) LookupTXTAnswer(ctx context.Context, name string) ([]string, resolver.Answer, error) {
	if slow, err := d.hold(ctx, name); slow {
		return nil, resolver.Answer{}, err
	}
	return d.fakeDNS.LookupTXTAnswer(ctx, name)
}

func (d *silentLookups) LookupSRVAnswer(ctx context.Context, service, proto, name string) ([]*net.SRV, resolver.Answer, error) {
	if slow, err := d.hold(ctx, name); slow {
		return nil, resolver.Answer{}, err
	}
	return d.fakeDNS.LookupSRVAnswer(ctx, service, proto, name)
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

// fairShape is a load of many accounts for TestFairWithManyAccounts.
type fairShape struct {
	name string
	// counting: each account's 3 addresses hold 3 suspended domains each,
	// the most an owner may have, on zones whose name servers never answer
	// the walk, so each check of them may count, holds a worker for the
	// whole check and decides nothing. Otherwise they hold the most
	// unverified claims an owner may have on zones that never answer the
	// lookup resolver, and remove and add them again as often as the
	// office lets them, to keep them young and checked often: checks that
	// count for nothing.
	counting bool
	// busy: the claimant's own account holds such a load too.
	busy bool
	// scaled: the office runs 4 checks at a time, keeps 1 worker for the
	// checks that may count and loads 64 due claims at a time, so a few
	// hundred accounts load it as a few thousand load the real limits.
	scaled   bool
	accounts int
}

// TestFairWithManyAccounts: many accounts load the domain checks (see
// fairShape). A claimant waiting for a suspended domain gets each of her
// checks within minutes of its time, and her run toward a takeover never
// starts again, whichever the load and wherever her address is.
//
// DEARPOST_FAIR_ACCOUNTS and DEARPOST_FAIR_HOURS change the load of every
// shape, DEARPOST_FAIR_SHAPE runs one shape alone, DEARPOST_FAIR_CHURN=0
// keeps the claims of the lookup loads in place, and
// DEARPOST_FAIR_UNLIMITED=1 lets their accounts add claims without the
// office's daily limit (docs/testing.md, "Many accounts").
func TestFairWithManyAccounts(t *testing.T) {
	shapes := []fairShape{
		{name: "lookups", accounts: 150},
		{name: "lookups-busy", busy: true, accounts: 150},
		{name: "counting", counting: true, accounts: 100},
		{name: "counting-scaled", counting: true, scaled: true, accounts: 300},
		{name: "counting-scaled-busy", counting: true, scaled: true, busy: true, accounts: 300},
	}
	for _, sh := range shapes {
		if only := os.Getenv("DEARPOST_FAIR_SHAPE"); only != "" && only != sh.name {
			continue
		}
		if raceEnabled {
			sh.accounts /= 4
		}
		sh.accounts = envInt("DEARPOST_FAIR_ACCOUNTS", sh.accounts)
		t.Run(sh.name, func(t *testing.T) { fairLoad(t, sh) })
	}
}

func fairLoad(t *testing.T, sh fairShape) {
	hours := envInt("DEARPOST_FAIR_HOURS", 13)
	churn := !sh.counting && envInt("DEARPOST_FAIR_CHURN", 1) == 1
	unlimited := envInt("DEARPOST_FAIR_UNLIMITED", 0) == 1
	limits := store.ClaimLimits{PerOwner: 3, Pending: maxPendingClaims, Adds: maxClaimAdds, Window: claimAddWindow}
	if unlimited {
		limits.Adds = 0
	}
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	if sh.scaled {
		a.checks = domainCheckLimits{workers: 4, counting: 1, batch: 64}
	}
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	p.dns.clear(st)
	for i := 0; ; i++ {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
		if s, _ := owner.DomainStatus(ctx, testHostedName); s.State == dearpost.DomainSuspended {
			break
		}
		if i > 6*24 {
			t.Fatal("the owner was not suspended")
		}
	}

	type claim struct {
		domain, owner string
		account       int
	}
	var claims []claim
	now := w.clk.Now()
	accountKey := func(i int) []byte {
		if sh.busy && i == 0 {
			return a.secrets.accountHash(dearpost.SignInApple, "mallory-apple")
		}
		return fmt.Appendf(nil, "load account %d", i)
	}
	for i := range sh.accounts {
		addresses := 3
		if sh.busy && i == 0 {
			addresses = 2 // the claimant's own address is the third
		}
		for j := range addresses {
			addr := fmt.Sprintf("load%dx%d@a.test", i, j)
			if err := a.store.Register(ctx, store.Registration{
				Address: addr, NameHash: dearpost.AddressHash(addr), Skeleton: dearpost.SkeletonHash(addr),
				Record: []byte("record"), DeviceID: []byte(addr), Account: accountKey(i), Places: store.PlaceLimits{Account: 3, OwnDomain: 10},
			}, now); err != nil {
				t.Fatal(err)
			}
			if sh.counting {
				for k := range 3 {
					d := fmt.Sprintf("d%d.a%dx%d.tarpit.test", k, i, j)
					due := now.Add(-time.Duration(rand.Intn(6*3600)) * time.Second)
					if _, err := a.store.AddDomain(ctx, store.HostedDomain{Domain: d, Owner: addr, Token: []byte(d), State: store.DomainSuspended,
						Created: now.Unix(), NextCheck: due.Unix()}, store.ClaimLimits{PerOwner: 3, Pending: maxPendingClaims}, now); err != nil {
						t.Fatal(err)
					}
				}
				continue
			}
			for k := range maxPendingClaims {
				d := fmt.Sprintf("d%d.a%dx%d.silent.test", k, i, j)
				due := now.Add(-time.Duration((i*6+j*2+k)%900) * time.Second)
				if _, err := a.store.AddDomain(ctx, store.HostedDomain{Domain: d, Owner: addr, Token: []byte(d), State: store.DomainPending,
					Created: now.Unix(), NextCheck: due.Unix()}, limits, now); err != nil {
					t.Fatal(err)
				}
				claims = append(claims, claim{d, addr, i})
			}
		}
	}
	lookupWorkers := a.checks.workers - a.checks.counting
	slow := &silentLookups{fakeDNS: p.dns, clk: w.clk, slow: ".silent.test", workers: lookupWorkers}
	a.cfg.LookupDNS = slow
	watch := &tarpitDNS{fakeDNS: p.dns, clk: w.clk, slow: ".tarpit.test", watch: testHostedName, workers: a.checks.workers}
	a.cfg.DNS = watch

	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	p.dns.set(stm)
	start := w.clk.Now()
	var worst time.Duration
	checks, resets, longest, prev, churned, refused := 0, 0, 0, 0, 0, 0
	lastChurn := w.clk.Now()
	// Claims each account added within the office's window, which started
	// with the first of them.
	added := make([]int, sh.accounts)
	for i := range added {
		added[i] = 3 * maxPendingClaims
	}
	windowEnd := now.Add(claimAddWindow)
	for w.clk.Now().Sub(start) < time.Duration(hours)*time.Hour {
		// Each claim that was checked and is older than 45 minutes is
		// removed and added again, so it is young and checked every 15
		// minutes again (the app shows when a check ran: its problem).
		if churn && w.clk.Now().Sub(lastChurn) >= 30*time.Minute {
			lastChurn = w.clk.Now()
			for _, c := range claims {
				hd, err := a.store.Domain(ctx, c.domain, c.owner)
				if err != nil {
					t.Fatal(err)
				}
				if w.clk.Now().Sub(time.Unix(hd.Created, 0)) < 45*time.Minute || hd.NextCheck <= w.clk.Now().Unix() {
					continue
				}
				if !w.clk.Now().Before(windowEnd) {
					windowEnd = w.clk.Now().Add(claimAddWindow)
					clear(added)
				}
				// An account that may add no more claims today keeps its
				// own; the office would refuse to add them again.
				if !unlimited && added[c.account] >= maxClaimAdds {
					refused++
					continue
				}
				if err := a.store.DeleteDomainClaim(ctx, c.domain, c.owner); err != nil {
					t.Fatal(err)
				}
				if _, err := a.store.AddDomain(ctx, store.HostedDomain{Domain: c.domain, Owner: c.owner, Token: []byte(c.domain), State: store.DomainPending,
					Created: w.clk.Now().Unix(), NextCheck: w.clk.Now().Add(domainRetryPending).Unix()}, limits, w.clk.Now()); err != nil {
					t.Fatal(err)
				}
				added[c.account]++
				churned++
			}
		}
		hd, err := a.store.Domain(ctx, testHostedName, "mallory@a.test")
		if err != nil {
			t.Fatal(err)
		}
		if hd.State == store.DomainActive {
			break
		}
		round := w.clk.Now()
		watch.mu.Lock()
		seen := len(watch.watched)
		watch.mu.Unlock()
		a.CheckDueDomains(ctx)
		watch.mu.Lock()
		for _, at := range watch.watched[seen:] {
			checks++
			worst = max(worst, at.Sub(time.Unix(hd.NextCheck, 0)))
		}
		watch.mu.Unlock()
		after, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
		if after.StreakChecks < prev {
			resets++
		}
		prev = after.StreakChecks
		longest = max(longest, after.StreakChecks)
		w.clk.advanceTo(round.Add(time.Minute))
	}
	due, _ := a.store.DueDomains(ctx, w.clk.Now(), 1<<20, 1<<20)
	t.Logf("%s: %d accounts, workers %d (%d kept for checks that may count), batch %d, %dh, churn %v, add limit %v: %d re-adds, %d churn attempts held back by the limit; the claimant's checks %d, worst %v after its time, run resets %d, longest run %d; %d silent lookups, %d tarpitted checks; %d claims due at the end",
		sh.name, sh.accounts, a.checks.workers, a.checks.counting, a.checks.batch, hours, churn, !unlimited, churned, refused, checks, worst.Round(time.Second), resets, longest, slow.n.Load(), watch.tarpits, len(due))
	if worst > 3*time.Minute {
		t.Errorf("the claimant's check ran %v after its time", worst)
	}
	if resets > 0 {
		t.Errorf("the claimant's run started again %d times", resets)
	}
	if want := hours/int(takeoverSlot/time.Hour) - 1; longest < want {
		t.Errorf("the claimant's run reached %d checks in %d hours, want %d", longest, hours, want)
	}
}
