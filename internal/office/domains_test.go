package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

func descriptorStatus(t *testing.T, base, domain string) int {
	t.Helper()
	resp, err := http.Get(base + "/.well-known/dearpost?domain=" + domain)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestHostedDomain(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := w.register("bob@b.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}

	st, err := owner.AddDomain(ctx, "Example.ORG.")
	if err != nil {
		t.Fatal(err)
	}
	host, port := a.srvTarget()
	if st.Domain != testHostedName || st.State != dearpost.DomainPending || st.TXTName != "_dearpost-owner.example.org" ||
		st.SRVName != "_dearpost._tcp.example.org" || st.SRVTarget != host || st.SRVPort != uint64(port) {
		t.Fatalf("status %+v", st)
	}
	fp, tok, err := dearpost.ParseDomainOwnerTXT(st.TXTValue)
	if err != nil || !bytes.Equal(fp, a.DomainKey().Fingerprint()) || len(tok) != 16 {
		t.Fatalf("TXT value %q: %v", st.TXTValue, err)
	}
	// Adding it again returns the same claim.
	if again, _ := owner.AddDomain(ctx, testHostedName); again.TXTValue != st.TXTValue {
		t.Fatal("claim not idempotent")
	}
	// Without the DNS records nothing is served.
	if st, err = owner.VerifyDomain(ctx, testHostedName); err != nil || st.State != dearpost.DomainPending || st.Problem == "" {
		t.Fatalf("verify without records: %+v %v", st, err)
	}
	if descriptorStatus(t, a.base, testHostedName) != http.StatusNotFound {
		t.Fatal("pending domain served")
	}
	p.dns.set(st)
	if st, err = owner.VerifyDomain(ctx, testHostedName); err != nil || st.State != dearpost.DomainActive || st.Problem != "" {
		t.Fatalf("verify: %+v %v", st, err)
	}
	if descriptorStatus(t, a.base, testHostedName) != http.StatusOK {
		t.Fatal("active domain not served")
	}

	// The owner gives out addresses one by one.
	if _, err := w.register("carol@example.org", p.ios(w.clk, "carol-apple"), nil); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("registration without a grant: %v", err)
	}
	if _, err := owner.GrantAddress(ctx, "postmaster@example.org"); errCode(err) != dearpost.ErrCodeNameReserved {
		t.Fatalf("grant for postmaster: %v", err)
	}
	if _, err := owner.GrantAddress(ctx, "carol@other.org"); errCode(err) != dearpost.ErrCodeNoSuchDomain {
		t.Fatalf("grant on a domain the owner does not host: %v", err)
	}
	g, err := owner.GrantAddress(ctx, "carol@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.register("dave@example.org", p.ios(w.clk, "dave-apple"), g.Grant); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("grant for another address: %v", err)
	}
	carol, err := w.register("carol@example.org", p.ios(w.clk, "carol-apple"), g.Grant)
	if err != nil {
		t.Fatalf("registration with a grant: %v", err)
	}
	if _, err := w.register("carol2@example.org", p.ios(w.clk, "carol-apple"), g.Grant); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("used grant: %v", err)
	}
	// Service names are the owner's to give on their domain.
	if _, err := owner.GrantAddress(ctx, "admin@example.org"); err != nil {
		t.Fatalf("grant for admin on a hosted domain: %v", err)
	}

	// Letters flow between the hosted domain and another office.
	if _, err := bob.Send(ctx, "carol@example.org", "hi Carol", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := letterBodies(t, carol, inboxItems(t, carol)); len(got) != 1 || got[0] != "hi Carol" {
		t.Fatalf("carol got %v", got)
	}
	if _, err := carol.Send(ctx, "bob@b.test", "hi Bob", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := letterBodies(t, bob, inboxItems(t, bob)); len(got) != 1 || got[0] != "hi Bob" {
		t.Fatalf("bob got %v", got)
	}

	// The domain cannot be removed while it has addresses.
	if err := owner.RemoveDomain(ctx, testHostedName); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("remove with addresses: %v", err)
	}
	// Nobody else can take it while it is served.
	other, err := w.register("other@a.test", p.ios(w.clk, "other-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ost, err := other.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(ost) // both owners' TXT records are published
	if ost, err = other.VerifyDomain(ctx, testHostedName); err != nil || ost.State != dearpost.DomainPending {
		t.Fatalf("second owner: %+v %v", ost, err)
	}

	// Short DNS trouble does not count against the domain, and checks of
	// the other owner's claim do not change what is served.
	p.dns.setFail(true)
	oc, err := a.store.Domain(ctx, testHostedName, "other@a.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.checkAndSave(ctx, oc, true, true); err != nil || !a.isHosted(testHostedName) {
		t.Fatalf("check of another owner's claim: %v", err)
	}
	for range 5 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if !a.isHosted(testHostedName) {
		t.Fatal("suspended for DNS timeouts")
	}
	// The checks back off while the lookups keep failing: 15 minutes,
	// doubling, up to the day a served domain waits between checks.
	// Without the backoff there would be a check in each of the 120
	// hourly rounds.
	if hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); hd.Neutral < 5 || hd.Neutral > 18 {
		t.Fatalf("checks did not back off in 5 days of DNS timeouts: %d in a row", hd.Neutral)
	}
	p.dns.setFail(false)
	for i := 0; ; i++ {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
		if st, _ := owner.DomainStatus(ctx, testHostedName); st.LastVerified == uint64(w.clk.Now().Unix()) {
			break
		}
		if time.Duration(i)*time.Hour > domainRecheckActive*5/4 {
			t.Fatal("not verified after DNS recovered")
		}
	}

	// The records are gone: after three failed checks and three days the
	// domain is suspended.
	p.dns.clear(st)
	for range 71 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if !a.isHosted(testHostedName) {
		t.Fatal("suspended too early")
	}
	for range 26 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if a.isHosted(testHostedName) {
		t.Fatal("not suspended")
	}
	if st, _ := owner.DomainStatus(ctx, testHostedName); st.State != dearpost.DomainSuspended || st.Problem == "" {
		t.Fatalf("status after loss: %+v", st)
	}
	if descriptorStatus(t, a.base, testHostedName) != http.StatusNotFound {
		t.Fatal("suspended domain served")
	}
	if _, err := carol.Send(ctx, "bob@b.test", "anyone?", client.SendOptions{}); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("send from a suspended domain: %v", err)
	}

	// The records come back: served again at the next check.
	p.dns.set(st)
	w.clk.Advance(domainRecheckSuspend * 5 / 4) // the latest it falls
	a.CheckDueDomains(ctx)
	if !a.isHosted(testHostedName) {
		t.Fatal("not served again")
	}
	// Days have passed: Carol's device replaces its prekey stock, as it
	// does at least weekly (PROTOCOL.md, section 6.3).
	if _, err := carol.UploadPrekeys(ctx, 10, true); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Send(ctx, "carol@example.org", "welcome back", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestHostedDomainClaims(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"a.test", "mail.a.test"} {
		if _, err := owner.AddDomain(ctx, d); errCode(err) != dearpost.ErrCodeForbidden {
			t.Errorf("claim of %s: %v", d, err)
		}
	}
	for _, d := range []string{"one.org", "two.org"} {
		if _, err := owner.AddDomain(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	// At most two claims wait for their records at a time.
	if _, err := owner.AddDomain(ctx, "three.org"); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("third unverified claim: %v", err)
	}
	one, _ := owner.DomainStatus(ctx, "one.org")
	p.dns.set(one)
	if st, err := owner.VerifyDomain(ctx, "one.org"); err != nil || st.State != dearpost.DomainActive {
		t.Fatalf("verify one.org: %+v %v", st, err)
	}
	if _, err := owner.AddDomain(ctx, "three.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.AddDomain(ctx, "four.org"); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("fourth domain: %v", err)
	}
	list, err := owner.Domains(ctx)
	if err != nil || len(list) != 3 {
		t.Fatalf("list: %v %v", list, err)
	}
	// An unused claim can be removed; a forgotten one expires.
	if err := owner.RemoveDomain(ctx, "three.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.DomainStatus(ctx, "three.org"); errCode(err) != dearpost.ErrCodeNoSuchDomain {
		t.Fatalf("removed claim: %v", err)
	}
	for range 8 * 24 * 4 {
		w.clk.Advance(15 * time.Minute)
		a.CheckDueDomains(ctx)
	}
	if list, _ := owner.Domains(ctx); len(list) != 1 || list[0].Domain != "one.org" {
		t.Fatalf("claims did not expire: %v", list)
	}

	// A claim removed while its check runs is not served afterwards.
	gone, err := owner.AddDomain(ctx, "gone.org")
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(gone)
	hd, err := a.store.Domain(ctx, "gone.org", "holder@a.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.DeleteDomainClaim(ctx, "gone.org", "holder@a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.checkAndSave(ctx, hd, true, true); err != nil || a.isHosted("gone.org") {
		t.Fatalf("removed claim served: %v", err)
	}
	// Other people's claims are invisible.
	stranger, _ := w.register("stranger@a.test", p.ios(w.clk, "stranger-apple"), nil)
	if _, err := owner.AddDomain(ctx, "mine.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := stranger.DomainStatus(ctx, "mine.org"); errCode(err) != dearpost.ErrCodeNoSuchDomain {
		t.Fatalf("stranger sees a claim: %v", err)
	}
}

func TestApplyCheck(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	half := func(d time.Duration) time.Duration { return d / 2 }
	active := store.HostedDomain{State: store.DomainActive, LastVerified: now.Add(-80 * time.Hour).Unix(), Failures: 2, Problem: "before", NextCheck: 7}
	gone := checkResult{problem: "gone", fresh: true, authentic: true}
	got := applyCheck(active, gone, "", now, half)
	if got.State != store.DomainSuspended || got.Failures != 3 {
		t.Fatalf("third failure after 80 hours: %+v", got)
	}
	// Failures that may be forged never suspend the owner: a timeout, an
	// answer not validated (an unsigned zone), and any answer with no
	// counting resolver.
	for _, res := range []checkResult{
		{transient: true, problem: "timeout"},
		{problem: "gone", fresh: true},
		{problem: "gone"},
	} {
		got = applyCheck(active, res, "", now, half)
		if got.State != store.DomainActive || got.Failures != 2 || got.Problem != res.problem {
			t.Fatalf("failure %+v: %+v", res, got)
		}
	}
	if got := applyCheck(active, checkResult{problem: "gone", fresh: true}, "", now, half); got.NextCheck != now.Add(domainRecheckActive).Unix() {
		t.Fatalf("failure in an unsigned zone checked again at %v", time.Unix(got.NextCheck, 0).Sub(now))
	}
	// A check the office could not trust its resolver for changes nothing
	// but when the claim is checked again.
	for _, hd := range []store.HostedDomain{active, {State: store.DomainSuspended, Failures: 4, Problem: "before"}} {
		got := applyCheck(hd, checkResult{officeSide: true}, "", now, half)
		want := hd
		want.NextCheck = now.Add(domainRetryTransient).Unix()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("office-side failure: %+v", got)
		}
	}
	recent := store.HostedDomain{State: store.DomainActive, LastVerified: now.Add(-10 * time.Hour).Unix(), Failures: 5}
	if got := applyCheck(recent, gone, "", now, half); got.State != store.DomainActive {
		t.Fatalf("suspended within 72 hours: %+v", got)
	}
	for _, res := range []checkResult{{ok: true, fresh: true, authentic: true}, {ok: true, fresh: true}, {ok: true}} {
		if got := applyCheck(store.HostedDomain{State: store.DomainSuspended, Failures: 4}, res, "", now, half); got.State != store.DomainActive || got.LastVerified != now.Unix() || got.Failures != 0 {
			t.Fatalf("records back, %+v: %+v", res, got)
		}
	}
	// The checks of a held domain fall at random times, from 3/4 to 5/4 of
	// the usual wait.
	for _, c := range []struct {
		hd   store.HostedDomain
		res  checkResult
		wait time.Duration
	}{
		{store.HostedDomain{State: store.DomainActive}, checkResult{ok: true, fresh: true, authentic: true}, domainRecheckActive},
		{store.HostedDomain{State: store.DomainSuspended}, gone, domainRecheckSuspend},
		{active, checkResult{transient: true}, domainRetryTransient},
	} {
		lo := applyCheck(c.hd, c.res, "", now, func(time.Duration) time.Duration { return 0 })
		hi := applyCheck(c.hd, c.res, "", now, func(d time.Duration) time.Duration { return d - time.Second })
		if lo.NextCheck != now.Add(c.wait*3/4).Unix() || hi.NextCheck != now.Add(c.wait*5/4-time.Second).Unix() {
			t.Fatalf("next check of %s after %+v: from %v to %v", c.hd.State, c.res, time.Unix(lo.NextCheck, 0).Sub(now), time.Unix(hi.NextCheck, 0).Sub(now))
		}
	}

	// Another owner's claim is active: never this one.
	claim := store.HostedDomain{State: store.DomainPending, Created: now.Unix(), StreakChecks: 2, StreakFirst: now.Unix()}
	ok := checkResult{ok: true, fresh: true, authentic: true}
	if got := applyCheck(claim, ok, store.DomainActive, now, half); got.State != store.DomainPending || got.Problem != problemInUse || got.StreakChecks != 0 {
		t.Fatalf("while another claim is active: %+v", got)
	}
	// Another owner's claim is suspended: a validated check in every slot,
	// each at the random time the office scheduled, the first and the last
	// at least 72 hours apart. The slots start at the claim's anchor, not
	// at the first check of its run, which the claimant may see: 13 checks
	// if the first fell no later in its slot than the last, else 14.
	var at time.Time
	for _, c := range []struct {
		offset time.Duration // of the first check in its slot
		checks int
	}{{2 * time.Hour, takeoverChecks}, {(takeoverSlot - takeoverSlotMargin) / 2, takeoverChecks}, {5 * time.Hour, takeoverChecks + 1}} {
		anchor := now.Add(-c.offset)
		claim = store.HostedDomain{State: store.DomainPending, Created: now.Unix(), SlotAnchor: anchor.Unix()}
		at = now
		for i := range c.checks - 1 {
			claim = applyCheck(claim, ok, store.DomainSuspended, at, half)
			if claim.State != store.DomainPending || claim.StreakChecks != i+1 || claim.StreakFirst != now.Unix() || claim.Problem != problemTakeoverWait || claim.SlotAnchor != anchor.Unix() {
				t.Fatalf("first check %v into its slot, check %d: %+v", c.offset, i, claim)
			}
			next := time.Unix(claim.NextCheck, 0)
			if want := anchor.Add(time.Duration(i+1)*takeoverSlot + (takeoverSlot-takeoverSlotMargin)/2); !next.Equal(want) {
				t.Fatalf("first check %v into its slot, check %d schedules the next %v after the anchor, not %v", c.offset, i, next.Sub(anchor), want.Sub(anchor))
			}
			at = next
		}
		if got := applyCheck(claim, ok, store.DomainSuspended, at, half); got.State != store.DomainActive || at.Sub(now) < takeoverSpan {
			t.Fatalf("first check %v into its slot, check %d, %v after the first: %+v", c.offset, c.checks, at.Sub(now), got)
		}
	}
	// A second check within a slot counts nothing; a slot without a check
	// starts again.
	if got := applyCheck(claim, ok, store.DomainSuspended, at.Add(-takeoverSlot), half); got.StreakChecks != claim.StreakChecks || got.State != store.DomainPending {
		t.Fatalf("second check in a slot: %+v", got)
	}
	late := at.Add(takeoverSlot)
	if got := applyCheck(claim, ok, store.DomainSuspended, late, half); got.State != store.DomainPending || got.StreakChecks != 1 || got.StreakFirst != late.Unix() {
		t.Fatalf("after a slot without a check: %+v", got)
	}
	// Many checks in a short time are not enough either.
	quick := store.HostedDomain{State: store.DomainPending, Created: now.Unix()}
	for i := range 20 {
		quick = applyCheck(quick, ok, store.DomainSuspended, now.Add(time.Duration(i)*time.Minute), half)
	}
	if quick.State != store.DomainPending || quick.StreakChecks != 1 {
		t.Fatalf("twenty quick checks: %+v", quick)
	}
	// Any failure, even a timeout, or an answer that was not validated (an
	// unsigned zone, or no counting resolver) starts the run again. Only
	// the unsigned zone shows in the problem when the records are in
	// place; a timeout leaves the problem as it was, as a change would
	// tell the claimant that a check ran.
	for _, res := range []checkResult{
		{transient: true, problem: "timeout"},
		{problem: "no TXT record", fresh: true, authentic: true},
		{ok: true, fresh: true},
		{ok: true},
	} {
		got := applyCheck(claim, res, store.DomainSuspended, at, half)
		if got.State != store.DomainPending || got.StreakChecks != 0 || got.StreakFirst != 0 {
			t.Fatalf("after %+v: %+v", res, got)
		}
		want := map[bool]string{true: problemTakeoverWait, false: res.problem}[res.transient]
		if res.ok {
			want = problemUnsigned
		}
		if got.Problem != want {
			t.Fatalf("after %+v: problem %q", res, got.Problem)
		}
	}
	// A check the office could not trust its resolver for is not a
	// failure: the run goes on, the problem stays, and the check is made
	// again within its slot while there is time left in it.
	got = applyCheck(claim, checkResult{officeSide: true}, store.DomainSuspended, at, half)
	anchor := time.Unix(claim.SlotAnchor, 0)
	end := anchor.Add(time.Duration(slotIndex(anchor, time.Unix(claim.StreakFirst, 0))+claim.StreakChecks+1) * takeoverSlot)
	if got.StreakChecks != claim.StreakChecks || got.StreakFirst != claim.StreakFirst || got.Problem != claim.Problem ||
		got.NextCheck <= at.Unix() || got.NextCheck > end.Add(-domainRetryLate).Unix() || got.NextCheck > at.Add(domainRetryTransient+time.Minute).Unix() {
		t.Fatalf("office-side failure in a run: %+v, next in %v", got, time.Unix(got.NextCheck, 0).Sub(at))
	}
	nearEnd := end.Add(-domainRetryLate - 10*time.Minute)
	if got := applyCheck(claim, checkResult{officeSide: true}, store.DomainSuspended, nearEnd, half); got.NextCheck <= nearEnd.Unix() || got.NextCheck > end.Add(-domainRetryLate).Unix() {
		t.Fatalf("office-side failure near the end of a slot: next in %v", time.Unix(got.NextCheck, 0).Sub(nearEnd))
	}
	lastMinutes := end.Add(-domainRetryLate)
	if got := applyCheck(claim, checkResult{officeSide: true}, store.DomainSuspended, lastMinutes, half); got.StreakChecks != claim.StreakChecks || got.NextCheck <= end.Unix() {
		t.Fatalf("office-side failure at the end of a slot: %+v", got)
	}
	// The first activation of a domain nobody holds needs neither a
	// signed zone nor a fresh answer.
	if got := applyCheck(store.HostedDomain{State: store.DomainPending, Created: now.Unix()}, checkResult{ok: true}, "", now, half); got.State != store.DomainActive {
		t.Fatalf("first activation: %+v", got)
	}
}

// TestApplyVerify: a check the owner of a held domain asks for counts for
// nothing; it only shows the records and may bring a suspended domain
// back at once, with the office's own check soon after.
// TestNeutralRetry: 15 minutes, doubling, up to the normal wait.
func TestNeutralRetry(t *testing.T) {
	for _, c := range []struct {
		n      int
		normal time.Duration
		want   time.Duration
	}{
		{0, domainRecheckActive, 15 * time.Minute},
		{1, domainRecheckActive, 15 * time.Minute},
		{2, domainRecheckActive, 30 * time.Minute},
		{3, domainRecheckActive, time.Hour},
		{7, domainRecheckActive, 16 * time.Hour},
		{8, domainRecheckActive, domainRecheckActive},
		{1000, domainRecheckActive, domainRecheckActive},
		{5, takeoverSlot, 4 * time.Hour},
		{6, takeoverSlot, takeoverSlot},
		{3, domainRetryPending, domainRetryPending},
	} {
		if got := neutralRetry(c.n, c.normal); got != c.want {
			t.Fatalf("neutralRetry(%d, %v) = %v, want %v", c.n, c.normal, got, c.want)
		}
	}
}

// TestApplyCheckNeutral: a claim whose zone's servers keep its checks from
// deciding (an answer not shown fresh, a walk that failed, a lookup that
// failed for now) backs off, and a check that decides starts again from
// 15 minutes. In a run toward a takeover such a check is made again within
// its slot at most domainSlotRetries times in a row. A check the office
// could not trust its own resolver for (not proven, cached, the resolver
// down) does not back off.
func TestApplyCheckNeutral(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	half := func(d time.Duration) time.Duration { return d / 2 } // around(d) is d
	neutral := checkResult{officeSide: true, neutral: true}
	for _, c := range []struct {
		hd     store.HostedDomain
		other  string
		res    checkResult
		normal time.Duration
	}{
		{store.HostedDomain{State: store.DomainActive, LastVerified: now.Unix()}, "", neutral, domainRecheckActive},
		{store.HostedDomain{State: store.DomainActive, LastVerified: now.Unix()}, "", checkResult{transient: true, problem: "timeout"}, domainRecheckActive},
		{store.HostedDomain{State: store.DomainSuspended}, "", neutral, domainRecheckSuspend},
		{store.HostedDomain{State: store.DomainPending, Created: now.Unix(), SlotAnchor: now.Unix()}, store.DomainSuspended, neutral, takeoverSlot},
	} {
		hd, at := c.hd, now
		var waits []time.Duration
		for range 12 {
			hd = applyCheck(hd, c.res, c.other, at, half)
			next := time.Unix(hd.NextCheck, 0)
			waits = append(waits, next.Sub(at))
			at = next
		}
		for i, w := range waits {
			if want := neutralRetry(i+1, c.normal); w != want || hd.Neutral != 12 {
				t.Fatalf("%s claim, %+v: waits %v, %d in a row", c.hd.State, c.res, waits, hd.Neutral)
			}
		}
		if hd.State != c.hd.State || hd.Failures != c.hd.Failures {
			t.Fatalf("%s claim, %+v, changed: %+v", c.hd.State, c.res, hd)
		}
		// A check that decides ends the run of them.
		if c.other == "" {
			hd = applyCheck(hd, checkResult{ok: true, fresh: true, authentic: true}, "", at, half)
			if hd.Neutral != 0 || hd.State != store.DomainActive || time.Unix(hd.NextCheck, 0).Sub(at) != domainRecheckActive {
				t.Fatalf("after a check that decided: %+v", hd)
			}
		}
	}
	// The office's own trouble does not back off.
	for _, res := range []checkResult{{officeSide: true}} {
		hd := store.HostedDomain{State: store.DomainActive, Neutral: 6}
		if got := applyCheck(hd, res, "", now, half); got.Neutral != 6 || time.Unix(got.NextCheck, 0).Sub(now) != domainRetryTransient {
			t.Fatalf("office-side failure: %+v", got)
		}
	}

	// In a run toward a takeover, the zone's servers get domainSlotRetries
	// checks again within the slot; after that the next check falls in the
	// next slot.
	anchor := now.Add(-2 * time.Hour)
	ok := checkResult{ok: true, fresh: true, authentic: true}
	claim := store.HostedDomain{State: store.DomainPending, Created: now.Unix(), SlotAnchor: anchor.Unix()}
	claim = applyCheck(claim, ok, store.DomainSuspended, now, half)
	at := time.Unix(claim.NextCheck, 0) // in the next slot
	slotEnd := anchor.Add(2 * takeoverSlot)
	for i := range domainSlotRetries + 1 {
		claim = applyCheck(claim, neutral, store.DomainSuspended, at, half)
		next := time.Unix(claim.NextCheck, 0)
		inSlot := next.Before(slotEnd.Add(-domainRetryLate).Add(time.Second))
		if claim.StreakChecks != 1 || claim.Neutral != i+1 || inSlot != (i < domainSlotRetries) || !next.After(at) {
			t.Fatalf("neutral check %d of a run: %+v, next %v after the slot's end", i+1, claim, next.Sub(slotEnd))
		}
		at = next
	}
	if at.Sub(slotEnd) >= takeoverSlot-takeoverSlotMargin {
		t.Fatalf("the next check falls %v into the next slot", at.Sub(slotEnd))
	}
	// A check the office could not trust its resolver for is made again
	// within the slot however many came before.
	claim.Neutral = 10
	inRun := anchor.Add(takeoverSlot + time.Hour)
	if got := applyCheck(claim, checkResult{officeSide: true}, store.DomainSuspended, inRun, half); got.Neutral != 10 || !time.Unix(got.NextCheck, 0).Before(slotEnd) {
		t.Fatalf("office-side failure in a run: %+v", got)
	}
}

// TestDueDomainsPerAccount: due claims come each account's oldest first,
// then each account's second, and so on, at most perAccount of each
// account, or of each address without one.
func TestDueDomainsPerAccount(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	now := w.clk.Now()
	addTarpitDomains(t, a, p, 2, now.Add(-time.Hour))
	for i := range 6 {
		if _, err := a.store.AddDomain(ctx, store.HostedDomain{Domain: fmt.Sprintf("solo%d.org", i), Owner: "solo@a.test", Token: []byte("t"),
			State: store.DomainActive, Created: now.Unix(), NextCheck: now.Add(time.Duration(i) * time.Minute).Unix()}, store.ClaimLimits{PerOwner: 10, Pending: 2}, now); err != nil {
			t.Fatal(err)
		}
	}
	due, err := a.store.DueDomains(ctx, now.Add(time.Hour), 100, 4)
	if err != nil {
		t.Fatal(err)
	}
	per := map[string][]string{}
	rank := func(d store.DueDomain) int { return len(per[d.Account]) }
	for i, d := range due {
		if i > 0 && (rank(d) < rank(due[i-1])-1 || rank(d) == rank(due[i-1])-1 && d.NextCheck < due[i-1].NextCheck) {
			t.Fatalf("claim %d is not in turn", i)
		}
		per[d.Account] = append(per[d.Account], d.Domain)
	}
	if len(due) != 12 || len(per) != 3 {
		t.Fatalf("%d due claims of %d accounts: %v", len(due), len(per), per)
	}
	if got := per["address:solo@a.test"]; !slices.Equal(got, []string{"solo0.org", "solo1.org", "solo2.org", "solo3.org"}) {
		t.Fatalf("an address without an account: %v", got)
	}
	for k, v := range per {
		if len(v) != 4 {
			t.Fatalf("%q: %v", k, v)
		}
	}
	if due, _ := a.store.DueDomains(ctx, now.Add(time.Hour), 5, 4); len(due) != 5 {
		t.Fatalf("%d due claims, limit 5", len(due))
	}
	if due, _ := a.store.DueDomains(ctx, now.Add(-2*time.Hour), 100, 4); len(due) != 0 {
		t.Fatalf("%d claims due before their time", len(due))
	}
}

// TestFairQueue: accounts take turns, one claim each, those whose last
// check started longest ago first; a day later an account is new again.
func TestFairQueue(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	due := func(names ...string) []store.DueDomain {
		var out []store.DueDomain
		for _, n := range names {
			out = append(out, store.DueDomain{HostedDomain: store.HostedDomain{Domain: n}, Account: n[:1]})
		}
		return out
	}
	order := func(q *fairQueue, at time.Time, names ...string) string {
		var out []string
		for _, d := range q.order(due(names...), at) {
			out = append(out, d.Domain)
		}
		return strings.Join(out, " ")
	}
	var q fairQueue
	if got := order(&q, now, "a1", "a2", "b1", "a3", "c1", "c2"); got != "a1 b1 c1 a2 c2 a3" {
		t.Fatalf("first turns: %s", got)
	}
	q.started("a", now)
	q.started("b", now)
	if got := order(&q, now, "a1", "b1", "c1"); got != "c1 a1 b1" {
		t.Fatalf("after a and b had a turn: %s", got)
	}
	q.started("c", now)
	q.started("a", now)
	if got := order(&q, now, "a1", "b1", "c1"); got != "b1 c1 a1" {
		t.Fatalf("after c and a: %s", got)
	}
	if got := order(&q, now.Add(domainRecheckActive+time.Second), "a1", "b1", "c1"); got != "a1 b1 c1" || len(q.last) != 0 {
		t.Fatalf("a day later: %s, %d remembered", got, len(q.last))
	}
}

func TestApplyVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	half := func(d time.Duration) time.Duration { return d / 2 }
	active := store.HostedDomain{State: store.DomainActive, LastVerified: now.Add(-80 * time.Hour).Unix(), Failures: 2, NextCheck: now.Add(time.Hour).Unix()}
	for _, res := range []checkResult{{ok: true, fresh: true, authentic: true}, {problem: "gone", fresh: true, authentic: true}, {transient: true, problem: "timeout"}} {
		got := applyVerify(active, res, now, half)
		want := active
		want.Problem = res.problem
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("verify of an active claim, %+v: %+v", res, got)
		}
	}
	suspended := store.HostedDomain{State: store.DomainSuspended, LastVerified: now.Add(-80 * time.Hour).Unix(), Failures: 4, Problem: "gone", NextCheck: now.Add(6 * time.Hour).Unix()}
	got := applyVerify(suspended, checkResult{ok: true}, now, half)
	if got.State != store.DomainActive || got.Problem != "" || got.Failures != 4 || got.LastVerified != suspended.LastVerified ||
		got.NextCheck != now.Add(domainRetryTransient).Unix() {
		t.Fatalf("records back: %+v", got)
	}
	if got := applyVerify(suspended, checkResult{problem: "still gone"}, now, half); got.State != store.DomainSuspended || got.Problem != "still gone" || got.NextCheck != suspended.NextCheck {
		t.Fatalf("records still gone: %+v", got)
	}
}

// TestHostedDomainNewOwner: a suspended domain passes to another owner
// only after 72 hours of validated checks; the previous owner's addresses
// are then closed, and served again if the domain comes back to them.
func TestHostedDomainNewOwner(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	first, err := w.register("first@a.test", p.ios(w.clk, "first-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := w.register("bob@b.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := first.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(st)
	if _, err := first.VerifyDomain(ctx, testHostedName); err != nil {
		t.Fatal(err)
	}
	g, _ := first.GrantAddress(ctx, "carol@example.org")
	carolApp := p.ios(w.clk, "carol-apple")
	carol, err := w.register("carol@example.org", carolApp, g.Grant)
	if err != nil {
		t.Fatal(err)
	}
	unused, _ := first.GrantAddress(ctx, "erin@example.org")
	waiting, err := bob.Send(ctx, "carol@example.org", "hi", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// The domain is sold: its DNS now names another owner, who claims it
	// while the first claim is still active.
	p.dns.clear(st)
	second, err := w.register("second@a.test", p.ios(w.clk, "second-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := second.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(st2)
	if st2, err = second.VerifyDomain(ctx, testHostedName); err != nil || st2.State != dearpost.DomainPending || st2.Problem != problemInUse {
		t.Fatalf("claim while served for another owner: %+v %v", st2, err)
	}
	// While the zone is not signed, the failed checks may be forged and
	// never suspend the first claim.
	p.dns.setZones(true, false)
	for range 5 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if st1, _ := first.DomainStatus(ctx, testHostedName); st1.State != dearpost.DomainActive {
		t.Fatalf("first claim suspended without DNSSEC: %+v", st1)
	}
	// Once it is signed the first claim is suspended after 72 hours; the
	// domain does not pass while it is not signed.
	p.dns.setZones(false, false)
	for range 2 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
		if st1, _ := first.DomainStatus(ctx, testHostedName); st1.State == dearpost.DomainSuspended {
			break
		}
	}
	if st1, _ := first.DomainStatus(ctx, testHostedName); st1.State != dearpost.DomainSuspended {
		t.Fatalf("first claim %+v", st1)
	}
	p.dns.setZones(true, false)
	for range 4 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if st2, _ = second.DomainStatus(ctx, testHostedName); st2.State != dearpost.DomainPending || st2.Problem != problemUnsigned {
		t.Fatalf("passed without DNSSEC: %+v", st2)
	}
	// Signed, it passes after 72 hours of checks, and not before; a failed
	// check on the way starts the 72 hours again.
	p.dns.setZones(false, false)
	hour := func() {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	start := w.clk.Now()
	for w.clk.Now().Sub(start) < 48*time.Hour {
		hour()
	}
	stored := func() store.HostedDomain {
		hd, err := a.store.Domain(ctx, testHostedName, "second@a.test")
		if err != nil {
			t.Fatal(err)
		}
		return hd
	}
	if hd := stored(); hd.StreakChecks < 5 {
		t.Fatalf("run after 48 hours: %+v", hd)
	}
	p.dns.setFail(true)
	for stored().StreakChecks != 0 {
		hour()
	}
	p.dns.setFail(false)
	restart := w.clk.Now()
	for w.clk.Now().Sub(restart) < takeoverSpan-time.Hour {
		hour()
	}
	if st2, _ = second.DomainStatus(ctx, testHostedName); st2.State != dearpost.DomainPending || st2.Problem != problemTakeoverWait {
		t.Fatalf("passed before 72 hours of checks: %+v", st2)
	}
	if _, err := bob.Lookup(ctx, "carol@example.org"); dearpost.ErrCodeAddressClosed == errCode(err) {
		t.Fatal("closed before the domain passed")
	}
	for range 2 * 24 {
		hour()
	}
	if st2, _ := second.DomainStatus(ctx, testHostedName); st2.State != dearpost.DomainActive || !a.isHosted(testHostedName) {
		t.Fatalf("the new owner's claim: %+v", st2)
	}
	if _, err := first.DomainStatus(ctx, testHostedName); errCode(err) != dearpost.ErrCodeNoSuchDomain {
		t.Fatalf("the previous owner's claim: %v", err)
	}

	// Carol's address is closed. Senders are told so, never that it is
	// ordinary email, and the letter that waited for her comes back.
	if _, err := bob.Lookup(ctx, "carol@example.org"); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("lookup of a closed address: %v", err)
	}
	if _, err := bob.Send(ctx, "carol@example.org", "still there?", client.SendOptions{}); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("letter to a closed address: %v", err)
	}
	var ae *client.APIError
	if _, err := carol.Inbox(ctx); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed || ae.Status != http.StatusGone {
		t.Fatalf("device of a closed address: %v", err)
	}
	// A device learns that its address is closed only once its request
	// verifies.
	impostor := &dearpost.Device{Address: carol.Device.Address, Identity: carol.Device.Identity, Key: bob.Device.Key, ID: carol.Device.ID, Cert: carol.Device.Cert}
	ic := client.New(carol.Base, impostor)
	ic.Now = carol.Now
	if _, err := ic.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
		t.Fatalf("closed address told to a request that does not verify: %v", err)
	}
	// So does a lookup signed by her identity key, by someone who lost
	// every device.
	if _, err := carol.LookupOwn(ctx); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("own lookup of a closed address: %v", err)
	}
	other, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	stray := client.New(carol.Base, &dearpost.Device{Address: carol.Device.Address, Identity: other, Key: carol.Device.Key, ID: carol.Device.ID, Cert: carol.Device.Cert})
	stray.Now = carol.Now
	if _, err := stray.LookupOwn(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
		t.Fatalf("closed address told to an own lookup that does not verify: %v", err)
	}
	a.Sweep(ctx)
	w.offices["b.test"].Sweep(ctx)
	returned := false
	for _, it := range inboxItems(t, bob) {
		if it.Return != nil && bytes.Equal(it.Return.EnvelopeID, waiting.EnvelopeID) && it.Return.Reason == dearpost.ReturnClosed {
			returned = true
		}
	}
	if !returned {
		t.Fatal("the waiting letter did not come back as closed")
	}

	// Carol leaves a move pointer; senders get it with the closed answer.
	if err := carol.PublishMove(ctx, "carol@b.test"); err != nil {
		t.Fatalf("move pointer: %v", err)
	}
	_, err = bob.Lookup(ctx, "carol@example.org")
	if !errors.As(err, &ae) || ae.Move == nil || ae.Move.To != "carol@b.test" || ae.Move.Verify(carol.Device.Identity.Public()) != nil {
		t.Fatalf("closed answer without the pointer: %v", err)
	}
	if _, err := bob.Claim(ctx, "carol@example.org"); !errors.As(err, &ae) || ae.Move == nil {
		t.Fatalf("claim without the pointer: %v", err)
	}
	// Only a pointer signed by the address's identity key, and only from an
	// address that is closed, within 30 days.
	forged, _ := dearpost.NewMovePointer(bob.Device.Identity, "carol@example.org", "mallory@b.test", w.clk.Now())
	if code := signedPost(t, carol, "/v0/move", dearpost.MoveRequest{Move: forged, Show: true}); code != http.StatusBadRequest {
		t.Fatalf("pointer signed by another key: %d", code)
	}
	if err := bob.PublishMove(ctx, "bob@elsewhere.test"); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("pointer for an open address: %v", err)
	}
	w.clk.Advance(dearpost.MovePointerWindow + time.Hour)
	if err := carol.PublishMove(ctx, "carol@c.test"); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("pointer after 30 days: %v", err)
	}
	if _, err := bob.Lookup(ctx, "carol@example.org"); !errors.As(err, &ae) || ae.Move == nil || ae.Move.To != "carol@b.test" {
		t.Fatalf("pointer after 30 days: %v", err)
	}
	// 90 days after the closure the pointer is deleted; the address stays
	// closed.
	closedAt, _ := a.store.AddressClosed(ctx, "carol@example.org")
	w.clk.Advance(closedAt.Add(dearpost.MovePointerKept - time.Minute).Sub(w.clk.Now()))
	if _, err := bob.Lookup(ctx, "carol@example.org"); !errors.As(err, &ae) || ae.Move == nil {
		t.Fatalf("pointer before 90 days: %v", err)
	}
	w.clk.Advance(2 * time.Minute)
	if _, err := bob.Lookup(ctx, "carol@example.org"); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed || ae.Move != nil {
		t.Fatalf("pointer after 90 days: %v", err)
	}
	a.Sweep(ctx)
	if raw, err := a.store.MovePointer(ctx, "carol@example.org", time.Time{}); err != nil || raw != nil {
		t.Fatalf("pointer kept after 90 days: %v", err)
	}

	// The name is not given out again, and the previous owner's grants are
	// void.
	if _, err := second.GrantAddress(ctx, "carol@example.org"); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("grant for the previous owner's address: %v", err)
	}
	if _, err := w.register("erin@example.org", p.ios(w.clk, "erin-apple"), unused.Grant); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("grant of the previous owner: %v", err)
	}
	// Carol's address does not count for the new owner and does not keep
	// the domain from being removed.
	if n, err := a.store.HostedAddresses(ctx, testHostedName, "second@a.test"); err != nil || n != 0 {
		t.Fatalf("addresses of the new owner: %d %v", n, err)
	}
	if err := second.RemoveDomain(ctx, testHostedName); err != nil {
		t.Fatalf("remove: %v", err)
	}

	// The domain comes back to its first owner: Carol's address is served
	// again, without the pointer.
	st, err = first.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.clear(st2)
	p.dns.set(st)
	if st, err = first.VerifyDomain(ctx, testHostedName); err != nil || st.State != dearpost.DomainActive {
		t.Fatalf("first owner again: %+v %v", st, err)
	}
	if _, err := bob.Lookup(ctx, "carol@example.org"); err != nil {
		t.Fatalf("restored address: %v", err)
	}
	if _, err := carol.Inbox(ctx); err != nil {
		t.Fatalf("device of the restored address: %v", err)
	}
	if raw, err := a.store.MovePointer(ctx, "carol@example.org", time.Time{}); err != nil || raw != nil {
		t.Fatalf("pointer of a restored address: %v", err)
	}
	if n, _ := a.store.HostedAddresses(ctx, testHostedName, "first@a.test"); n != 1 {
		t.Fatalf("restored addresses: %d", n)
	}
}

// TestTakeoverNeedsRecordsInPlace: records published only when the
// claimant asks for a check never take a domain over: those checks do not
// count, do not look the records up and do not put off the checks the
// office schedules.
func TestTakeoverNeedsRecordsInPlace(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	g, _ := owner.GrantAddress(ctx, "carol@example.org")
	if _, err := w.register("carol@example.org", p.ios(w.clk, "carol-apple"), g.Grant); err != nil {
		t.Fatal(err)
	}
	// A check the owner asks for never puts off the next scheduled one.
	w.clk.Advance(20 * time.Hour)
	before, _ := a.store.Domain(ctx, testHostedName, "holder@a.test")
	owner.VerifyDomain(ctx, testHostedName)
	if after, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); after.NextCheck > before.NextCheck {
		t.Fatalf("verify moved the next check from %d to %d", before.NextCheck, after.NextCheck)
	}
	// The owner's records are gone long enough to suspend the claim.
	p.dns.clear(st)
	for range 80 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainSuspended {
		t.Fatalf("owner %+v", s)
	}
	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	start := w.clk.Now()
	for w.clk.Now().Sub(start) < 7*24*time.Hour {
		// Records published for one verify call, then gone.
		p.dns.set(stm)
		lookups := p.dns.txtLookups(stm.TXTName)
		s, err := mallory.VerifyDomain(ctx, testHostedName)
		if err != nil || s.State == dearpost.DomainActive {
			t.Fatalf("verify: %+v %v", s, err)
		}
		if p.dns.txtLookups(stm.TXTName) != lookups {
			t.Fatal("a verify asked for while the domain is held looked the records up")
		}
		p.dns.clear(stm)
		for range 5 {
			w.clk.Advance(time.Hour)
			a.CheckDueDomains(ctx)
		}
	}
	if s, err := mallory.DomainStatus(ctx, testHostedName); err == nil && s.State == dearpost.DomainActive {
		t.Fatalf("records present only during verify calls took the domain: %+v", s)
	}
	if _, err := owner.Lookup(ctx, "carol@example.org"); errCode(err) == dearpost.ErrCodeAddressClosed {
		t.Fatal("the owner's address was closed")
	}
}

// TestTakeoverChecksHidden: while the domain is suspended, a claimant
// cannot see when the office checks its records: its domain status stays
// the same from check to check, so it cannot take the records down right
// after each one. The claim still lives on as long as the checks pass.
func TestTakeoverChecksHidden(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	p.dns.clear(st)
	for range 80 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	p.dns.set(stm)
	seen := []dearpost.DomainStatus{stm}
	checks := 0
	for range 60 {
		w.clk.Advance(time.Hour)
		before, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
		a.CheckDueDomains(ctx)
		after, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
		if after.StreakChecks != before.StreakChecks {
			checks++
		}
		s, err := mallory.DomainStatus(ctx, testHostedName)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, s)
	}
	if checks < 9 {
		t.Fatalf("only %d checks passed in 60 hours", checks)
	}
	for i, s := range seen[1:] {
		if s.LastVerified != 0 || !reflect.DeepEqual(s, seen[0]) {
			t.Fatalf("hour %d: the claimant sees a check: %+v, then %+v", i+1, seen[0], s)
		}
	}
	// The checks that passed keep the claim alive past 7 days.
	hd, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
	if hd.Alive <= hd.Created {
		t.Fatalf("keep-alive not moved: %+v", hd)
	}
}

// TestPlantedClaimExpires: a claim planted next to a served domain with
// one DNS write is shown to the owner and expires; it does not wait for
// the day the owner's records go missing to take the domain over.
func TestPlantedClaimExpires(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	if st, _ = owner.VerifyDomain(ctx, testHostedName); st.State != dearpost.DomainActive || len(st.OtherClaims) != 0 {
		t.Fatal(st)
	}
	g, _ := owner.GrantAddress(ctx, "carol@example.org")
	if _, err := w.register("carol@example.org", p.ios(w.clk, "carol-apple"), g.Grant); err != nil {
		t.Fatal(err)
	}
	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	p.dns.mu.Lock()
	p.dns.txt[stm.TXTName] = append(p.dns.txt[stm.TXTName], stm.TXTValue)
	p.dns.mu.Unlock()
	hours := func(n int) {
		for range n {
			w.clk.Advance(time.Hour)
			a.CheckDueDomains(ctx)
		}
	}
	hours(25)
	if got, _ := owner.DomainStatus(ctx, testHostedName); len(got.OtherClaims) != 1 || got.OtherClaims[0] != stm.TXTValue {
		t.Fatalf("other claims shown to the owner: %q", got.OtherClaims)
	}
	if got, _ := mallory.DomainStatus(ctx, testHostedName); len(got.OtherClaims) != 0 {
		t.Fatalf("the owner's record shown to a claimant: %q", got.OtherClaims)
	}
	hours(7 * 24)
	if _, err := mallory.DomainStatus(ctx, testHostedName); errCode(err) != dearpost.ErrCodeNoSuchDomain {
		t.Fatalf("planted claim after 8 days: %v", err)
	}
	// The owner's own TXT record goes missing; the planted one stays.
	p.dns.mu.Lock()
	p.dns.txt[stm.TXTName] = []string{stm.TXTValue}
	p.dns.mu.Unlock()
	hours(8 * 24)
	if _, err := owner.Lookup(ctx, "carol@example.org"); errCode(err) == dearpost.ErrCodeAddressClosed {
		t.Fatal("the planted claim took the domain")
	}
	if got, _ := owner.DomainStatus(ctx, testHostedName); got.State != dearpost.DomainSuspended || len(got.OtherClaims) != 1 {
		t.Fatalf("owner after 8 days without the TXT record: %+v", got)
	}
}

// TestDomainAlerts: the owner of a hosted domain hears at once when it is
// suspended, when another owner's records begin to check out for it (at
// most once a day) and when it passes; the status shows the takeover.
func TestDomainAlerts(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	var events []string
	collect := func() {
		t.Helper()
		var acks []dearpost.InboxItem
		for _, it := range inboxItems(t, owner) {
			if it.Kind == dearpost.ItemDomain && it.Domain != nil && it.Domain.Domain == testHostedName && len(it.Domain.ID) == 16 {
				events = append(events, it.Domain.Event)
				acks = append(acks, it)
			}
		}
		if len(acks) > 0 {
			if err := owner.Ack(ctx, acks...); err != nil {
				t.Fatal(err)
			}
		}
	}
	hourUntil := func(what string, done func() bool) {
		t.Helper()
		for range 10 * 24 {
			if done() {
				return
			}
			w.clk.Advance(time.Hour)
			a.CheckDueDomains(ctx)
		}
		t.Fatalf("no %s within 10 days", what)
	}
	p.dns.clear(st)
	hourUntil("suspension", func() bool {
		s, _ := owner.DomainStatus(ctx, testHostedName)
		return s.State == dearpost.DomainSuspended
	})
	collect()
	if !slices.Equal(events, []string{dearpost.DomainEventSuspended}) {
		t.Fatalf("after the suspension: %q", events)
	}
	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	p.dns.set(stm)
	claim := func() store.HostedDomain {
		hd, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
		return hd
	}
	hourUntil("takeover run", func() bool { return claim().StreakChecks > 0 })
	collect()
	if !slices.Equal(events, []string{dearpost.DomainEventSuspended, dearpost.DomainEventTakeover}) {
		t.Fatalf("after the takeover began: %q", events)
	}
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.TakeoverSince != uint64(claim().StreakFirst) {
		t.Fatalf("status during the takeover: %+v", s)
	}
	// A run that starts again within a day does not alert again.
	p.dns.setFail(true)
	hourUntil("failed check", func() bool { return claim().StreakChecks == 0 })
	p.dns.setFail(false)
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.TakeoverSince != 0 {
		t.Fatalf("status after the run broke: %+v", s)
	}
	hourUntil("second run", func() bool { return claim().StreakChecks > 0 })
	collect()
	if len(events) != 2 {
		t.Fatalf("a second run within a day: %q", events)
	}
	hourUntil("takeover", func() bool { return a.isHosted(testHostedName) })
	collect()
	if !slices.Equal(events, []string{dearpost.DomainEventSuspended, dearpost.DomainEventTakeover, dearpost.DomainEventPassed}) {
		t.Fatalf("after the domain passed: %q", events)
	}
}

// TestClosedAddressReturnsWaitingLetters: letters that wait for an address
// when it is closed come back to their senders at once, as closed.
func TestClosedAddressReturnsWaitingLetters(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	first, _ := w.register("first@a.test", p.ios(w.clk, "first-apple"), nil)
	bob, _ := w.register("bob@b.test", p.ios(w.clk, "bob-apple"), nil)
	st, _ := first.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	first.VerifyDomain(ctx, testHostedName)
	g, _ := first.GrantAddress(ctx, "carol@example.org")
	if _, err := w.register("carol@example.org", p.ios(w.clk, "carol-apple"), g.Grant); err != nil {
		t.Fatal(err)
	}
	waiting, err := bob.Send(ctx, "carol@example.org", "hi", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.dns.clear(st)
	second, _ := w.register("second@a.test", p.ios(w.clk, "second-apple"), nil)
	st2, _ := second.AddDomain(ctx, testHostedName)
	p.dns.set(st2)
	sent := w.clk.Now()
	for {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
		if a.isHosted(testHostedName) {
			if st, _ := second.DomainStatus(ctx, testHostedName); st.State == dearpost.DomainActive {
				break
			}
		}
		if w.clk.Now().Sub(sent) > dearpost.EnvelopeTTL {
			t.Fatal("the domain did not pass within 7 days")
		}
	}
	a.Sweep(ctx)
	w.offices["b.test"].Sweep(ctx)
	for _, it := range inboxItems(t, bob) {
		if it.Return != nil && bytes.Equal(it.Return.EnvelopeID, waiting.EnvelopeID) {
			if it.Return.Reason != dearpost.ReturnClosed {
				t.Fatalf("returned as %q", it.Return.Reason)
			}
			return
		}
	}
	t.Fatal("the waiting letter did not come back")
}

// TestDomainCheckFromOldSnapshot: a check computed from a claim that
// changed meanwhile is dropped, and the served set follows the store.
func TestDomainCheckFromOldSnapshot(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := owner.AddDomain(ctx, testHostedName)
	old, err := a.store.Domain(ctx, testHostedName, "holder@a.test")
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(st)
	if st, err = owner.VerifyDomain(ctx, testHostedName); err != nil || st.State != dearpost.DomainActive {
		t.Fatalf("verify: %+v %v", st, err)
	}
	// A check that read the claim before the verification finds the
	// records gone; its result is dropped.
	p.dns.clear(st)
	got, err := a.checkAndSave(ctx, old, true, true)
	if err != nil || got.State != store.DomainActive || got.Problem != "" {
		t.Fatalf("old snapshot: %+v %v", got, err)
	}
	if cur, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); cur.State != store.DomainActive || cur.Problem != "" || cur.Rev != got.Rev {
		t.Fatalf("stored after the dropped check: %+v", cur)
	}
	// The set of served domains is set again from the store every round.
	a.hosted.set(testHostedName, false)
	a.CheckDueDomains(ctx)
	if !a.isHosted(testHostedName) {
		t.Fatal("served set drifted from the store")
	}
}

// TestDomainChecksDrain: due checks are not capped at a fixed number per
// round, those of an owner with many claims, which are loaded a few at a
// time, included; and unverified claims are checked less often as they
// age.
func TestDomainChecksDrain(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	now := w.clk.Now()
	// Claims of many owners, and many claims of one owner, which are
	// loaded domainDuePerAccount at a time.
	n := 0
	add := func(domain, owner, state string) {
		t.Helper()
		if _, err := a.store.AddDomain(ctx, store.HostedDomain{
			Domain: domain, Owner: owner, Token: []byte("token"), State: state, Created: now.Unix(), NextCheck: now.Unix(),
		}, store.ClaimLimits{PerOwner: 100, Pending: 2}, now); err != nil {
			t.Fatal(err)
		}
		n++
	}
	for i := range 150 {
		add(fmt.Sprintf("d%d.org", i), fmt.Sprintf("owner%d@a.test", i), store.DomainPending)
	}
	for i := range 50 {
		add(fmt.Sprintf("m%d.org", i), "many@a.test", store.DomainActive)
	}
	a.CheckDueDomains(ctx)
	if got := p.dns.txtLookups(""); got != n {
		t.Fatalf("%d of %d due claims checked in one round", got, n)
	}
	if due, _ := a.store.DueDomains(ctx, w.clk.Now(), 1000, 1000); len(due) != 0 {
		t.Fatalf("%d claims still due", len(due))
	}

	// One claim that never verifies, over the 7 days it lives.
	if _, err := a.store.AddDomain(ctx, store.HostedDomain{
		Domain: "slow.org", Owner: "slow@a.test", Token: []byte("token"),
		State: store.DomainPending, Created: now.Unix(), NextCheck: now.Unix(),
	}, store.ClaimLimits{PerOwner: 3, Pending: 2}, now); err != nil {
		t.Fatal(err)
	}
	for range 7 * 24 * 4 {
		a.CheckDueDomains(ctx)
		w.clk.Advance(15 * time.Minute)
	}
	if got := p.dns.txtLookups(dearpost.DomainOwnerName("slow.org")); got < 30 || got > 50 {
		t.Fatalf("an unverified claim was checked %d times in 7 days", got)
	}
}

func TestPendingRetry(t *testing.T) {
	for _, c := range []struct{ age, want time.Duration }{
		{0, 15 * time.Minute}, {time.Hour, 15 * time.Minute}, {4 * time.Hour, time.Hour},
		{20 * time.Hour, 5 * time.Hour}, {48 * time.Hour, 6 * time.Hour}, {7 * 24 * time.Hour, 6 * time.Hour},
	} {
		if got := pendingRetry(c.age); got != c.want {
			t.Errorf("pendingRetry(%v) = %v, want %v", c.age, got, c.want)
		}
	}
}
