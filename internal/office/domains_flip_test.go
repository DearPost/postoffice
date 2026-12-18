package office

import (
	"context"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
)

// TestProblemFlipHidesRunStart: a claimant waiting for a suspended domain
// whose records were missing at a check sees that check's problem, but
// does not learn from her claim's problem when a later check passed and
// her run toward the takeover began: the problem gives way at a random
// time, hours from the check, unless a check fails meanwhile.
func TestProblemFlipHidesRunStart(t *testing.T) {
	ctx := context.Background()
	w, p, _, _, mallory, stm, suspended := suspendedDomain(t, 0, false)
	if !suspended {
		t.Fatal("owner not suspended")
	}
	a := w.offices["a.test"]
	var gap time.Duration
	flips := 0
	prev := stm.Problem
	for range 4 * 24 * 60 / 5 {
		w.clk.Advance(5 * time.Minute)
		if flips == 1 {
			p.dns.set(stm) // the records go in after the first failed check shows
		}
		a.CheckDueDomains(ctx)
		s, err := mallory.DomainStatus(ctx, testHostedName)
		if err != nil {
			t.Fatal(err)
		}
		if s.Problem == prev {
			continue
		}
		flips++
		prev = s.Problem
		if flips == 2 {
			hd, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
			if hd.StreakChecks == 0 || s.Problem != problemTakeoverWait {
				t.Fatalf("the second change: %q, %+v", s.Problem, hd)
			}
			gap = w.clk.Now().Sub(time.Unix(hd.StreakFirst, 0))
			break
		}
	}
	if flips != 2 {
		t.Fatalf("the problem changed %d times", flips)
	}
	if gap < time.Minute {
		t.Fatalf("the problem gave way %v after the run began: the claimant learns when it began", gap)
	}
	t.Logf("the problem gave way %v after the run began", gap)
}

// TestHoldProblem: after a failed check, a passing one keeps its problem
// shown until a random time; checks that change nothing keep that time,
// another passing one before it does not bring it forward, and a failed
// one shows its own problem at once.
func TestHoldProblem(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	half := func(d time.Duration) time.Duration { return d / 2 }
	anchor := now.Add(-time.Hour)
	failed := store.HostedDomain{State: store.DomainPending, Created: now.Unix(), SlotAnchor: anchor.Unix(), Problem: "no TXT record"}
	ok := checkResult{ok: true, fresh: true, authentic: true}
	got := applyCheck(failed, ok, store.DomainSuspended, now, half)
	until := now.Add(time.Minute + takeoverSlot/2)
	if got.StreakChecks != 1 || got.ProblemUntil != until.Unix() || shownProblem(got, now) != "no TXT record" || shownProblem(got, until) != problemTakeoverWait {
		t.Fatalf("a passing check after a failed one: %+v", got)
	}
	for name, res := range map[string]checkResult{"office side": {officeSide: true}, "transient": {transient: true, problem: "TXT lookup failed; will retry"}} {
		if next := applyCheck(got, res, store.DomainSuspended, now.Add(time.Hour), half); next.ProblemUntil != got.ProblemUntil || next.Problem != got.Problem {
			t.Fatalf("%s: %+v", name, next)
		}
	}
	if next := applyCheck(got, ok, store.DomainSuspended, now.Add(time.Hour), half); next.ProblemUntil != got.ProblemUntil || next.Problem != "no TXT record" {
		t.Fatalf("a passing check before the time: %+v", next)
	}
	later := now.Add(takeoverSlot)
	if next := applyCheck(got, ok, store.DomainSuspended, later, half); next.ProblemUntil != 0 || next.Problem != problemTakeoverWait || next.StreakChecks != 2 {
		t.Fatalf("a passing check after the time: %+v", next)
	}
	if next := applyCheck(got, checkResult{problem: "no SRV record", fresh: true, authentic: true}, store.DomainSuspended, now.Add(time.Hour), half); next.ProblemUntil != 0 || next.Problem != "no SRV record" {
		t.Fatalf("a failed check: %+v", next)
	}
	// A claim that showed no failure shows the run at once.
	quiet := failed
	quiet.Problem = problemTakeoverWait
	if next := applyCheck(quiet, ok, store.DomainSuspended, now, half); next.ProblemUntil != 0 || next.Problem != problemTakeoverWait {
		t.Fatalf("no failure shown before: %+v", next)
	}
}
