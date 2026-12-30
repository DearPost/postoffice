package pushgw

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// invalidAbove makes the test APNs answer that tokens of devToken(i) with
// i ≥ from are invalid, and counts its calls.
func invalidAbove(x *gwTest, from byte) *atomic.Int64 {
	var calls atomic.Int64
	x.apns.setOutcome(func(t Target) Outcome {
		calls.Add(1)
		if t.Token[0] >= from {
			return Outcome{Result: Gone, Reason: "BadDeviceToken"}
		}
		return Outcome{Result: Delivered}
	})
	return &calls
}

// An attack on push services: domains made for the purpose sent
// signals for handles of made-up tokens, and the gateway called APNs or
// FCM with every one. A domain that is not established now gets
// unprovenPerHour pushes to tokens no push service accepted yet, of which
// only the invalid ones are spent; tokens a push service accepted are
// never held up.
func TestGatewayUnprovenTokensOfANewDomain(t *testing.T) {
	x := newGWTest(t, nil)
	calls := invalidAbove(x, 0xe0)
	o := x.office("sybil.example")
	good := x.mustRegister(o, devToken(1))
	if r := x.signal(o, good); r[0].Status != dearpost.SignalSent {
		t.Fatalf("a valid token: %+v", r)
	}
	// Valid new tokens spend nothing. (Few, so that the invalid ones
	// below stay under minRatioAttempts.)
	for i := range 2 {
		if r := x.signal(o, x.mustRegister(o, devToken(byte(2+i)))); r[0].Status != dearpost.SignalSent {
			t.Fatalf("valid token %d: %+v", i, r)
		}
	}
	before := calls.Load()
	var bad [][]byte
	for i := range unprovenPerHour + 3 {
		bad = append(bad, x.mustRegister(o, devToken(byte(0xe0+i))))
	}
	gone, refused := 0, 0
	for _, h := range bad {
		switch r := x.signal(o, h); r[0].Status {
		case dearpost.SignalGone:
			gone++
		case dearpost.SignalLater:
			refused++
		}
	}
	if gone != unprovenPerHour || refused != 3 || calls.Load()-before != unprovenPerHour {
		t.Fatalf("%d gone, %d refused, %d calls", gone, refused, calls.Load()-before)
	}
	if x.gw.Stats.UnprovenRefused.Load() != 3 || x.gw.Stats.UnprovenInvalid.Load() != unprovenPerHour {
		t.Fatalf("stats %d %d", x.gw.Stats.UnprovenRefused.Load(), x.gw.Stats.UnprovenInvalid.Load())
	}
	// A new valid token waits too; a proven one does not.
	if r := x.signal(o, x.mustRegister(o, devToken(0x40))); r[0].Status != dearpost.SignalLater {
		t.Fatalf("an unproven token after the budget: %+v", r)
	}
	x.clk.Advance(x.gw.cfg.Window)
	if r := x.signal(o, good); r[0].Status != dearpost.SignalSent {
		t.Fatalf("a proven token: %+v", r)
	}
	// The budget comes back over the hour; other domains have their own.
	other := x.office("other.example")
	if r := x.signal(other, x.mustRegister(other, devToken(0xf0))); r[0].Status != dearpost.SignalGone {
		t.Fatalf("another domain: %+v", r)
	}
	x.clk.Advance(time.Hour / unprovenPerHour)
	if r := x.signal(o, x.mustRegister(o, devToken(0x41))); r[0].Status != dearpost.SignalSent {
		t.Fatalf("later: %+v", r)
	}
}

// A domain, established or not, whose pushes to unproven tokens were
// invalid more than invalidRatio of the time, of at least
// minRatioAttempts, gets cutPerHour of them until the ratio is below again.
func TestGatewayInvalidTokenRatio(t *testing.T) {
	x := newGWTest(t, nil)
	calls := invalidAbove(x, 0xe0)
	x.clk.Advance(restartGrace) // see TestGatewayInvalidTokensAfterRestart
	e := x.office("busy.example")
	x.establish(e)
	good := x.mustRegister(e, devToken(1))
	x.signal(e, good)
	// 15% invalid: no cut.
	for i := range 17 {
		x.signal(e, x.mustRegister(e, devToken(byte(2+i))))
	}
	for i := range 3 {
		x.signal(e, x.mustRegister(e, devToken(byte(0xe0+i))))
	}
	if r := x.signal(e, x.mustRegister(e, devToken(0x30))); r[0].Status != dearpost.SignalSent {
		t.Fatalf("at 15%%: %+v", r)
	}
	// Over 20% (5 of 24): one an hour.
	for i := range 2 {
		x.signal(e, x.mustRegister(e, devToken(byte(0xe3+i))))
	}
	before := calls.Load()
	if r := x.signal(e, x.mustRegister(e, devToken(0xe5))); r[0].Status != dearpost.SignalGone {
		t.Fatalf("the one of the hour: %+v", r)
	}
	for i := range 3 {
		if r := x.signal(e, x.mustRegister(e, devToken(byte(0x32+i)))); r[0].Status != dearpost.SignalLater {
			t.Fatalf("over the ratio: %+v", r)
		}
	}
	if calls.Load()-before != 1 || x.gw.Stats.CutRefused.Load() != 3 {
		t.Fatalf("%d calls, %d refusals counted", calls.Load()-before, x.gw.Stats.CutRefused.Load())
	}
	x.clk.Advance(x.gw.cfg.Window)
	if r := x.signal(e, good); r[0].Status != dearpost.SignalSent {
		t.Fatalf("a proven token: %+v", r)
	}
	// Two hours later the counts are gone.
	x.clk.Advance(2 * time.Hour)
	for i := range 3 {
		if r := x.signal(e, x.mustRegister(e, devToken(byte(0x40+i)))); r[0].Status != dearpost.SignalSent {
			t.Fatalf("recovered: %+v", r)
		}
	}
}

// The first pushes to many new devices of a new domain at once are not
// refused for each other: the budget is taken for a push's time only and
// those waiting get it back when the pushes under way are accepted.
func TestGatewayUnprovenBurstOfValidTokens(t *testing.T) {
	x := newGWTest(t, nil)
	x.apns.setOutcome(func(Target) Outcome {
		time.Sleep(2 * time.Millisecond)
		return Outcome{Result: Delivered}
	})
	o := x.office("new.example")
	var hs [][]byte
	for i := range 4 * unprovenPerHour {
		hs = append(hs, x.mustRegister(o, devToken(byte(1+i))))
	}
	for i, r := range x.signal(o, hs...) {
		if r.Status != dearpost.SignalSent {
			t.Fatalf("token %d: %+v", i, r)
		}
	}
}
