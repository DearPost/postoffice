package pushgw

import (
	"testing"

	"github.com/DearPost/protocol/go/dearpost"
)

// After a restart the gateway does not know which tokens were accepted
// before: a few invalid ones do not hold up the devices of the post office
// that registered before the restart or on the day after it, many still do.
func TestGatewayInvalidTokensAfterRestart(t *testing.T) {
	x := newGWTest(t, nil)
	invalidAbove(x, 0xb0)
	x.clk.Advance(2 * restartGrace)
	e := x.office("busy.example")
	var known [][]byte
	for i := range 40 {
		known = append(known, x.mustRegister(e, devToken(byte(1+i))))
	}
	x.restart()
	x.establish(e)
	invalid := func(from, n int) {
		t.Helper()
		for i := range n {
			x.signal(e, x.mustRegister(e, devToken(byte(from+i))))
		}
	}
	invalid(0xb0, 2*minRatioAttempts)
	if n := x.gw.Stats.UnprovenInvalid.Load(); n != 2*minRatioAttempts {
		t.Fatalf("%d invalid pushes", n)
	}
	for i, h := range known[:5] {
		if r := x.signal(e, h); r[0].Status != dearpost.SignalSent {
			t.Fatalf("device %d, known before the restart: %+v", i, r)
		}
	}
	if r := x.signal(e, x.mustRegister(e, devToken(0x40))); r[0].Status != dearpost.SignalSent {
		t.Fatalf("a device that registers again on that day: %+v", r)
	}

	// A day later new handles are of new tokens again.
	x.clk.Advance(restartGrace)
	x.publish(e.domain, e.key)
	invalid(0xd8, minRatioAttempts+2)
	if r := x.signal(e, x.mustRegister(e, devToken(0x41))); r[0].Status != dearpost.SignalLater {
		t.Fatalf("a new token a day later: %+v", r)
	}
	if r := x.signal(e, known[10]); r[0].Status != dearpost.SignalSent {
		t.Fatalf("a device known before the restart, a day later: %+v", r)
	}
	// Past graceInvalid the older handles wait too.
	for range graceInvalid {
		x.gw.send.ratios.add(domOf(e.domain).unit(), true, x.clk.Now())
	}
	x.signal(e, known[11])
	if r := x.signal(e, known[12]); r[0].Status != dearpost.SignalLater {
		t.Fatalf("past the invalid pushes a restart excuses: %+v", r)
	}
}

// A security notice of a listed post office reaches a new device while the
// post office is cut for invalid tokens of others, however many warnings
// there are; notices to made-up tokens are bounded.
func TestGatewaySecurityNoticeWhileCut(t *testing.T) {
	x := newGWTest(t, nil)
	calls := invalidAbove(x, 0xc0)
	e, unlisted := x.office("busy.example"), x.office("unlisted.example")
	x.list(e)
	x.clk.Advance(restartGrace)
	x.publish(e.domain, e.key)
	x.publish(unlisted.domain, unlisted.key)
	x.establish(e, unlisted)
	for i, o := range []testOffice{e, unlisted} {
		for range 2 * minRatioAttempts {
			x.gw.send.ratios.add(domOf(o.domain).unit(), true, x.clk.Now())
		}
		x.signal(o, x.mustRegister(o, devToken(byte(0xf0+i)))) // the one of the hour
		if r := x.signal(o, x.mustRegister(o, withTexts(devToken(1)))); r[0].Status != dearpost.SignalLater {
			t.Fatalf("an ordinary signal of %s: %+v", o.domain, r)
		}
	}
	for i := range 2 * cutNoticesPerHour {
		if r := x.notice(e, dearpost.NoticeSecurity, x.mustRegister(e, withTexts(devToken(byte(2+i))))); r[0].Status != dearpost.SignalSent {
			t.Fatalf("warning %d: %+v", i, r)
		}
	}
	if got := x.apns.shown(); got[len(got)-1] != dearpost.NoticeSecurity {
		t.Fatalf("shown %q", got)
	}
	if r := x.notice(unlisted, dearpost.NoticeSecurity, x.mustRegister(unlisted, withTexts(devToken(0xb0)))); r[0].Status != dearpost.SignalLater {
		t.Fatalf("a post office that is not listed: %+v", r)
	}
	before := calls.Load()
	for i := range 2 * cutNoticesPerHour {
		x.notice(e, dearpost.NoticeSecurity, x.mustRegister(e, withTexts(devToken(byte(0xc1+i)))))
	}
	if n := calls.Load() - before; n != cutNoticesPerHour {
		t.Fatalf("%d notices to made-up tokens in an hour, want %d", n, cutNoticesPerHour)
	}
}
