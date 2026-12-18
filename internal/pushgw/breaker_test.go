package pushgw

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

func TestGatewayUnservedAppIsLater(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("writeme.here")
	h := x.mustRegister(wh, apnsToken)
	// The operator dropped the app from the configuration by mistake. The
	// token is not dead: only Apple and Google can say that.
	x.apns.setApps()
	r := x.signal(wh, h)
	if r[0].Status != dearpost.SignalLater || r[0].RetryAfter != uint64(laterMisconfigured.Seconds()) {
		t.Fatalf("unserved app: %+v", r)
	}
	if x.apns.count() != 0 || x.gw.Stats.Unserved.Load() != 1 {
		t.Fatal("pushed for an app that is not served")
	}
	x.apns.setApps("app.dearpost.ios")
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("after the fix: %+v", r)
	}

	// A gateway with the same keys but without FCM configured.
	hf := x.mustRegister(wh, fcmToken)
	y := newGWTest(t, func(c *Config) {
		c.Keys = x.gw.keys
		c.Providers = map[string]Provider{dearpost.PushPlatformAPNs: x.apns}
	})
	y.offs.descs[wh.domain] = x.offs.descs[wh.domain]
	if r := y.signal(wh, hf); r[0].Status != dearpost.SignalLater || r[0].RetryAfter != uint64(laterMisconfigured.Seconds()) {
		t.Fatalf("platform not configured: %+v", r)
	}
}

func TestGatewayBreaker(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("writeme.here")
	h := x.mustRegister(wh, apnsToken)
	tok2 := apnsToken
	tok2.Token = bytes.Repeat([]byte{0x42}, 32)
	h2 := x.mustRegister(wh, tok2)
	var asked atomic.Int32
	down := func(Target) Outcome {
		asked.Add(1)
		return Outcome{Result: Retry, Reason: "network", Outage: true}
	}
	x.apns.setOutcome(down)

	// A failure without a Retry-After waits laterRetry, not the minimum.
	for i := range breakerFailures {
		r := x.signal(wh, h)
		if r[0].Status != dearpost.SignalLater || (i < breakerFailures-1 && r[0].RetryAfter != uint64(laterRetry.Seconds())) {
			t.Fatalf("failure %d: %+v", i, r)
		}
	}
	if asked.Load() != breakerFailures {
		t.Fatalf("asked %d", asked.Load())
	}
	// Open: answered at once, without calling the push service, for every
	// device of the app.
	for _, hh := range [][]byte{h, h2} {
		r := x.signal(wh, hh)
		if r[0].Status != dearpost.SignalLater || r[0].RetryAfter < uint64(breakerMin.Seconds()) {
			t.Fatalf("open: %+v", r)
		}
	}
	if asked.Load() != breakerFailures || x.gw.Stats.BreakerOpen.Load() != 2 {
		t.Fatalf("asked %d while open", asked.Load())
	}
	// Other apps are not affected.
	hf := x.mustRegister(wh, fcmToken)
	if r := x.signal(wh, hf); r[0].Status != dearpost.SignalSent {
		t.Fatalf("other app: %+v", r)
	}
	// After the open time one probe goes out; it fails, and the breaker
	// opens for twice as long.
	x.clk.Advance(breakerMin + breakerMin/10 + time.Second)
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalLater || r[0].RetryAfter < uint64((2*breakerMin).Seconds()) {
		t.Fatalf("failed probe: %+v", r)
	}
	if asked.Load() != breakerFailures+1 {
		t.Fatalf("asked %d after the probe", asked.Load())
	}
	if r := x.signal(wh, h2); r[0].Status != dearpost.SignalLater || asked.Load() != breakerFailures+1 {
		t.Fatalf("after the failed probe: %+v, asked %d", r, asked.Load())
	}
	// The service is back: the probe succeeds and the breaker closes.
	x.apns.setOutcome(nil)
	x.clk.Advance(2*breakerMin + breakerMin/5 + time.Second)
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("successful probe: %+v", r)
	}
	if r := x.signal(wh, h2); r[0].Status != dearpost.SignalSent {
		t.Fatalf("closed: %+v", r)
	}
}

func TestGatewayDeviceErrorsDoNotTripBreaker(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("writeme.here")
	h := x.mustRegister(wh, apnsToken)
	var asked atomic.Int32
	// Too many pushes to one device is about that device, not the service.
	x.apns.setOutcome(func(Target) Outcome {
		asked.Add(1)
		return Outcome{Result: Retry, RetryAfter: 5 * time.Minute, Reason: "TooManyRequests"}
	})
	for range 3 * breakerFailures {
		if r := x.signal(wh, h); r[0].Status != dearpost.SignalLater || r[0].RetryAfter != 300 {
			t.Fatalf("%+v", r)
		}
	}
	if asked.Load() != 3*breakerFailures {
		t.Fatalf("asked %d", asked.Load())
	}
}

func TestBreakerProbeIsSingle(t *testing.T) {
	var b breaker
	now := time.Unix(1000, 0)
	for range breakerFailures {
		if _, wait := b.allow(now); wait != 0 {
			t.Fatal("closed breaker refused")
		}
		b.failure(now, 0, false)
	}
	if _, wait := b.allow(now); wait < breakerMin {
		t.Fatalf("open for %v", wait)
	}
	now = now.Add(breakerMin + breakerMin/10 + time.Second)
	probe, wait := b.allow(now)
	if !probe || wait != 0 {
		t.Fatal("no probe")
	}
	if p, wait := b.allow(now); p || wait < breakerProbe || wait > breakerProbe+breakerProbe/10+1 {
		t.Fatalf("second probe: %v %v", p, wait)
	}
	b.cancel(probe) // the probe's request ended before the call
	if probe, _ = b.allow(now); !probe {
		t.Fatal("probe not given back")
	}
	b.success(true)
	if p, wait := b.allow(now); p || wait != 0 {
		t.Fatal("not closed after a good probe")
	}
	// The open time is capped.
	for range 40 {
		for {
			p, wait := b.allow(now)
			if p {
				b.failure(now, 0, true)
				break
			}
			if wait == 0 {
				b.failure(now, 0, false)
				continue
			}
			now = now.Add(wait)
		}
	}
	if _, wait := b.allow(now); wait > breakerMax+breakerMax/10+time.Second {
		t.Fatalf("open for %v", wait)
	}
}
