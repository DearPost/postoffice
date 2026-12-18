package pushgw

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

func someSignal() dearpost.SignalRequest {
	return dearpost.SignalRequest{Handles: [][]byte{{1}}}
}

// slowBody sends the headers of req and part of its body over a raw
// connection, then nothing, and returns the reply and how long it took.
func (x *gwTest) slowBody(req *http.Request) (string, time.Duration) {
	x.t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(x.srv.URL, "http://"))
	if err != nil {
		x.t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n", req.URL.Path)
	req.Header.Write(conn)
	fmt.Fprintf(conn, "\r\nabc")
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	reply, _ := io.ReadAll(conn)
	return string(reply), time.Since(start)
}

// A slow body holds nothing for long: a request without a valid signature
// is answered before its body, a known office's body is read within
// bodyWait under its own limit, and an unknown office's body within
// bodyWait before it takes a slot of its address.
func TestGatewaySlowBodyIsCut(t *testing.T) {
	x := newGWTest(t, nil)
	x.gw.bodyWait = 200 * time.Millisecond
	wh := x.office("writeme.here")
	x.mustRegister(wh, apnsToken)
	unsigned, _ := http.NewRequest(http.MethodPost, x.srv.URL+"/v0/signal", nil)
	for _, c := range []struct {
		name string
		req  *http.Request
		want string
	}{
		{"unsigned", unsigned, "HTTP/1.1 401"},
		{"known office", x.signed(wh, "/v0/signal", someSignal()), "HTTP/1.1 400"},
		{"unknown office", x.signed(x.office("new.example"), "/v0/signal", someSignal()), "HTTP/1.1 400"},
	} {
		reply, took := x.slowBody(c.req)
		if took > 3*time.Second || !strings.HasPrefix(reply, c.want) {
			t.Errorf("%s: %q after %v", c.name, reply, took)
		}
	}
	x.gw.inflightMu.Lock()
	n := len(x.gw.peerRequests) + len(x.gw.officeChecks)
	x.gw.inflightMu.Unlock()
	if n != 0 {
		t.Fatal("a slow request still counts")
	}
}

func TestGatewayLookupsDoNotHoldRequestSlots(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.MaxRequests = 1 })
	wh := x.office("writeme.here")
	h := x.mustRegister(wh, apnsToken)

	slow := x.office("slow.example")
	started, release := x.offs.holdLookups()
	done := make(chan int, 1)
	go func() { done <- status(x.signed(slow, "/v0/signal", someSignal())) }()
	<-started

	// The only request slot is free while the lookup hangs.
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("known office during a slow lookup: %+v", r)
	}
	release()
	if s := <-done; s != http.StatusOK {
		t.Fatalf("slow office: %d", s)
	}
}

func TestGatewayLookupsPerPeer(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.PeerLookups = 2 })
	wh := x.office("writeme.here")
	h := x.mustRegister(wh, apnsToken)

	started, release := x.offs.holdLookups()
	done := make(chan int, 2)
	for _, d := range []string{"a.example", "b.example"} {
		o := x.office(d)
		req := x.signed(o, "/v0/signal", someSignal())
		go func() { done <- status(req) }()
		<-started
	}
	// A third lookup from the same address is refused at once.
	c := x.office("c.example")
	if s, e := x.call(c, "/v0/signal", someSignal(), nil); s != http.StatusServiceUnavailable || e.Error != dearpost.ErrCodeBusy {
		t.Fatalf("third lookup: %d %+v", s, e)
	}
	// An office whose key is known needs no lookup.
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("known office: %+v", r)
	}
	release()
	for range 2 {
		if s := <-done; s != http.StatusOK {
			t.Fatalf("held lookup: %d", s)
		}
	}
	if s, _ := x.call(c, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("after the lookups ended: %d", s)
	}
}

func TestGatewayLookupsAreShared(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.PeerLookups = 1 })
	o := x.office("shared.example")
	started, release := x.offs.holdLookups()
	const n = 6
	done := make(chan int, n)
	first := x.signed(o, "/v0/signal", someSignal())
	go func() { done <- status(first) }()
	<-started
	for range n - 1 {
		req := x.signed(o, "/v0/signal", someSignal())
		go func() { done <- status(req) }()
	}
	// Let the others reach the running lookup before it ends.
	for x.waiting() < n {
		time.Sleep(time.Millisecond)
	}
	release()
	for range n {
		if s := <-done; s != http.StatusOK {
			t.Fatalf("status %d", s)
		}
	}
	if c := x.offs.lookups(); c != 1 {
		t.Fatalf("%d lookups for one domain", c)
	}
}

// waiting returns the requests that have read their bodies and are past
// the address checks.
func (x *gwTest) waiting() int {
	x.gw.inflightMu.Lock()
	defer x.gw.inflightMu.Unlock()
	n := 0
	for _, v := range x.gw.peerRequests {
		n += v
	}
	return n
}

func TestGatewayLimitsPerRegistrableDomain(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.OfficeRegistrationsPerHour, c.OfficeRegistrationBurst = 3600, 4 })
	a := x.office("a.example.org")
	b := x.office("b.example.org")
	for range 2 {
		x.mustRegister(a, apnsToken)
		x.mustRegister(b, apnsToken)
	}
	// Subdomains share the budget of example.org.
	if _, s, e := x.register(x.office("c.example.org"), apnsToken); s != http.StatusTooManyRequests {
		t.Fatalf("third subdomain: %d %+v", s, e)
	}
	// The rate is spent only by requests that pass.
	x.clk.Advance(time.Second)
	if _, s, _ := x.register(a, apnsToken); s != http.StatusOK {
		t.Fatalf("after a second: %d", s)
	}
	x.mustRegister(x.office("example.net"), apnsToken)
}

func TestGatewayNonceQuota(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.NonceQuota = 3 })
	a := x.office("a.example.org")
	b := x.office("b.example.org")
	for _, o := range []testOffice{a, b, a} {
		if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatalf("within quota: %d", s)
		}
	}
	if s, e := x.call(b, "/v0/signal", someSignal(), nil); s != http.StatusServiceUnavailable || e.Error != dearpost.ErrCodeBusy {
		t.Fatalf("over quota: %d %+v", s, e)
	}
	// Other domains are not affected.
	if s, _ := x.call(x.office("writeme.here"), "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("other domain: %d", s)
	}
	// The quota frees up as nonces age out.
	x.clk.Advance(4 * dearpost.MaxClockSkew)
	if s, _ := x.call(a, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("later: %d", s)
	}
}

// holdRequests takes n request slots of kind ("sig:" or "reg:") for the
// registrable domain of o, as running requests would.
func (x *gwTest) holdRequests(o testOffice, kind string, share, n int) func() {
	x.t.Helper()
	d := domOf(o.domain)
	isNew := !x.gw.offices.established(d, x.clk.Now())
	var rels []func()
	for range n {
		rel, ok := x.gw.requests.acquireDom(context.Background(), kind, d, share, isNew, 0)
		if !ok {
			x.t.Fatal("no request slot")
		}
		rels = append(rels, rel)
	}
	return func() {
		for _, r := range rels {
			r()
		}
	}
}

// establish makes the registrable domains of offices known for long, with
// pushes accepted on enough days.
func (x *gwTest) establish(offices ...testOffice) {
	c := x.gw.offices
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range offices {
		c.groupSeen[domOf(o.domain).unit()] = x.clk.Now().Add(-establishedAge)
		c.proof[domOf(o.domain).unit()] = &groupProof{devices: proofDevices, days: proofDays}
	}
}

func TestGatewayRegisterHasItsOwnBudget(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		c.MaxOfficeRequests, c.MaxOfficeRegistrations = 1, 1
		c.SlotWait = 20 * time.Millisecond
	})
	wh := x.office("writeme.here")
	x.mustRegister(wh, apnsToken)
	release := x.holdRequests(wh, "sig:", 1, 1) // the office's signal requests are all running
	x.mustRegister(wh, apnsToken)               // registrations do not wait for signals
	if s, e := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusServiceUnavailable || e.Error != dearpost.ErrCodeBusy {
		t.Fatalf("signal over the office's concurrency: %d %+v", s, e)
	}
	release()
	release = x.holdRequests(wh, "reg:", 1, 1)
	defer release()
	if _, s, e := x.register(wh, apnsToken); s != http.StatusServiceUnavailable || e.Error != dearpost.ErrCodeBusy {
		t.Fatalf("register over its own concurrency: %d %+v", s, e)
	}
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("signal while registrations are busy: %d", s)
	}
}

// A request answered busy spends no rate, nor the check of its signature
// (the review found the check spent). Its nonce is recorded, since its
// signature verified, so that a replay of it costs no check.
func TestGatewayBusySpendsNoRate(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		c.MaxOfficeRequests = 1
		c.OfficeSignalsPerHour, c.OfficeSignalBurst = 3600, 4*dearpost.MaxSignalHandles
		c.OfficeRequestsPerHour, c.OfficeRequestBurst = 3600, 4
		c.SlotWait = 20 * time.Millisecond
	})
	wh := x.office("writeme.here")
	x.call(wh, "/v0/signal", dearpost.SignalRequest{}, nil) // learn the key
	x.clk.Advance(4 * time.Second)                          // a full check budget
	release := x.holdRequests(wh, "sig:", 1, 1)
	nonces := x.gw.nonces.size()
	group := registrable(wh.domain)
	left := func() float64 {
		x.gw.officeReqs.mu.Lock()
		defer x.gw.officeReqs.mu.Unlock()
		return x.gw.officeReqs.bucket(group, x.clk.Now()).tokens
	}
	// Each busy answer gives its check back, up to as many again as the
	// budget of 4: the fifth spends one.
	for i, want := range []float64{4, 4, 4, 4, 3} {
		if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusServiceUnavailable {
			t.Fatalf("busy: %d", s)
		}
		if got := left(); got < want-0.01 || got > want+0.01 {
			t.Fatalf("after busy answer %d: %.2f checks left, want %.0f", i+1, got, want)
		}
	}
	if x.gw.nonces.size() != nonces+5 {
		t.Fatal("a busy answer left its nonce unrecorded")
	}
	release()
	// Its whole signal burst is still there.
	if ok, _ := x.gw.signals.check(group, 4*dearpost.MaxSignalHandles, x.clk.Now()); !ok {
		t.Fatal("a busy answer spent signals")
	}
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("after busy: %d", s)
	}
}

func TestDefaultNonceQuota(t *testing.T) {
	cfg := Config{OfficeSignalsPerHour: 1_000_000, OfficeSignalBurst: 50_000, OfficeRegistrationsPerHour: 200_000, OfficeRegistrationBurst: 20_000, MaxNonces: 1 << 20}
	// 1.2 million an hour over the 20 minutes nonces are kept at most is
	// 400,000, plus the bursts: more than a quarter of the cache.
	if q := defaultNonceQuota(cfg); q != 1<<18 {
		t.Fatalf("quota %d", q)
	}
	cfg.OfficeSignalsPerHour, cfg.OfficeSignalBurst, cfg.OfficeRegistrationsPerHour, cfg.OfficeRegistrationBurst = 3000, 100, 600, 50
	if q := defaultNonceQuota(cfg); q != 1200+150 {
		t.Fatalf("quota %d", q)
	}
}

func TestPeerAddr(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		c.ClientIPHeader = "X-Forwarded-For"
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd00::/64")}
	})
	req := httptest.NewRequest(http.MethodPost, "/v0/signal", nil)
	req.RemoteAddr = "10.0.0.1:5555"
	if got := x.gw.peerAddr(req); got != "10.0.0.1" {
		t.Fatalf("no header: %s", got)
	}
	// The client wrote the first entries; the proxy appended the last.
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 5.6.7.8")
	if got := x.gw.peerAddr(req); got != "5.6.7.8" {
		t.Fatalf("forwarded: %s", got)
	}
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Add("X-Forwarded-For", "9.9.9.9")
	if got := x.gw.peerAddr(req); got != "9.9.9.9" {
		t.Fatalf("two header lines: %s", got)
	}
	// Two trusted proxies in a row: the entry before the inner one.
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 5.6.7.8, 10.0.0.7")
	if got := x.gw.peerAddr(req); got != "5.6.7.8" {
		t.Fatalf("two hops: %s", got)
	}
	// One IPv6 host usually has a whole /64.
	req.Header.Set("X-Forwarded-For", "2001:db8:1:2:aaaa::1")
	a := x.gw.peerAddr(req)
	req.Header.Set("X-Forwarded-For", "2001:db8:1:2:bbbb::9")
	if b := x.gw.peerAddr(req); a != b || a != "2001:db8:1:2::/64" {
		t.Fatalf("IPv6: %s %s", a, b)
	}
	req.Header.Set("X-Forwarded-For", "::ffff:1.2.3.4")
	if got := x.gw.peerAddr(req); got != "1.2.3.4" {
		t.Fatalf("mapped IPv4: %s", got)
	}
	// Entries with a port, and IPv6 in brackets.
	for entry, want := range map[string]string{
		"5.6.7.8:4711":                "5.6.7.8",
		"[2001:db8:1:2::1]:4711":      "2001:db8:1:2::/64",
		"[2001:db8:1:2::1]":           "2001:db8:1:2::/64",
		"1.2.3.4, [::ffff:5.6.7.8]:1": "5.6.7.8",
		" 5.6.7.8 ":                   "5.6.7.8",
	} {
		req.Header.Set("X-Forwarded-For", entry)
		if got := x.gw.peerAddr(req); got != want {
			t.Errorf("%q: %s, want %s", entry, got, want)
		}
	}
	// Garbage in the header falls back to the connection.
	req.Header.Set("X-Forwarded-For", "not an address")
	if got := x.gw.peerAddr(req); got != "10.0.0.1" {
		t.Fatalf("garbage: %s", got)
	}
	// From anyone but a trusted proxy the header is ignored.
	req.Header.Set("X-Forwarded-For", "5.6.7.8")
	req.RemoteAddr = "203.0.113.9:4444"
	if got := x.gw.peerAddr(req); got != "203.0.113.9" {
		t.Fatalf("untrusted connection: %s", got)
	}
	req.RemoteAddr = "[fd00::5]:4444"
	if got := x.gw.peerAddr(req); got != "5.6.7.8" {
		t.Fatalf("trusted IPv6 proxy: %s", got)
	}
	if _, err := New(Config{URL: x.cfg.URL, Keys: x.cfg.Keys, Resolver: x.offs, Providers: x.cfg.Providers, ClientIPHeader: "X-Real-IP"}); err == nil {
		t.Fatal("a client IP header without trusted proxies")
	}
}

// A trusted proxy that sends no usable client address is logged once, not
// for every request, and never with an address.
func TestPeerAddrFallbackIsLoggedOnce(t *testing.T) {
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) {
		c.ClientIPHeader = "X-Forwarded-For"
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
		c.Logger = slog.New(slog.NewTextHandler(logs, nil))
	})
	req := httptest.NewRequest(http.MethodPost, "/v0/signal", nil)
	req.RemoteAddr = "10.0.0.1:5555"
	for range 3 {
		x.gw.peerAddr(req)
	}
	req.Header.Set("X-Forwarded-For", "1.2.3.4, unknown")
	for range 3 {
		x.gw.peerAddr(req)
	}
	out := logs.String()
	if strings.Count(out, "without the client IP header") != 1 || strings.Count(out, "is not an address") != 1 {
		t.Fatalf("not logged once each:\n%s", out)
	}
	if strings.Contains(out, "1.2.3.4") || strings.Contains(out, "10.0.0.1") {
		t.Fatalf("an address was logged:\n%s", out)
	}
}

func TestLimiterEvicts(t *testing.T) {
	l := newLimiter(1, 1, 2)
	now := time.Unix(1000, 0)
	l.allow("a", 1, now)
	l.allow("b", 1, now.Add(time.Second))
	if ok, _ := l.allow("b", 1, now.Add(time.Second)); ok {
		t.Fatal("burst exceeded")
	}
	// A new key is not refused when the table is full; the least recently
	// used bucket makes room.
	if ok, _ := l.allow("c", 1, now.Add(2*time.Second)); !ok {
		t.Fatal("new key refused in a full table")
	}
	if l.size() != 2 {
		t.Fatalf("%d buckets", l.size())
	}
	if ok, _ := l.allow("b", 1, now.Add(2*time.Second)); ok {
		t.Fatal("the recently used bucket was dropped")
	}
}

// A cost known only afterwards takes the balance below zero; the key then
// waits until it has refilled.
func TestLimiterCharge(t *testing.T) {
	l := newLimiter(3600, 5, 10) // one a second
	now := time.Unix(1000, 0)
	if ok, _ := l.check("a", 1, now); !ok {
		t.Fatal("a new key has its burst")
	}
	l.charge("a", 8, now)
	ok, wait := l.check("a", 1, now)
	if ok || wait != 4*time.Second {
		t.Fatalf("after a charge of 8 from 5: %v %v", ok, wait)
	}
	if ok, _ := l.check("a", 1, now.Add(4*time.Second)); !ok {
		t.Fatal("not refilled")
	}
	if l.size() != 1 {
		t.Fatal("check made a bucket")
	}
}

func TestTierKeys(t *testing.T) {
	for _, c := range []struct {
		peer   string
		v4Bits int
		want   []string
	}{
		{peerKey("203.0.113.7"), 24, []string{"203.0.113.0/24"}},
		{peerKey("203.0.113.7"), 32, []string{"203.0.113.7"}},
		{peerKey("::ffff:203.0.113.7"), 24, []string{"203.0.113.0/24"}},
		{peerKey("2001:db8:1:2:3::4"), 24, []string{"2001:db8:1:2::/64", "2001:db8:1::/48", "2001:db8::/32"}},
		{"not an address", 24, []string{"not an address"}},
	} {
		if got := tierKeys(c.peer, c.v4Bits); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", c.peer, got)
		}
	}
}

// One IPv6 /64 gets the rate, its /48 four times it, and its /32 sixteen
// times; an IPv4 address only its own.
func TestTieredLimits(t *testing.T) {
	l := newTiered(3600, 2, 32, 1000)
	now := time.Unix(1000, 0)
	take := func(addr string) bool { ok, _ := l.allow(peerKey(addr), 1, now); return ok }
	// The /48 2001:db8:1::/48 allows 8, its /64s 2 each.
	n := 0
	for i := range 8 {
		for range 2 {
			if take(fmt.Sprintf("2001:db8:1:%x::1", i)) {
				n++
			}
		}
	}
	if n != 8 {
		t.Fatalf("one /48 got %d", n)
	}
	// The /32 allows 32: four /48s at most, whatever the /64s.
	n = 0
	for i := range 64 {
		if take(fmt.Sprintf("2001:db8:%x:1::1", i+2)) {
			n++
		}
	}
	if n != 32-8 {
		t.Fatalf("one /32 got %d more", n)
	}
	if !take("2001:db9::1") || !take("192.0.2.1") || !take("192.0.2.1") || take("192.0.2.1") || !take("192.0.2.2") {
		t.Fatal("other networks")
	}
}

// Requests at once before authentication: per IPv6 /64, and in multiples
// per /48 and /32.
func TestInflightPeerTiers(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.MaxPeerRequests = 1 })
	n := 0
	var held []string
	for i := range 8 {
		p := peerKey(fmt.Sprintf("2001:db8:1:%x::1", i))
		if x.gw.inflightPeer(p) {
			n++
			held = append(held, p)
		}
	}
	if n != 4 {
		t.Fatalf("one /48 holds %d", n)
	}
	for _, p := range held {
		x.gw.donePeer(p)
	}
	if len(x.gw.peerRequests) != 0 {
		t.Fatal("counts left")
	}
}

func TestNonceCache(t *testing.T) {
	n := newNonceCache(4, 3, time.Minute)
	now := time.Unix(1000, 0)
	nonce := func(i byte) []byte { return []byte{i, 1, 2, 3} }
	if err := n.use("a.example", domOf("a.example"), nonce(1), now); err != nil {
		t.Fatal(err)
	}
	if err := n.use("a.example", domOf("a.example"), nonce(1), now); err != errReplay {
		t.Fatalf("replay: %v", err)
	}
	// The same nonce from another signer is another request.
	if err := n.use("b.example", domOf("b.example"), nonce(1), now); err != nil {
		t.Fatal(err)
	}
	n.use("a.example", domOf("a.example"), nonce(2), now)
	n.use("a.example", domOf("a.example"), nonce(3), now)
	if err := n.use("a.example", domOf("a.example"), nonce(4), now); err != errNonceQuota {
		t.Fatalf("quota: %v", err)
	}
	// Full: the older generation goes; nobody is refused.
	if err := n.use("c.example", domOf("c.example"), nonce(1), now); err != nil {
		t.Fatalf("full cache: %v", err)
	}
	if n.size() > 4 {
		t.Fatalf("%d nonces", n.size())
	}
	// Remembered for at least ttl.
	n2 := newNonceCache(100, 100, time.Minute)
	n2.use("a", domOf("a"), nonce(1), now)
	if n2.use("a", domOf("a"), nonce(1), now.Add(time.Minute+time.Second)) != errReplay {
		t.Fatal("forgotten within ttl")
	}
	n2.cleanup(now.Add(3 * time.Minute))
	if n2.size() != 0 {
		t.Fatal("kept after twice the ttl")
	}
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{
		"writeme.here":      "writeme.here",
		"a.b.example.co.uk": "example.co.uk",
		"mail.dearpost.org": "dearpost.org",
		"x.y.evil.example":  "evil.example",
		"localhost":         "localhost",
		// The review probe: names under a private suffix are free to
		// make, and were each a registrable domain of its own.
		"user.github.io":      "github.io",
		"deep.user.github.io": "github.io",
		"github.io":           "github.io",
		"y.duckdns.org":       "duckdns.org",
		"z.netlify.app":       "netlify.app",
		"q.vercel.app":        "vercel.app",
		"b.pages.dev":         "pages.dev",
		"office.example.com":  "example.com",
	} {
		if got := registrable(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// Post offices under a private suffix share the bounds of one registrable
// domain.
func TestGatewayGroupsPrivateSuffixes(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		c.OfficeRegistrationsPerHour, c.OfficeRegistrationBurst = 3600, 4
		c.NetworkLookupBurst = 100 // the lookups of the new post offices
	})
	for i := range 4 {
		x.mustRegister(x.office(fmt.Sprintf("home%d.duckdns.org", i)), apnsToken)
	}
	if _, s, _ := x.register(x.office("home5.duckdns.org"), apnsToken); s != http.StatusTooManyRequests {
		t.Fatalf("a fifth name under the suffix: %d", s)
	}
	x.mustRegister(x.office("home.example.net"), apnsToken)
}

func TestDomOf(t *testing.T) {
	for in, want := range map[string]dom{
		"writeme.here":          {group: "writeme.here"},
		"mail.dearpost.org":     {group: "dearpost.org"},
		"home.duckdns.org":      {group: "duckdns.org", name: "home.duckdns.org"},
		"mail.home.duckdns.org": {group: "duckdns.org", name: "home.duckdns.org"},
		"deep.user.github.io":   {group: "github.io", name: "user.github.io"},
		"duckdns.org":           {group: "duckdns.org"},
	} {
		if got := domOf(in); got != want {
			t.Errorf("%s: %+v, want %+v", in, got, want)
		}
	}
	if domOf("home.duckdns.org").unit() == domOf("evil.duckdns.org").unit() {
		t.Fatal("two names share their standing")
	}
}

// The review attack on private suffixes: one free name under a suffix
// held all the check slots of the suffix with slow bodies, so every other
// post office under it was answered busy. Each name gets a part of them.
func TestGatewayOneNameCannotTakeItsSuffixsSlots(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.SlotWait = 50 * time.Millisecond })
	home, evil := x.office("home.duckdns.org"), x.office("evil.duckdns.org")
	for _, o := range []testOffice{home, evil} {
		if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatal(s)
		}
	}
	// evil sends 12 requests whose bodies come slowly; only its part of
	// the suffix's check slots takes them.
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	answered := make(chan string, 12)
	for range 12 {
		req := x.signed(evil, "/v0/signal", someSignal())
		c, err := net.Dial("tcp", strings.TrimPrefix(x.srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		fmt.Fprintf(c, "POST /v0/signal HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n")
		for k, vs := range req.Header {
			for _, v := range vs {
				fmt.Fprintf(c, "%s: %s\r\n", k, v)
			}
		}
		fmt.Fprintf(c, "\r\n")
		go func() {
			line, _ := bufio.NewReader(c).ReadString('\n')
			answered <- line
		}()
	}
	n := (x.gw.cfg.MaxOfficeRequests + x.gw.cfg.MaxOfficeRegistrations) / namePart
	for range 12 - n {
		select {
		case line := <-answered:
			if !strings.Contains(line, " 503 ") {
				t.Fatalf("a slow body past the name's slots: %q", line)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the name holds more of the suffix's check slots than its part")
		}
	}
	if s, e := x.call(home, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("another name under the suffix: %d %+v", s, e)
	}
}

// Under a private suffix each name gets a part of the suffix's budgets,
// and all names together no more than the suffix's.
func TestGatewayNamesShareTheirSuffixsBudgets(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		c.OfficeRegistrationsPerHour, c.OfficeRegistrationBurst = 3600, 8
		c.NetworkLookupBurst = 100 // the lookups of the new post offices
	})
	for i, d := range []string{"evil.duckdns.org", "home.duckdns.org", "c.duckdns.org", "d.duckdns.org"} {
		o := x.office(d)
		x.mustRegister(o, apnsToken)
		x.mustRegister(o, apnsToken)
		if _, s, _ := x.register(o, apnsToken); s != http.StatusTooManyRequests {
			t.Fatalf("name %d past its part: %d", i, s)
		}
	}
	if _, s, _ := x.register(x.office("e.duckdns.org"), apnsToken); s != http.StatusTooManyRequests {
		t.Fatalf("a fifth name past the suffix's budget: %d", s)
	}
	x.mustRegister(x.office("home.example.net"), apnsToken)
}

// A name under a private suffix proves itself: another name there that
// is established does not make it so.
func TestEstablishedPerNameUnderAPrivateSuffix(t *testing.T) {
	x := newGWTest(t, nil)
	home, evil := x.office("home.duckdns.org"), x.office("evil.duckdns.org")
	for _, o := range []testOffice{home, evil} {
		x.call(o, "/v0/signal", someSignal(), nil)
	}
	x.establish(home)
	now := x.clk.Now()
	if !x.gw.offices.established(domOf(home.domain), now) || x.gw.offices.established(domOf(evil.domain), now) {
		t.Fatal("standing shared under a private suffix")
	}
	// Established names of one suffix count as one registrable domain
	// where the gateway counts established domains (otherMasterNew), as
	// its other counts of domains do.
	x.establish(evil)
	x.establish(x.office("example.net"))
	if !x.gw.offices.established(domOf(evil.domain), x.clk.Now()) {
		t.Fatal("the second name not established")
	}
	if n := x.gw.offices.countEstablished(x.clk.Now()); n != 2 {
		t.Fatalf("%d established registrable domains, want 2", n)
	}
}

func TestFairSlotsNamesOfASuffix(t *testing.T) {
	f := newFairSlots(16, 4).limitWaiting(4, 64, 16)
	ctx := context.Background()
	evil, home := domOf("evil.duckdns.org"), domOf("home.duckdns.org")
	// A name holds a namePart-th of the share of 8.
	var rels []func()
	for range 2 {
		r, ok := f.acquireDom(ctx, "sig:", evil, 8, true, 0)
		if !ok {
			t.Fatal("no slot")
		}
		rels = append(rels, r)
	}
	if _, ok := f.acquireDom(ctx, "sig:", evil, 8, true, 0); ok {
		t.Fatal("a name past its part of the share")
	}
	// The suffix holds and has waiting at most what one key may (8 + 4),
	// a name 3 of them, and holds 2: 5 names more hold the rest.
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		d := domOf(name + ".duckdns.org")
		for range 2 {
			r, ok := f.acquireDom(ctx, "sig:", d, 8, true, 0)
			if !ok {
				t.Fatalf("%s: no slot", name)
			}
			rels = append(rels, r)
		}
	}
	if _, ok := f.acquireDom(ctx, "sig:", home, 8, true, 0); ok {
		t.Fatal("the suffix past what one registrable domain may hold")
	}
	if _, ok := f.acquireDom(ctx, "sig:", domOf("other.example"), 8, true, 0); !ok {
		t.Fatal("another domain refused")
	}
	for _, r := range rels {
		r()
		r()
	}
	if _, ok := f.acquireDom(ctx, "sig:", home, 8, true, 0); !ok {
		t.Fatal("refused after the others ended")
	}
}

func TestLookupPoolNamesOfASuffix(t *testing.T) {
	p := newLookupPool(8)
	a := domOf("a.duckdns.org")
	p.add(a)
	if !p.busy(a) {
		t.Fatal("a second lookup of a name at once")
	}
	for _, n := range []string{"b", "c", "d"} {
		d := domOf(n + ".duckdns.org")
		if p.busy(d) {
			t.Fatalf("%s busy", n)
		}
		p.add(d)
	}
	if !p.busy(domOf("e.duckdns.org")) {
		t.Fatal("the suffix past namePart lookups at once")
	}
	if p.busy(domOf("other.example")) {
		t.Fatal("another domain busy")
	}
	for _, n := range []string{"a", "b", "c", "d"} {
		p.release(domOf(n+".duckdns.org"), "")
	}
	if len(p.groups) != 0 {
		t.Fatalf("left: %v", p.groups)
	}
}

// A gateway refuses bursts too small for names under a private suffix to
// get their part of them (the review found a name's cost capped at the
// burst, so with a burst under four batches one name took the suffix's
// whole rate); a name gets a quarter of the rate, also in whole batches.
func TestNameBursts(t *testing.T) {
	for field, set := range map[string]func(*Config){
		"OfficeSignalBurst":       func(c *Config) { c.OfficeSignalBurst = 4*dearpost.MaxSignalHandles - 1 },
		"OfficeRegistrationBurst": func(c *Config) { c.OfficeRegistrationBurst = 3 },
		"OfficeRequestBurst":      func(c *Config) { c.OfficeRequestBurst = 3 },
		"NewOfficesPerDomain":     func(c *Config) { c.NewOfficesPerDomain = 23 },
	} {
		cfg := Config{URL: "https://push.dearpost.app", Keys: testKeys(t), Resolver: &offices{}, Providers: map[string]Provider{dearpost.PushPlatformFCM: &recorder{}}}
		set(&cfg)
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), field+" must be at least") {
			t.Errorf("%s too small for names: %v", field, err)
		}
	}
	for what, burst := range map[string]float64{"ticket failures": ticketFailBurst, "unproven pushes": unprovenPerHour} {
		if err := checkNameBurst(what, burst, 1); err != nil {
			t.Error(err)
		}
	}
	x := newGWTest(t, func(c *Config) { c.OfficeSignalsPerHour, c.OfficeSignalBurst = 3600, 4*dearpost.MaxSignalHandles })
	o := x.office("one.duckdns.org")
	batch := dearpost.SignalRequest{Handles: slices.Repeat([][]byte{{1}}, dearpost.MaxSignalHandles)}
	sent := 0
	for range 8 {
		if s, _ := x.call(o, "/v0/signal", batch, nil); s == http.StatusOK {
			sent++
		}
		x.clk.Advance(100 * time.Second) // a batch of the suffix's rate
	}
	if sent != 2 {
		t.Fatalf("one name sent %d batches in 800 s, a quarter of the rate is 2", sent)
	}
}

// A registrable domain, and a name under a private suffix, may have as many
// sends waiting for a slot as its signal requests under way carry, at
// least its share: its own sends never find the queue closed (the review
// found a bound of the share answering most of an honest burst "later"
// with a lower -send-concurrency), and past that a send is answered at
// once.
func TestGatewayWaitingSendsPerDomain(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.SendConcurrency, c.SendShare, c.SlotWait = 32, 8, 2*time.Second })
	s := x.gw.send
	ctx := context.Background()
	for _, c := range []struct {
		d       dom
		carried int
	}{
		{domOf("busy.example"), 0},
		{domOf("busy.example"), 40},
		{domOf("home.duckdns.org"), 0},
		{domOf("home.duckdns.org"), 12},
	} {
		done := x.gw.sending.add(c.d, c.carried)
		holds, waiting := s.share, max(s.share, c.carried)
		if c.d.name != "" {
			holds, waiting = s.share/namePart, max(s.share/namePart, c.carried)
		}
		var rels []func()
		for range holds {
			r, ok := s.slot(ctx, dearpost.PushPlatformAPNs, c.d, true)
			if !ok {
				t.Fatalf("%s: holds %d, want %d", c.d, len(rels), holds)
			}
			rels = append(rels, r)
		}
		var wg sync.WaitGroup
		for range waiting {
			wg.Go(func() {
				if r, ok := s.slot(ctx, dearpost.PushPlatformAPNs, c.d, true); ok {
					r()
				}
			})
		}
		slots := s.slots[dearpost.PushPlatformAPNs]
		for deadline := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
			slots.mu.Lock()
			n := 0
			for _, k := range slots.keys {
				n += k.waiters.Len()
			}
			slots.mu.Unlock()
			if n == waiting {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s, %d carried: %d sends wait, want %d", c.d, c.carried, n, waiting)
			}
		}
		start := time.Now()
		if _, ok := s.slot(ctx, dearpost.PushPlatformAPNs, c.d, true); ok || time.Since(start) > time.Second {
			t.Fatalf("%s, %d carried: a send past what it may hold and have waiting: granted %v after %v", c.d, c.carried, ok, time.Since(start))
		}
		for _, r := range rels {
			r()
		}
		wg.Wait()
		done()
	}
	if g, n := x.gw.sending.get(domOf("home.duckdns.org")); g != 0 || n != 0 {
		t.Fatal("send counts left")
	}
}

// countingProvider takes d for every send, or less if release is set and
// closed; and it records the most at once.
type countingProvider struct {
	Provider
	d        time.Duration
	release  chan struct{}
	mu       sync.Mutex
	now, max int
}

func (p *countingProvider) running() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now
}

func (p *countingProvider) Send(ctx context.Context, t Target) Outcome {
	p.mu.Lock()
	p.now++
	p.max = max(p.max, p.now)
	p.mu.Unlock()
	select {
	case <-p.release:
	case <-time.After(p.d):
	}
	p.mu.Lock()
	p.now--
	p.mu.Unlock()
	return p.Provider.Send(ctx, t)
}

// The names under one private suffix together hold no more sends at once,
// running and waiting, than one registrable domain may: its share and what
// its requests can carry (MaxOfficeRequests of 16 handles each); the rest
// are answered "later" at once. The review found 16 names holding all 256
// send slots, as what all their requests carried counted for the suffix.
func TestGatewaySuffixSendsAtOnce(t *testing.T) {
	// Every send lasts until all are under way or turned away, so that
	// all requests overlap however slow the machine.
	var cp *countingProvider
	x := newGWTest(t, func(cf *Config) {
		cp = &countingProvider{Provider: cf.Providers[dearpost.PushPlatformAPNs], d: 9 * time.Second, release: make(chan struct{})}
		cf.Providers[dearpost.PushPlatformAPNs] = cp
		cf.NewOfficesPerDomain = 6000
		cf.NetworkLookupsPerHour, cf.NetworkLookupBurst = 1e6, 1000
	})
	const names = 16
	bound := x.gw.cfg.SendShare + x.gw.cfg.MaxOfficeRequests*handlesInFlight
	var offs []testOffice
	var hs [][][]byte
	for n := range names {
		o := x.office(fmt.Sprintf("home%d.duckdns.org", n))
		var h [][]byte
		for i := range handlesInFlight {
			tok := apnsToken
			tok.Token = bytes.Repeat([]byte{byte(n), byte(i)}, 16)
			h = append(h, x.mustRegister(o, tok))
		}
		offs = append(offs, o)
		hs = append(hs, h)
	}
	x.establish(offs...)
	go func() {
		defer close(cp.release)
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if cp.running()+int(x.gw.Stats.Busy.Load()) == names*handlesInFlight {
				return
			}
		}
	}()
	var mu sync.Mutex
	got := map[string]int{}
	var wg sync.WaitGroup
	for n := range names {
		wg.Go(func() {
			res, err := x.trySignal(offs[n], hs[n]...)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, s := range res {
				got[s.Status]++
			}
		})
	}
	wg.Wait()
	if names*handlesInFlight <= bound {
		t.Fatalf("the test needs more than %d sends", bound)
	}
	if cp.max > bound || got[dearpost.SignalSent]+got[dearpost.SignalLater] != names*handlesInFlight || got[dearpost.SignalLater] < names*handlesInFlight-bound {
		t.Fatalf("%d names, %d handles each: %d sends at once, want at most %d; %v", names, handlesInFlight, cp.max, bound, got)
	}
}

// slowProvider takes d for every send.
type slowProvider struct {
	Provider
	d time.Duration
}

func (p slowProvider) Send(ctx context.Context, t Target) Outcome {
	time.Sleep(p.d)
	return p.Provider.Send(ctx, t)
}

// An established post office's burst, sends taking 20 ms, is sent in full
// with a lower send concurrency: the requests of the reference post office
// (6 at once, of 100 handles) and one request of 16 handles.
func TestGatewayHonestSendBursts(t *testing.T) {
	for _, c := range []struct{ conc, reqs, handles int }{{64, 6, 100}, {16, 1, 16}} {
		x := newGWTest(t, func(cf *Config) {
			cf.SendConcurrency = c.conc
			cf.Providers[dearpost.PushPlatformAPNs] = slowProvider{cf.Providers[dearpost.PushPlatformAPNs], 20 * time.Millisecond}
		})
		o := x.office("big.example")
		var hs [][]byte
		for i := range c.reqs * c.handles {
			tok := apnsToken
			tok.Token = bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 16)
			hs = append(hs, x.mustRegister(o, tok))
		}
		x.establish(o)
		var mu sync.Mutex
		got := map[string]int{}
		var wg sync.WaitGroup
		for r := range c.reqs {
			wg.Go(func() {
				res, err := x.trySignal(o, hs[r*c.handles:(r+1)*c.handles]...)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				for _, s := range res {
					got[s.Status]++
				}
			})
		}
		wg.Wait()
		if got[dearpost.SignalSent] != c.reqs*c.handles {
			t.Fatalf("-send-concurrency %d, %d requests of %d handles: %v", c.conc, c.reqs, c.handles, got)
		}
	}
}

func TestGatewaySendSlotsAreSharedFairly(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.SendConcurrency, c.SendShare, c.SlotWait = 4, 2, 50*time.Millisecond })
	a1, a2 := x.office("one.busy.example"), x.office("two.busy.example")
	b := x.office("writeme.here")
	token := func(i byte) dearpost.PushToken {
		t := apnsToken
		t.Token = bytes.Repeat([]byte{i}, 32)
		return t
	}
	ha := [][]byte{x.mustRegister(a1, token(1)), x.mustRegister(a2, token(2)), x.mustRegister(a1, token(3))}
	hb := x.mustRegister(b, token(4))
	x.establish(a1, b)
	block := make(chan struct{})
	x.apns.setBlock(block)
	slots := x.gw.send.slots[dearpost.PushPlatformAPNs]
	sending := func(n int) {
		t.Helper()
		for range 5000 {
			if held, _ := slots.inUse(); held == n {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("not %d sends", n)
	}
	done := make(chan dearpost.SignalResult, 4)
	for i, o := range []testOffice{a1, a2} {
		h := ha[i]
		go func() {
			r, err := x.trySignal(o, h)
			if err != nil {
				t.Error(err)
			}
			done <- r[0]
		}()
	}
	sending(2)
	// busy.example has used its share: its third send waits and gives up,
	// though the push service has free slots.
	if r := x.signal(a1, ha[2]); r[0].Status != dearpost.SignalLater || r[0].RetryAfter != uint64(laterBusy.Seconds()) {
		t.Fatalf("over the share: %+v", r)
	}
	// Another post office still gets a slot.
	go func() {
		r, err := x.trySignal(b, hb)
		if err != nil {
			t.Error(err)
		}
		done <- r[0]
	}()
	sending(3)
	close(block)
	for range 3 {
		if r := <-done; r.Status != dearpost.SignalSent {
			t.Fatalf("held send: %+v", r)
		}
	}
	if n := slots.size(); n != 0 {
		t.Fatalf("%d share entries left", n)
	}
}

// When every send slot is taken, a signal waits for one. Domains known for
// less than a week use all the slots while nobody else waits, but an
// established post office waiting gets a slot before them.
func TestGatewaySendSlotsGoToEstablishedOfficesFirst(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.SendConcurrency, c.SendShare, c.SlotWait = 4, 4, time.Second })
	token := func(i byte) dearpost.PushToken {
		t := apnsToken
		t.Token = bytes.Repeat([]byte{i}, 32)
		return t
	}
	n1, n2, old := x.office("new.example"), x.office("other-new.example"), x.office("writeme.here")
	var h1 [][]byte
	for i := range byte(4) {
		h1 = append(h1, x.mustRegister(n1, token(1+i)))
	}
	h2, ho := x.mustRegister(n2, token(9)), x.mustRegister(old, token(10))
	x.establish(old)
	block := make(chan struct{})
	x.apns.setBlock(block)
	slots := x.gw.send.slots[dearpost.PushPlatformAPNs]
	waiting := func(n int) {
		t.Helper()
		for range 5000 {
			slots.mu.Lock()
			w := slots.waiting
			slots.mu.Unlock()
			if w == n {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("not %d waiting", n)
	}
	done := make(chan dearpost.SignalResult, 8)
	go func() {
		r, _ := x.trySignal(n1, h1...)
		for _, res := range r {
			done <- res
		}
	}()
	for held, _ := slots.inUse(); held < 4; held, _ = slots.inUse() {
		time.Sleep(time.Millisecond)
	}
	go func() { r, _ := x.trySignal(n2, h2); done <- r[0] }()
	waiting(1)
	go func() { r, _ := x.trySignal(old, ho); done <- r[0] }()
	waiting(2)
	// The established office waits in the queue that is served first
	// while new domains hold their quarter or more, though it came last.
	slots.mu.Lock()
	first, newHeld := slots.ready[0].Front().Value.(*fairKey).name, slots.newHeld
	slots.mu.Unlock()
	if first != "writeme.here" || newHeld < slots.newCap {
		t.Fatalf("first established key %s, new keys hold %d", first, newHeld)
	}
	close(block)
	for range 6 {
		if r := <-done; r.Status != dearpost.SignalSent {
			t.Fatalf("held send: %+v", r)
		}
	}
	if held, _ := slots.inUse(); held != 0 {
		t.Fatal("slots left held")
	}
}

// Request slots are shared the same way: a request waits for a free one.
func TestGatewayRequestSlotsAreSharedFairly(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.MaxRequests, c.MaxOfficeRequests, c.SlotWait = 4, 4, 300*time.Millisecond })
	n1, old := x.office("new.example"), x.office("writeme.here")
	for _, o := range []testOffice{n1, old} {
		x.call(o, "/v0/signal", someSignal(), nil) // learn the keys
	}
	x.establish(old)
	release := x.holdRequests(n1, "sig:", 4, 4)
	// All taken: the next request waits, and runs once one frees.
	done := make(chan int, 1)
	go func() { done <- status(x.signed(old, "/v0/signal", someSignal())) }()
	for {
		x.gw.requests.mu.Lock()
		w := x.gw.requests.waiting
		x.gw.requests.mu.Unlock()
		if w == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	release()
	if s := <-done; s != http.StatusOK {
		t.Fatalf("waiting request: %d", s)
	}
	// Too long a wait: busy.
	release = x.holdRequests(n1, "sig:", 4, 4)
	defer release()
	if s := status(x.signed(old, "/v0/signal", someSignal())); s != http.StatusServiceUnavailable {
		t.Fatalf("no slot in time: %d", s)
	}
}

func TestBreakerJittersEachAnswer(t *testing.T) {
	var b breaker
	now := time.Unix(1000, 0)
	for range breakerFailures {
		b.failure(now, 0, false)
	}
	seen := map[time.Duration]bool{}
	for range 50 {
		_, wait := b.allow(now)
		if wait < breakerMin || wait > breakerMin+breakerMin/10+1 {
			t.Fatalf("wait %v", wait)
		}
		seen[wait] = true
	}
	if len(seen) < 10 {
		t.Fatalf("only %d different waits: offices would come back together", len(seen))
	}
}

// The review attack on shared networks: a co-tenant on the post office's
// IPv6 /64, or behind the same IPv4 address, holds slow bodies, spends the
// address's request rate with garbage, and spends the network's budget
// with forged requests naming the office. The known office, verified from
// its headers with its ticket, is not held up.
func TestGatewayCoTenantCannotBlockKnownOffice(t *testing.T) {
	for _, c := range []struct{ name, attacker, victim string }{
		{"shared /64", "2600:3c03::f03c:91ff:fe00:1", "2600:3c03::f03c:91ff:fe00:2"},
		{"shared IPv4", "192.0.2.44", "192.0.2.44"},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newGWTest(t, func(cfg *Config) { behindProxy(cfg); cfg.PeerRequestBurst = 20 })
			x.gw.bodyWait = 10 * time.Second
			wh := x.office("writeme.here")
			h := x.mustRegister(wh, apnsToken)
			if s := status(from(x.signed(wh, "/v0/signal", dearpost.SignalRequest{Handles: [][]byte{h}}), c.victim)); s != http.StatusOK {
				t.Fatalf("before: %d", s)
			}
			// Slow bodies, unsigned and signed for unknown offices.
			var conns []net.Conn
			defer func() {
				for _, c := range conns {
					c.Close()
				}
			}()
			for i := range 32 {
				conn, err := net.Dial("tcp", strings.TrimPrefix(x.srv.URL, "http://"))
				if err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(conn, "POST /v0/signal HTTP/1.1\r\nHost: x\r\nX-Real-IP: %s\r\nContent-Length: 1000\r\n", c.attacker)
				if i%2 == 1 {
					x.signed(x.office(fmt.Sprintf("slow%d.example", i)), "/v0/signal", someSignal()).Header.Write(conn)
				}
				fmt.Fprintf(conn, "\r\nabc")
				conns = append(conns, conn)
			}
			// Garbage that spends the address's request rate, and forged
			// requests that spend the network's budget.
			forger, _ := dearpost.NewSigningKey()
			for range 50 {
				req, _ := http.NewRequest(http.MethodPost, x.srv.URL+"/v0/signal", strings.NewReader("x"))
				status(from(req, c.attacker))
				status(from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), c.attacker))
			}
			if s := status(from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), c.attacker)); s != http.StatusTooManyRequests {
				t.Fatalf("the network's budget is not spent: %d", s)
			}
			x.clk.Advance(time.Hour)
			if s := status(from(x.signed(wh, "/v0/signal", dearpost.SignalRequest{Handles: [][]byte{h}}), c.victim)); s != http.StatusOK {
				t.Fatalf("known office on the shared network: %d", s)
			}
		})
	}
}

// Without a ticket, a known office's request counts against its network
// like anyone's; a ticket is bound to its domain, and one whose requests
// keep failing stops getting past the network's budget.
func TestGatewayTickets(t *testing.T) {
	x := newGWTest(t, behindProxy)
	wh := x.office("writeme.here")
	const shared = "192.0.2.44"
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), shared)); s != http.StatusOK {
		t.Fatal(s)
	}
	forger, _ := dearpost.NewSigningKey()
	for range 20 {
		status(from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), shared))
	}
	noTicket := from(x.signed(wh, "/v0/signal", someSignal()), shared)
	noTicket.Header.Del(dearpost.HeaderTicket)
	if s := status(noTicket); s != http.StatusTooManyRequests {
		t.Fatalf("without a ticket on a spent network: %d", s)
	}
	ticket := from(x.signed(wh, "/v0/signal", someSignal()), shared).Header.Get(dearpost.HeaderTicket)
	if ticket == "" {
		t.Fatal("no ticket kept")
	}
	other := x.office("other.example")
	x.call(other, "/v0/signal", someSignal(), nil)
	wrong := from(x.signed(other, "/v0/signal", someSignal()), shared)
	wrong.Header.Set(dearpost.HeaderTicket, ticket)
	if s := status(wrong); s != http.StatusTooManyRequests {
		t.Fatalf("the ticket of another domain: %d", s)
	}
	// A leaked ticket used with forged signatures stops working for the
	// domain after a few failures; then the office waits like anyone.
	for range 10 {
		req := from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), shared)
		req.Header.Set(dearpost.HeaderTicket, ticket)
		if s := status(req); s != http.StatusUnauthorized {
			t.Fatalf("forged with a leaked ticket: %d", s)
		}
	}
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), shared)); s != http.StatusTooManyRequests {
		t.Fatalf("the office after its ticket leaked: %d", s)
	}
	x.clk.Advance(time.Hour)
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), shared)); s != http.StatusOK {
		t.Fatalf("an hour later: %d", s)
	}
}

func TestTicket(t *testing.T) {
	k := testKeys(t)
	now := time.Unix(1_800_000_000, 0)
	tk := k.issueTicket("writeme.here", now)
	if exp, ok := k.checkTicket(tk, "writeme.here", now); !ok || !exp.Equal(now.Add(ticketTTL)) {
		t.Fatal("own ticket")
	}
	if _, ok := k.checkTicket(tk, "other.here", now); ok {
		t.Fatal("another domain")
	}
	if _, ok := k.checkTicket(tk, "writeme.here", now.Add(ticketTTL)); ok {
		t.Fatal("expired")
	}
	raw, _ := dearpost.FromB64(tk)
	raw[len(raw)-1] ^= 1
	if _, ok := k.checkTicket(dearpost.B64(raw), "writeme.here", now); ok {
		t.Fatal("tampered")
	}
	raw[len(raw)-1] ^= 1
	raw[3] ^= 1 // the expiry
	if _, ok := k.checkTicket(dearpost.B64(raw), "writeme.here", now); ok {
		t.Fatal("another expiry")
	}
	other, _ := NewKeys(k.sign, bytes.Repeat([]byte{9}, masterKeySize))
	if _, ok := other.checkTicket(tk, "writeme.here", now); ok {
		t.Fatal("another master secret")
	}
	for _, bad := range []string{"", "!!", dearpost.B64(make([]byte, ticketSize)), strings.Repeat("A", 300)} {
		if _, ok := k.checkTicket(bad, "writeme.here", now); ok {
			t.Fatalf("%q", bad)
		}
	}
}
