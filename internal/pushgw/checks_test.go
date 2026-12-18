package pushgw

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// resend sends a copy of the signed request tmpl n times, one after the
// other, and counts the statuses.
func resend(t *testing.T, tmpl *http.Request, body []byte, n int) map[int]int {
	t.Helper()
	counts := map[int]int{}
	for range n {
		req, _ := http.NewRequest(http.MethodPost, tmpl.URL.String(), bytes.NewReader(body))
		req.Header = tmpl.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		counts[resp.StatusCode]++
	}
	return counts
}

// The review attack on replays: a request that was answered is refused when
// sent again, before its signature is checked, so replays cost no CPU.
func TestGatewayReplaysCostNoCheck(t *testing.T) {
	x := newGWTest(t, func(c *Config) { behindProxy(c); c.PeerRequestBurst = 2; c.MaxPeerRequests = 1 })
	wh := x.office("writeme.here")
	status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.7"))
	tmpl := from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.7")
	body := dearpost.MustMarshal(someSignal())
	if c := resend(t, tmpl, body, 1); c[http.StatusOK] != 1 {
		t.Fatalf("the request itself: %v", c)
	}
	checks := x.gw.Stats.SigChecks.Load()
	if c := resend(t, tmpl, body, 200); c[http.StatusUnauthorized] != 200 {
		t.Fatalf("replays: %v", c)
	}
	if n := x.gw.Stats.SigChecks.Load() - checks; n != 0 {
		t.Fatalf("200 replays cost %d signature checks", n)
	}
}

// The review attack on busy answers: a request of a known office answered
// busy, which could be sent again and again before, each time with a
// signature check, is refused as a replay, with or without a ticket.
func TestGatewayBusyAnswersCannotBeReplayed(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		behindProxy(c)
		c.PeerRequestBurst = 2
		c.MaxPeerRequests = 1
		c.SlotWait = time.Millisecond
		c.MaxOfficeRequests = 1
	})
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.7")); s != http.StatusOK {
		t.Fatal(s)
	}
	release := x.holdRequests(wh, "sig:", 1, 1)
	defer release()
	body := dearpost.MustMarshal(someSignal())
	for _, ticket := range []bool{true, false} {
		tmpl := from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.7")
		if !ticket {
			tmpl.Header.Del(dearpost.HeaderTicket)
		} else if tmpl.Header.Get(dearpost.HeaderTicket) == "" {
			t.Fatal("no ticket")
		}
		checks := x.gw.Stats.SigChecks.Load()
		c := resend(t, tmpl, body, 300)
		if c[http.StatusServiceUnavailable] != 1 || c[http.StatusUnauthorized] != 299 {
			t.Fatalf("ticket %v: %v", ticket, c)
		}
		if n := x.gw.Stats.SigChecks.Load() - checks; n != 1 {
			t.Fatalf("ticket %v: %d signature checks for one request sent 300 times", ticket, n)
		}
	}
}

// burstForged sends n forged requests of o's domain at once from addr,
// with ticket if not empty, and counts the statuses.
func burstForged(x *gwTest, o testOffice, addr, ticket string, n int) map[int]int {
	forger, _ := dearpost.NewSigningKey()
	cl := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: n}}
	defer cl.CloseIdleConnections()
	var reqs []*http.Request
	for range n {
		r := from(x.signed(testOffice{domain: o.domain, key: forger}, "/v0/signal", someSignal()), addr)
		r.Header.Del(dearpost.HeaderTicket)
		if ticket != "" {
			r.Header.Set(dearpost.HeaderTicket, ticket)
		}
		reqs = append(reqs, r)
	}
	var mu sync.Mutex
	counts := map[int]int{}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, r := range reqs {
		wg.Go(func() {
			<-start
			s := 0
			if resp, err := cl.Do(r); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				s = resp.StatusCode
			}
			mu.Lock()
			counts[s]++
			mu.Unlock()
		})
	}
	close(start)
	wg.Wait()
	return counts
}

// The review attack on budgets checked before and charged after the
// signature check: forged requests sent at once all passed the check, so
// one burst put the network's budget, or a leaked ticket's, deep into
// debt. Each check now pays its unit first: no more fail than the budget
// had, and the debt is what they cost.
func TestGatewayForgeriesAtOnceStayWithinBudgets(t *testing.T) {
	x := newGWTest(t, behindProxy)
	wh := x.office("writeme.here")
	const shared = "192.0.2.44"
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), shared)); s != http.StatusOK {
		t.Fatal(s)
	}
	ticket := from(x.signed(wh, "/v0/signal", someSignal()), shared).Header.Get(dearpost.HeaderTicket)
	if ticket == "" {
		t.Fatal("no ticket")
	}
	now := x.clk.Now()
	// One unit short: the wait for one unit, a minute at 60 an hour.
	const oneUnit = time.Minute + time.Second
	c := burstForged(x, wh, shared, "", 300)
	_, wait := x.gw.offices.nets.check(peerKey(shared), 1, now)
	if c[http.StatusUnauthorized] > x.gw.cfg.NetworkLookupBurst || wait > oneUnit {
		t.Fatalf("without a ticket: %v; the /24 waits %v", c, wait)
	}
	c = burstForged(x, wh, "198.51.100.9", ticket, 300)
	_, wait = x.gw.ticketFails.check(registrable(wh.domain), 1, now)
	if c[http.StatusUnauthorized] > 10+x.gw.cfg.NetworkLookupBurst || wait > oneUnit {
		t.Fatalf("with a leaked ticket: %v; the domain's tickets wait %v", c, wait)
	}
}

// Signature checks spend the requests of their registrable domain, but a
// forged request gives its unit back: only the post office's own requests
// spend them, whoever names its domain.
func TestGatewayOfficeRequestBudget(t *testing.T) {
	x := newGWTest(t, func(c *Config) { behindProxy(c); c.OfficeRequestsPerHour, c.OfficeRequestBurst = 3600, 4 })
	wh := x.office("writeme.here")
	forger, _ := dearpost.NewSigningKey()
	for i := range 4 {
		for n := range 3 {
			if s := status(from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), fmt.Sprintf("198.51.%d.1", 10*i+n))); s != http.StatusUnauthorized {
				t.Fatalf("forged: %d", s)
			}
		}
		if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1")); s != http.StatusOK {
			t.Fatalf("request %d: %d", i, s)
		}
	}
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1")); s != http.StatusTooManyRequests {
		t.Fatalf("over the domain's requests: %d", s)
	}
	x.clk.Advance(time.Second)
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1")); s != http.StatusOK {
		t.Fatalf("a second later: %d", s)
	}
}

// Signature checks at once are bounded over all post offices; one that
// finds no slot in time is answered busy, and established domains get the
// slots that free first.
func TestGatewayVerifySlots(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.MaxVerifies, c.SlotWait = 1, 200*time.Millisecond })
	wh, other := x.office("writeme.here"), x.office("other.example")
	for _, o := range []testOffice{wh, other} {
		if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatal(s)
		}
	}
	x.establish(wh)
	release, ok := x.gw.verifies.acquire(context.Background(), "new.example", 1, true, 0)
	if !ok {
		t.Fatal("no slot")
	}
	if s, e := x.call(other, "/v0/signal", someSignal(), nil); s != http.StatusServiceUnavailable || e.Error != dearpost.ErrCodeBusy {
		t.Fatalf("no slot in time: %d %+v", s, e)
	}
	// Both wait; the established domain gets the freed slot first, though
	// it came second. What comes after the check takes its own time, so
	// the order of the grants is what tells.
	var granted []string // under verifies.mu
	x.gw.verifies.mu.Lock()
	x.gw.verifies.testHookGranted = func(key string) { granted = append(granted, key) }
	x.gw.verifies.mu.Unlock()
	done := make(chan int, 2)
	go func() { done <- status(x.signed(other, "/v0/signal", someSignal())) }()
	for x.verifyWaiting() < 1 {
		time.Sleep(time.Millisecond)
	}
	go func() { done <- status(x.signed(wh, "/v0/signal", someSignal())) }()
	for x.verifyWaiting() < 2 {
		time.Sleep(time.Millisecond)
	}
	release()
	for range 2 {
		if s := <-done; s != http.StatusOK {
			t.Fatal(s)
		}
	}
	x.gw.verifies.mu.Lock()
	defer x.gw.verifies.mu.Unlock()
	if len(granted) != 2 || granted[0] != registrable(wh.domain) {
		t.Fatalf("granted in turn: %v", granted)
	}
}

func (x *gwTest) verifyWaiting() int {
	x.gw.verifies.mu.Lock()
	defer x.gw.verifies.mu.Unlock()
	return x.gw.verifies.waiting
}

// A ticket good for days is not replaced on every answer, also while its
// domain's failures are spent and it gets no request past the network's
// limits.
func TestGatewayKeepsAValidTicket(t *testing.T) {
	x := newGWTest(t, behindProxy)
	wh := x.office("writeme.here")
	status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1"))
	x.gw.ticketFails.charge(registrable(wh.domain), 100, x.clk.Now())
	resp, err := http.DefaultClient.Do(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get(dearpost.HeaderTicket) != "" {
		t.Fatalf("%d, ticket %q", resp.StatusCode, resp.Header.Get(dearpost.HeaderTicket))
	}
}

// The lookup that a bad signature on a request with a valid ticket causes is
// charged to the ticket's domain, not to the network, whose budget others
// may have spent.
func TestGatewayRefetchWithTicketIsChargedToTheDomain(t *testing.T) {
	x := newGWTest(t, behindProxy)
	wh := x.office("writeme.here")
	const shared = "192.0.2.44"
	status(from(x.signed(wh, "/v0/signal", someSignal()), shared))
	x.clk.Advance(refetchEvery)
	x.gw.offices.bg.Wait()
	x.gw.offices.nets.charge(peerKey(shared), 100, x.clk.Now()) // others spent it
	k2, _ := dearpost.NewSigningKey()
	x.publish(wh.domain, k2) // the office changed its key
	moved := testOffice{domain: wh.domain, key: k2}
	lookups := x.offs.lookups()
	req := from(x.signed(moved, "/v0/signal", someSignal()), shared)
	req.Header.Set(dearpost.HeaderTicket, from(x.signed(wh, "/v0/signal", someSignal()), shared).Header.Get(dearpost.HeaderTicket))
	if s := status(req); s != http.StatusOK {
		t.Fatalf("the new key with the domain's ticket on a spent network: %d", s)
	}
	if x.offs.lookups() != lookups+1 {
		t.Fatalf("%d lookups", x.offs.lookups()-lookups)
	}
}

// On HTTP/2 a refused request ends only its stream: the connection, with
// the post office's other requests on it, is kept, with no GOAWAY.
func TestGatewayHTTP2RefusalKeepsTheConnection(t *testing.T) {
	x := newGWTest(t, nil)
	srv := httptest.NewUnstartedServer(x.gw.Handler())
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	cl := srv.Client()
	defer cl.CloseIdleConnections()
	wh := x.office("writeme.here")
	forger, _ := dearpost.NewSigningKey()
	var conns []string
	send := func(o testOffice) int {
		req := x.signed(o, "/v0/signal", someSignal())
		u := *req.URL
		u.Scheme, u.Host = "https", strings.TrimPrefix(srv.URL, "https://")
		req.URL = &u
		req.Host = u.Host
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			GotConn: func(i httptrace.GotConnInfo) { conns = append(conns, i.Conn.LocalAddr().String()) },
		}))
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 || resp.Header.Get("Connection") != "" {
			t.Fatalf("HTTP/%d, Connection %q", resp.ProtoMajor, resp.Header.Get("Connection"))
		}
		return resp.StatusCode
	}
	if s := send(wh); s != http.StatusOK {
		t.Fatal(s)
	}
	if s := send(testOffice{domain: wh.domain, key: forger}); s != http.StatusUnauthorized {
		t.Fatalf("forged: %d", s)
	}
	if s := send(wh); s != http.StatusOK {
		t.Fatalf("after a refusal: %d", s)
	}
	if conns[0] != conns[1] || conns[1] != conns[2] {
		t.Fatalf("connections %v", conns)
	}
}

// A captured request replayed with a body that never comes is refused at
// once by its nonce: it holds no body slot of its address.
func TestGatewayReplayHoldsNoBodySlot(t *testing.T) {
	x := newGWTest(t, nil)
	x.gw.bodyWait = 10 * time.Second
	wh := x.office("writeme.here")
	req := x.signed(wh, "/v0/signal", someSignal())
	req.Header.Del(dearpost.HeaderBodySHA256)
	req.Header.Del(dearpost.HeaderTicket)
	hdr := req.Header.Clone()
	if s, _ := x.do(req, nil); s != http.StatusOK {
		t.Fatal(s)
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(x.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /v0/signal HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n")
	hdr.Write(conn)
	fmt.Fprintf(conn, "\r\nabc")
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer before the body: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replay: %d", resp.StatusCode)
	}
}

// The review attack on check slots: requests without a ticket, which
// anyone can send in a post office's name, held all 12 of its check slots
// while checks queued, so its own requests were answered busy at once.
// They now take a few slots apart from those of requests with a ticket,
// and wait for them in turn.
func TestGatewayForgeriesTakeNoCheckSlotOfTheOffice(t *testing.T) {
	x := newGWTest(t, func(c *Config) { behindProxy(c); c.MaxVerifies = 1; c.SlotWait = 2 * time.Second })
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1")); s != http.StatusOK {
		t.Fatal(s)
	}
	x.establish(wh)
	release, ok := x.gw.verifies.acquire(context.Background(), "load.example", 1, false, 0)
	if !ok {
		t.Fatal("no slot")
	}
	forger, _ := dearpost.NewSigningKey()
	answers := make(chan int, 12)
	for i := range 12 {
		go func() {
			r := from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), fmt.Sprintf("203.0.%d.9", i))
			r.Header.Del(dearpost.HeaderTicket)
			answers <- status(r)
		}()
	}
	for deadline := time.Now().Add(time.Second); x.verifyWaiting() < openChecksPerDomain; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			release()
			t.Fatal("the forgeries do not wait for checks")
		}
	}
	time.Sleep(20 * time.Millisecond) // the others reach their slots, or not
	x.gw.inflightMu.Lock()
	held := x.gw.officeChecks[registrable(wh.domain)]
	x.gw.inflightMu.Unlock()
	if held != 0 {
		release()
		t.Fatalf("forgeries without a ticket hold %d of the office's check slots", held)
	}
	got := make(chan int, 1)
	go func() { got <- status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1")) }()
	select {
	case s := <-got:
		release()
		t.Fatalf("the office answered %d while forgeries wait for checks", s)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if s := <-got; s != http.StatusOK {
		t.Fatalf("the office while forgeries wait for checks: %d", s)
	}
	for range 12 {
		if s := <-answers; s != http.StatusUnauthorized {
			t.Fatalf("a forgery: %d", s)
		}
	}
}

// The review attack on the gateway's check slots: while checks queued,
// forgeries without a ticket waited under the post office's own key and
// took places of its waiting room, so some of its requests with its
// ticket were answered busy. They now wait under a key of their own.
func TestGatewayForgeriesTakeNoWaitingRoomOfTheOffice(t *testing.T) {
	x := newGWTest(t, func(c *Config) { behindProxy(c); c.MaxVerifies = 1; c.SlotWait = 2 * time.Second })
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1")); s != http.StatusOK {
		t.Fatal(s)
	}
	x.establish(wh)
	release, ok := x.gw.verifies.acquire(context.Background(), "load.example", 1, false, 0)
	if !ok {
		t.Fatal("no slot")
	}
	forger, _ := dearpost.NewSigningKey()
	var wg sync.WaitGroup
	for i := range openChecksPerDomain {
		wg.Go(func() {
			r := from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), fmt.Sprintf("203.0.%d.9", i))
			r.Header.Del(dearpost.HeaderTicket)
			status(r)
		})
	}
	for deadline := time.Now().Add(time.Second); x.verifyWaiting() < openChecksPerDomain; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			release()
			t.Fatal("the forgeries do not wait for checks")
		}
	}
	n := x.gw.cfg.MaxOfficeRequests + x.gw.cfg.MaxOfficeRegistrations
	answers := make(chan int, n)
	for range n {
		wg.Go(func() { answers <- status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.1")) })
	}
	// They wait too (those past the ticket's failure allowance, paid
	// before a check, behind the others); then the slot comes free.
	for x.verifyWaiting() <= openChecksPerDomain {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	release()
	wg.Wait()
	close(answers)
	counts := map[int]int{}
	for s := range answers {
		counts[s]++
	}
	if counts[http.StatusOK] != n {
		t.Fatalf("the office's %d requests with its ticket, while %d forgeries wait: %v", n, openChecksPerDomain, counts)
	}
}

// The review attack on copies sent at once: each copy that came before the
// first was recorded was checked, and spent a unit of the domain's check
// budget. The nonce is reserved while its request is checked, so the
// copies are refused at once, and one check is all they cost.
func TestGatewayCopiesAtOnceCostOneCheck(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("writeme.here")
	x.call(wh, "/v0/signal", someSignal(), nil)
	tmpl := x.signed(wh, "/v0/signal", someSignal())
	body := dearpost.MustMarshal(someSignal())
	group := registrable(wh.domain)
	budget := func() float64 {
		x.gw.officeReqs.mu.Lock()
		defer x.gw.officeReqs.mu.Unlock()
		return x.gw.officeReqs.buckets[group].tokens
	}
	before, checks := budget(), x.gw.Stats.SigChecks.Load()
	cl := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 100}}
	start := make(chan struct{})
	answers := make(chan int, 60)
	var wg sync.WaitGroup
	for range 60 {
		wg.Go(func() {
			req, _ := http.NewRequest(http.MethodPost, tmpl.URL.String(), bytes.NewReader(body))
			req.Header = tmpl.Header.Clone()
			<-start
			resp, err := cl.Do(req)
			if err != nil {
				answers <- 0
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			answers <- resp.StatusCode
		})
	}
	close(start)
	wg.Wait()
	close(answers)
	counts := map[int]int{}
	for s := range answers {
		counts[s]++
	}
	if counts[http.StatusOK] != 1 || counts[http.StatusUnauthorized] != 59 {
		t.Fatalf("answers %v", counts)
	}
	if n := x.gw.Stats.SigChecks.Load() - checks; n != 1 {
		t.Fatalf("%d signature checks", n)
	}
	if spent := before - budget(); spent > 1.01 {
		t.Fatalf("check budget spent %.2f", spent)
	}
	x.gw.nonces.mu.Lock()
	pending := len(x.gw.nonces.pending)
	x.gw.nonces.mu.Unlock()
	if pending != 0 {
		t.Fatalf("%d nonces left reserved", pending)
	}
}
