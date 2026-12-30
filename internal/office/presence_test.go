package office

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	_ "modernc.org/sqlite"
)

// holdTransport returns the answer's head, then keeps the body unread for
// a while: a device downloading slowly.
type holdTransport struct{ hold time.Duration }

func (h holdTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil && r.Method == http.MethodGet {
		time.Sleep(h.hold)
	}
	return resp, err
}

// Senders cannot see pickups in their answers (section 8.2). With the
// senders' memory taken to its edge by idle deliveries, a sender probes
// with a letter while nothing is picked up, while the recipient's device
// downloads a large letter slowly, other pickups hold all the memory of
// pickups and a stream push and a download wait behind them, and after.
// The three answers are the same, and the senders' memory does not move.
func TestPickupsInvisibleToSenders(t *testing.T) {
	old := memWait
	memWait = 300 * time.Millisecond
	defer func() { memWait = old }()
	w := newWorldCfg(t, func(c *Config) { behindProxy(512 << 20)(c); c.MemoryBytes = minMemoryBytes }, "a.test", "e1.test", "e2.test", "e3.test", "e4.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	alice := w.user("alice@a.test")
	alice.HTTP = &http.Client{Transport: xffTransport{"198.51.100.7"}}
	bob := w.user("bob@a.test")
	big := fakeEnvelope("bob@a.test", 8<<20)
	if err := alice.Post(ctx, big); err != nil {
		t.Fatal(err)
	}
	stream, err := bob.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// nextItem skips other messages of the stream (prekeys running low).
	nextItem := func() *dearpost.InboxItem {
		t.Helper()
		for {
			m, err := stream.Next(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if m.T == dearpost.StreamItem {
				return m.Item
			}
		}
	}
	nextItem() // the big letter, listed and fetched

	var conns []net.Conn
	defer func() { closeAll(conns) }()
	headroom := func() int64 { return a.sendMem.total - a.sendMem.inUse() }
	domains := []string{"e1.test", "e2.test", "e3.test", "e4.test"}
	for i := 0; headroom() >= 2*uploadMem; i++ {
		d := domains[i/uploadsPerDomain]
		h := fedHead(t, "/v0/federation/envelopes", 100<<10, d, w.offices[d].key, w.clk.Now())
		h.Set("X-Forwarded-For", fmt.Sprintf("10.%d.%d.1", i/200, i%200))
		c := rawPost(t, a, "/v0/federation/envelopes", 100<<10, h)
		conns = append(conns, c)
		c.Write(append(dearpost.DeliveryPrefix("eve@"+d, nil, dearpost.RandomBytes(32)), make([]byte, 1000)...))
		n := len(conns)
		eventually(t, "idle delivery admitted", func() bool { return a.sendMem.inUse() >= int64(n)*uploadMem })
	}
	probe := func() answerOf { return answerFor(alice.Post(ctx, fakeEnvelope("bob@a.test", 1000))) }
	before := a.sendMem.inUse()
	idle := probe()

	// Bob's device fetches the big letter and reads it slowly; other
	// pickups take the rest of the pickups' memory.
	slow := &client.Client{Base: bob.Base, Device: bob.Device, Now: bob.Now, KT: bob.KT,
		HTTP: &http.Client{Transport: holdTransport{3 * time.Second}}}
	done := make(chan error, 2)
	fetch := func() {
		_, err := slow.FetchEnvelope(ctx, big.EnvelopeID, uint64(len(dearpost.MustMarshal(big))))
		done <- err
	}
	go fetch()
	eventually(t, "download holds memory", func() bool { return a.pickMem.inUse() >= itemMem })
	rest := a.pickMem.total - a.pickMem.inUse()
	if err := a.pickMem.acquire(ctx, rest, time.Second); err != nil {
		t.Fatal(err)
	}
	go fetch() // waits for memory
	busy := probe()
	// The probe's letter waits to be pushed on the stream, behind the
	// download, as the download does.
	eventually(t, "pickups wait", func() bool {
		a.pickMem.mu.Lock()
		defer a.pickMem.mu.Unlock()
		return len(a.pickMem.queue) >= 2
	})
	during := a.sendMem.inUse()
	again := probe()
	a.pickMem.release(rest)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // the letters of the probes, pushed whole
		if it := nextItem(); it.Envelope == nil || it.Size > dearpost.MaxInlineItem {
			t.Fatalf("push: %+v", it)
		}
	}
	after := probe()
	t.Logf("idle %+v; during pickups %+v, %+v; after %+v", idle, busy, again, after)
	if !idle.same(busy) || !idle.same(again) || !idle.same(after) {
		t.Fatalf("pickups show in the answers: idle %+v, during %+v and %+v, after %+v", idle, busy, again, after)
	}
	if during != before {
		t.Fatalf("pickups moved the senders' memory: %d, then %d", before, during)
	}
}

// The database writer is one for the whole office: a device acknowledging
// a letter takes it as a sender's envelope does. Here every letter the
// recipient's device takes from its stream is acknowledged after a write
// that holds the writer for 40 ms (a slow disk), and the sender posts a
// little after each answer, so its next envelope waits for that write.
// Answered at once, the sender sees the device; answered on the step, it
// does not (section 8.2).
func TestAnswerTimeHidesPickups(t *testing.T) {
	hold := probeHolds[0]
	measure := func(step time.Duration) (off, on time.Duration) {
		w := newWorldCfg(t, func(c *Config) { c.CacheBytes = 256 << 20; c.answerStep = step }, "a.test")
		ctx := context.Background()
		a := w.offices["a.test"]
		mallory := w.user("mallory@a.test")
		bob := w.user("bob@a.test")
		db, err := sql.Open("sqlite", "file:"+filepath.Join(a.cfg.DataDir, "postoffice.db")+"?_pragma=busy_timeout(10000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		slowWrite := func() {
			conn, err := db.Conn(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(hold)
			conn.ExecContext(ctx, "COMMIT")
		}
		post := func(n int) []time.Duration {
			var ds []time.Duration
			for range n {
				time.Sleep(5 * time.Millisecond)
				start := time.Now()
				if err := mallory.Post(ctx, fakeEnvelope("bob@a.test", 2000)); err != nil {
					t.Fatal(err)
				}
				ds = append(ds, time.Since(start))
			}
			return ds
		}
		post(3) // warm up
		var offline, online []time.Duration
		for range 2 {
			offline = append(offline, post(8)...)
			s, err := bob.OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					m, err := s.Next(ctx)
					if err != nil {
						return
					}
					if m.T == dearpost.StreamItem {
						slowWrite()
						s.Ack(ctx, *m.Item)
					}
				}
			}()
			time.Sleep(100 * time.Millisecond) // the stream drains what waited
			online = append(online, post(8)...)
			s.Close()
			<-done
			drainInbox(t, bob)
		}
		median := func(ds []time.Duration) time.Duration {
			slices.Sort(ds)
			return ds[len(ds)/2]
		}
		return median(offline), median(online)
	}
	off, on := measure(-1)
	if !judgeTimes {
		return // every letter was taken
	}
	t.Logf("answered at once: offline %v, online %v", off, on)
	// The control: answered at once, the device shows. Under the race
	// detector the office's own work is slowed so much and so unevenly
	// that the writer's hold can drown in it, so there it is only logged.
	if on < off+hold/2 && !raceDetector {
		t.Fatalf("the test does not reach the writer: offline %v, online %v", off, on)
	}
	step := probeStep
	off, on = measure(step)
	t.Logf("answered on a step of %v: offline %v, online %v", step, off, on)
	if off < step || on < step || max(on-off, off-on) > probeSlack {
		t.Fatalf("the answer time shows the device: offline %v, online %v", off, on)
	}
}

// Once a device is authenticated from its headers it counts against its
// own caps, not its network's: an attacker behind the same address (a
// carrier's NAT) holding every request slot of the network with bodies
// that cannot be checked first does not keep the device from picking up
// or sending (section 9.2). A device past its own cap is refused.
func TestNetworkCapsOnlyUnauthenticated(t *testing.T) {
	w := newWorldCfg(t, func(c *Config) { behindProxy(64 << 20)(c); c.NetworkRequests = 4 }, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	const shared = "198.51.100.9"
	alice.HTTP = &http.Client{Transport: xffTransport{shared}}
	bob.HTTP = &http.Client{Transport: xffTransport{shared}}
	var conns []net.Conn
	defer func() { closeAll(conns) }()
	for range 4 {
		h := http.Header{"X-Forwarded-For": {shared}}
		conns = append(conns, rawPost(t, a, "/v0/register", 64<<10, h))
	}
	narrow, _ := networkKeys(netip.MustParseAddr(shared), false)
	eventually(t, "network full", func() bool { return a.requests.get(narrow) == 4 })
	h := http.Header{"X-Forwarded-For": {shared}}
	c := rawPost(t, a, "/v0/register", 10, h)
	conns = append(conns, c)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, _ := bufio.NewReader(c).ReadString('\n'); !strings.Contains(line, " 429 ") {
		t.Fatalf("a fifth unauthenticated request: %q", line)
	}
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 1000)); err != nil {
		t.Fatalf("a device behind the full network sends: %v", err)
	}
	if items := drainInbox(t, bob); len(items) != 1 {
		t.Fatalf("a device behind the full network picks up %d letters", len(items))
	}
	// A device's own cap.
	id := string(bob.Device.ID)
	if !takeAll(deviceRequests, capKey{&a.requests, "d:" + id, deviceRequests}) {
		t.Fatal("device slots taken")
	}
	defer giveAll(deviceRequests, capKey{&a.requests, "d:" + id, deviceRequests})
	var e *client.APIError
	if _, _, err := bob.InboxPage(ctx); !errors.As(err, &e) || e.Status != http.StatusTooManyRequests {
		t.Fatalf("a device past its cap: %v", err)
	}
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 1000)); err != nil {
		t.Fatalf("another device of the same network: %v", err)
	}
}

// Federation lookups and claims are limited per registrable domain, as
// deliveries are: subdomains of one domain share the limit.
func TestFederationLookupsLimitedPerRegistrableDomain(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "x.e.test", "y.e.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	w.user("bob@a.test")
	a.fedLimit = newOfficeRate(1, 2)
	lookup := func(from string) int {
		f := w.offices[from]
		req := dearpost.MustMarshal(dearpost.LookupRequest{From: "carol@" + from})
		ans, err := f.fed.call(ctx, "a.test", outbound{method: http.MethodPost, path: "/v0/federation/address/bob@a.test", signer: from, small: req, limit: 64 << 10})
		if err != nil {
			t.Fatal(err)
		}
		ans.release()
		return ans.status
	}
	got := []int{lookup("x.e.test"), lookup("y.e.test"), lookup("y.e.test")}
	if got[0] != http.StatusOK || got[1] != http.StatusOK || got[2] != http.StatusTooManyRequests {
		t.Fatalf("lookups from two subdomains: %v", got)
	}
}

// A return notice from another post office is answered on the step, and
// the answer does not wait for the sender's devices to be woken, so that
// office cannot tell whether the sender is online.
func TestReturnAnswerHidesSender(t *testing.T) {
	const step = 150 * time.Millisecond
	w := newWorldCfg(t, func(c *Config) { c.answerStep = step }, "a.test", "b.test")
	ctx := context.Background()
	a, b := w.offices["a.test"], w.offices["b.test"]
	alice := w.user("alice@a.test")
	hc := &http.Client{}
	// deliver times a return notice from b.test, signed beforehand, so
	// that only a.test's part is measured.
	deliver := func() time.Duration {
		body := dearpost.MustMarshal(dearpost.FederatedReturn{
			Return: dearpost.ReturnNotice{EnvelopeID: dearpost.RandomBytes(dearpost.EnvelopeIDSize), Reason: dearpost.ReturnExpired},
			To:     "alice@a.test",
		})
		req, _ := http.NewRequest(http.MethodPost, a.base+"/v0/federation/returns", bytes.NewReader(body))
		req.Header.Set("Content-Type", dearpost.ContentType)
		if err := dearpost.SignRequest(req, body, dearpost.HeaderOffice, "b.test", b.key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		resp, err := hc.Do(req)
		took := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("return answered %d", resp.StatusCode)
		}
		return took
	}
	deliver() // both offices learn each other's keys and open a connection
	// The median of a few answers, so that a moment of a busy machine
	// does not count.
	median := func(n int) time.Duration {
		ds := make([]time.Duration, n)
		for i := range ds {
			ds[i] = deliver()
		}
		slices.Sort(ds)
		return ds[n/2]
	}
	const rounds = 7
	offline := median(rounds)
	s, err := alice.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pushed := make(chan error, 1)
	go func() { // the device takes the returns as they come
		for n := 0; n < rounds; {
			m, err := s.Next(ctx)
			if err != nil {
				pushed <- err
				return
			}
			if m.T == dearpost.StreamItem {
				if m.Item.Return == nil {
					pushed <- fmt.Errorf("not a return on the stream: %+v", m.Item)
					return
				}
				n++
			}
		}
		pushed <- nil
	}()
	online := median(rounds)
	if err := <-pushed; err != nil {
		t.Fatal(err)
	}
	if !judgeTimes {
		return // every notice was taken and reached the device
	}
	t.Logf("answered on a step of %v: offline %v, online %v", step, offline, online)
	if offline < step || online < step || max(online-offline, offline-online) > 15*time.Millisecond {
		t.Fatalf("answers off the step: offline %v, online %v", offline, online)
	}
}

// ----- the answer step against a sender who probes the writer -----

// stepProbe is a world in which mallory sends and bob receives on a.test,
// answered on a step of probeStep. When bob's device is online, it holds
// the database writer for hold before it acknowledges each letter: a disk
// on which a write takes that long. Bob may block mallory.
type stepProbe struct {
	t       *testing.T
	w       *world
	a       *testOffice
	mallory *client.Client
	bob     *client.Client
	db      *sql.DB
	hold    time.Duration
	hc      *http.Client
	canary  *diskCanary

	// With probeOpts.fed, b.test: a post office mallory also controls,
	// which answers a.test when the test says (align_test.go).
	b           *testOffice
	fwdRelease  atomic.Int64 // Unix ns before which b.test answers no delivery
	descRelease atomic.Int64 // Unix ns before which b.test serves no descriptor
}

// probeOpts are the variations of a stepProbe world.
type probeOpts struct {
	fed   bool // b.test as well
	large bool // envelopes of 1 MiB, each chunk read back in probeReadDelay
}

// judgeTimes says whether the timing probes judge answers by when they come:
// only with DEARPOST_TIMING set. On a shared machine the scheduler decides
// such times as much as the office does, and the suites must give the same
// result however busy the machine is, so the probes are judged on a quiet
// machine (docs/testing.md, "Timing probes"). Without it they run as many
// rounds of the same requests, answered at once, and check that every one
// succeeds: a probe whose requests are refused compares refusals, and
// says nothing about the recipient.
var judgeTimes = os.Getenv("DEARPOST_TIMING") != ""

// probeStep is the step of the probes, zero for none unless times are
// judged. Under the race detector every write of the office takes several
// times longer, so the step is longer too, as the adaptive step makes it
// on slower storage (section 8.2).
var probeStep = func() time.Duration {
	switch {
	case !judgeTimes:
		return 0
	case raceDetector:
		return 500 * time.Millisecond
	}
	return 200 * time.Millisecond
}()

// probeHolds are how long bob's device holds the writer: more and less
// than an answer may differ by (probeSlack).
var probeHolds = func() []time.Duration {
	if !judgeTimes {
		return []time.Duration{0}
	}
	return []time.Duration{40 * time.Millisecond, 5 * time.Millisecond}
}()

// probeSlack is how far the median of a condition may be from that of the
// first: the time the test's own client takes to send varies, more so
// under the race detector. A recipient shows otherwise: in answers before
// the step (a step counted from arrival, a route off the step), or in a
// median a whole step later (a write past the step).
var probeSlack = func() time.Duration {
	if raceDetector {
		return 40 * time.Millisecond
	}
	return 15 * time.Millisecond
}()

func newStepProbe(t *testing.T, hold time.Duration) *stepProbe {
	return newStepProbeWith(t, hold, probeOpts{})
}

func newStepProbeWith(t *testing.T, hold time.Duration, opts probeOpts) *stepProbe {
	domains := []string{"a.test"}
	if opts.fed {
		domains = append(domains, "b.test")
	}
	w := newWorldCfg(t, func(c *Config) {
		c.CacheBytes = 256 << 20
		if opts.large {
			// Up to three times the rounds of four conditions, of
			// envelopes of 1 MiB that stay (align_test.go).
			c.CacheBytes = 512 << 20
		}
		if c.Domains[0] == "a.test" {
			c.answerStep = cmp.Or(probeStep, -1)
			if opts.large {
				c.chunkDelay = probeReadDelay
			}
			c.SenderShare, c.DomainShare = 1, 1 // large envelopes, many rounds
		}
	}, domains...)
	a := w.offices["a.test"]
	// The probes claim, look up and deliver far more often than a device.
	a.lookupLimit = newLimiter(1e6, 10000)
	a.fedLimit = newOfficeRate(1e6, 10000)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(a.cfg.DataDir, "postoffice.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	liftClaimLimits(a.Office)
	p := &stepProbe{t: t, w: w, a: a, mallory: w.user("mallory@a.test"), bob: w.user("bob@a.test"), db: db, hold: hold, hc: &http.Client{}}
	if judgeTimes {
		p.canary = startCanary(t)
	}
	if opts.fed {
		p.fedWorld()
	}
	return p
}

// liftClaimLimits lets the probes claim prekeys in every round: without
// the wait after claims that no letter follows, and with a one-time prekey
// asked for each time (section 13.5). Past its share of those a claim gets
// the last-resort prekey, which is read without the writer, and the time
// of such a claim would show nothing.
func liftClaimLimits(o *Office) {
	o.ab.claims = newClaimGuard(1 << 20)
	o.ab.strangerClaims = newLimiter(1e6, 10000)
	o.ab.domainShares = newLimiter(1e6, 10000)
	o.ab.writerShares = newLimiter(1e6, 10000)
}

// canaryCalm is the longest a canary write may take for a round to count.
// The work after a body takes a few milliseconds and the probe's writer
// holds at most 40 ms, so a stall that makes an answer a step late (over
// 100 ms more) is always longer than this.
const canaryCalm = 50 * time.Millisecond

// diskCanary writes to a database of its own on the same disk as the post
// office, over and over, and keeps the longest a write took, or the
// longest the test process paused. Other processes on the machine (test
// suites run in parallel) can stall every write on the disk for hundreds
// of milliseconds; a round measured during such a stall measured the
// machine, not the office, and is run again. The canary shares nothing
// with the office but the disk, so neither bob's device nor his block list
// can stall it.
type diskCanary struct {
	mu      sync.Mutex
	worst   time.Duration
	started time.Time // of the write in flight, zero between writes
}

func startCanary(t *testing.T) *diskCanary {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "canary.db")+
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE c (n INTEGER); INSERT INTO c VALUES (0)`); err != nil {
		t.Fatal(err)
	}
	c := &diskCanary{}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		const pause = 10 * time.Millisecond
		for {
			start := time.Now()
			c.mu.Lock()
			c.started = start
			c.mu.Unlock()
			_, err := db.Exec(`UPDATE c SET n = n + 1`)
			took := time.Since(start)
			c.mu.Lock()
			c.started = time.Time{}
			c.worst = max(c.worst, took)
			c.mu.Unlock()
			if err != nil {
				t.Error(err)
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(pause):
			}
			// A sleep that overslept is the process paused.
			c.mu.Lock()
			c.worst = max(c.worst, time.Since(start)-took-pause)
			c.mu.Unlock()
		}
	}()
	t.Cleanup(func() { close(stop); <-done; db.Close() })
	return c
}

// take returns the longest stall since the last take, counting a write
// still in flight, and starts over.
func (c *diskCanary) take() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.worst
	if !c.started.IsZero() {
		w = max(w, time.Since(c.started))
	}
	c.worst = 0
	return w
}

// slowWrite holds the writer for p.hold.
func (p *stepProbe) slowWrite() {
	ctx := context.Background()
	conn, err := p.db.Conn(ctx)
	if err != nil {
		p.t.Error(err)
		return
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		p.t.Error(err)
		return
	}
	time.Sleep(p.hold)
	conn.ExecContext(ctx, "COMMIT")
}

// online opens bob's stream: each letter is acknowledged after a write
// that holds the writer. It returns a function that goes offline again.
// The letters that waited are taken first without the write: the device
// writes them in one batch, while the test writes once per letter.
func (p *stepProbe) online() func() {
	ctx := context.Background()
	drainInbox(p.t, p.bob)
	s, err := p.bob.OpenStream(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			m, err := s.Next(ctx)
			if err != nil {
				return
			}
			if m.T == dearpost.StreamItem {
				p.slowWrite()
				s.Ack(ctx, *m.Item)
			}
		}
	}()
	time.Sleep(100 * time.Millisecond) // the stream drains what waited
	return func() { s.Close(); <-done; drainInbox(p.t, p.bob) }
}

// signed returns a request of mallory's device, signed.
func (p *stepProbe) signed(method, path string, in any) *http.Request {
	var body []byte
	if in != nil {
		body = dearpost.MustMarshal(in)
	}
	req, err := http.NewRequest(method, p.a.base+path, bytes.NewReader(body))
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(p.mallory.Device.ID), p.mallory.Device.Key, p.w.clk.Now()); err != nil {
		p.t.Fatal(err)
	}
	return req
}

// timed sends a request, checks the status of its answer and returns how
// long it took.
func (p *stepProbe) timed(req *http.Request, want int) time.Duration {
	start := time.Now()
	resp, err := p.hc.Do(req)
	if err != nil {
		p.t.Error(err)
		return 0
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	took := time.Since(start)
	if resp.StatusCode != want {
		var e dearpost.ErrorResponse
		dearpost.Unmarshal(data, &e)
		p.t.Errorf("%s %s answered %d %s, want %d", req.Method, req.URL.Path, resp.StatusCode, e.Error, want)
	}
	return took
}

// pause waits for d where only the times of a round depend on it.
func (p *stepProbe) pause(d time.Duration) {
	if judgeTimes {
		time.Sleep(d)
	}
}

// settle waits for a letter to bob and for bob's device to take it.
func (p *stepProbe) settle(letter <-chan error) {
	if err := <-letter; err != nil {
		p.t.Fatal(err)
	}
	p.pause(150 * time.Millisecond)
}

// probeConditions runs rounds of a probe while bob's device is offline
// and online, and while bob blocks mallory and does not, and checks that
// the answers are the same in every condition: none comes before a step
// after the time a round measures from (the end of a body, or of a wait
// the sender chose), none a step later than the median of the first
// condition, and the medians agree. A round during which the disk canary
// stalled is run again, up to three times as many rounds as count. A round
// fails the test itself if a request of it did not succeed. Without
// judgeTimes that is all that is checked.
//
// Under the race detector, answers a step late are logged but allowed:
// the detector slows the office's code many times over and unevenly, and
// a machine busy with other work then stretches a write past even the
// longer step, in any condition. What tells the recipient (an answer
// before the step, or another median) is checked there as well.
func (p *stepProbe) probeConditions(name string, rounds int, round func() []time.Duration) {
	t := p.t
	ctx := context.Background()
	round() // warm up
	results := map[string][]time.Duration{}
	run := func(cond string) {
		if !judgeTimes {
			for range rounds {
				round()
			}
			return
		}
		stalled := 0
		for done := 0; done < rounds; {
			p.canary.take()
			ds := round()
			if w := p.canary.take(); w > canaryCalm {
				if stalled++; stalled > 3*rounds {
					t.Skipf("%s: the disk stalled in %d rounds (the last for %v); the machine is too busy to measure", cond, stalled, w)
				}
				continue
			}
			results[cond] = append(results[cond], ds...)
			done++
		}
		if stalled > 0 {
			t.Logf("%s: %d rounds run again after the disk stalled", cond, stalled)
		}
	}
	run("offline")
	off := p.online()
	run("online")
	off()
	if err := p.bob.Block(ctx, "mallory@a.test"); err != nil {
		t.Fatal(err)
	}
	run("offline, blocked")
	off = p.online()
	run("online, blocked")
	off()
	if !judgeTimes {
		return
	}
	median := func(ds []time.Duration) time.Duration {
		s := slices.Clone(ds)
		slices.Sort(s)
		return s[len(s)/2]
	}
	base := median(results["offline"])
	for _, cond := range []string{"offline", "online", "offline, blocked", "online, blocked"} {
		ds := results[cond]
		late, early := 0, 0
		for _, d := range ds {
			switch {
			case d < probeStep:
				early++
			case d > base+probeStep/2:
				late++
			}
		}
		m := median(ds)
		t.Logf("%s, writer held %v, %s: median %v, %d of %d early, %d a step late", name, p.hold, cond, m.Round(100*time.Microsecond), early, len(ds), late)
		if early > 0 || (late > 0 && !raceDetector) || max(m-base, base-m) > probeSlack {
			t.Errorf("%s shows the recipient (%s): median %v against %v offline, %d answers before the step, %d a step late",
				name, cond, m, base, early, late)
		}
	}
}

// The sender controls when its body ends. Here mallory opens an envelope,
// posts another letter to bob a little before, and sends the body so that
// the office's work would end just before a step counted from the
// request's arrival; when bob's device is online, its write after taking
// the other letter holds the writer while the envelope is stored. The step
// counts from the end of the body, so the answer comes one step after it
// in every case (section 8.2).
func TestStepPhaseHidesRecipient(t *testing.T) {
	for _, hold := range probeHolds {
		t.Run(hold.String(), func(t *testing.T) {
			p := newStepProbe(t, hold)
			ctx := context.Background()
			i := 0
			p.probeConditions("phase", 20, func() []time.Duration {
				i++
				// The body ends 30 to 11 ms before a step from the
				// request's arrival; the other letter 8 ms before that.
				offB := probeStep - time.Duration(30-i%20)*time.Millisecond
				offA := offB - 8*time.Millisecond
				body := dearpost.MustMarshal(fakeEnvelope("bob@a.test", 2000))
				head := signedFor(t, p.mallory.Base+"/v0/envelopes", body, p.mallory.Device.ID, p.mallory.Device.Key, p.w.clk.Now())
				c := rawPost(t, p.a, "/v0/envelopes", len(body), head)
				defer c.Close()
				t0 := time.Now()
				aDone := make(chan error, 1)
				go func() {
					time.Sleep(time.Until(t0.Add(offA)))
					aDone <- p.mallory.Post(ctx, fakeEnvelope("bob@a.test", 2000))
				}()
				time.Sleep(time.Until(t0.Add(offB)))
				sent := time.Now()
				c.Write(body)
				status, code := answerOn(t, c)
				took := time.Since(sent)
				if status != http.StatusAccepted {
					t.Fatalf("envelope answered %d %s", status, code)
				}
				p.settle(aDone)
				return []time.Duration{took}
			})
		})
	}
}

// writerRequest is a request that takes the writer, and the status of its
// answer when it succeeds.
type writerRequest struct {
	*http.Request
	want int
}

// writerRequests are requests of mallory's device that take the writer.
func (p *stepProbe) writerRequests() []writerRequest {
	return []writerRequest{
		{p.signed(http.MethodDelete, "/v0/uploads/"+dearpost.B64(dearpost.RandomBytes(16)), nil), http.StatusNotFound},
		{p.signed(http.MethodPost, "/v0/inbox/ack", dearpost.AckRequest{Acks: []dearpost.Ack{{Kind: dearpost.ItemEnvelope, ID: dearpost.RandomBytes(16)}}}), http.StatusNoContent},
		{p.signed(http.MethodPost, "/v0/blocks", dearpost.BlockRequest{Address: "spam@far.test"}), http.StatusNoContent},
		{p.signed(http.MethodPost, "/v0/push/remove", nil), http.StatusNoContent},
		{p.signed(http.MethodPost, "/v0/address/bob@a.test/prekeys", nil), http.StatusOK},
	}
}

// Every request that may take the writer is answered on the step, from
// any party: a device's own requests (deleting an upload, acknowledging,
// new prekeys, a block, its push handle, a claim of another address's
// prekeys) would otherwise show, in how long they take right after a
// letter to bob, whether bob's device took it (section 8.2).
func TestWriterRoutesHideRecipient(t *testing.T) {
	for _, hold := range probeHolds {
		t.Run(hold.String(), func(t *testing.T) {
			p := newStepProbe(t, hold)
			ctx := context.Background()
			p.probeConditions("writer routes", 20, func() []time.Duration {
				reqs := p.writerRequests()
				posted := make(chan error, 1)
				go func() { posted <- p.mallory.Post(ctx, fakeEnvelope("bob@a.test", 2000)) }()
				p.pause(20 * time.Millisecond) // the letter is being stored
				ds := make([]time.Duration, len(reqs)+1)
				var wg sync.WaitGroup
				for i, req := range reqs {
					wg.Go(func() { ds[i] = p.timed(req.Request, req.want) })
				}
				wg.Go(func() {
					start := time.Now()
					if _, err := p.mallory.UploadPrekeys(ctx, 1, false); err != nil {
						t.Error(err)
					}
					ds[len(reqs)] = time.Since(start)
				})
				wg.Wait()
				if t.Failed() {
					t.FailNow() // a refusal says nothing about the recipient
				}
				p.settle(posted)
				return ds
			})
		})
	}
}

// The requests of the probes do take the writer: while something else
// holds it none of them is answered. A probe of a request that does not
// would pass whatever the office did.
func TestProbedRequestsTakeWriter(t *testing.T) {
	p := newStepProbeWith(t, 0, probeOpts{fed: true})
	ctx := context.Background()
	// Past any share of bob's one-time prekeys.
	for range 2 * (writerShareBurst + domainShareBurst + strangerBurst) {
		p.timed(p.signed(http.MethodPost, "/v0/address/bob@a.test/prekeys", nil), http.StatusOK)
		p.claimFromB(t)
	}
	reqs := map[string]func(){
		"a claim of b.test": func() { p.claimFromB(t) },
		"new prekeys": func() {
			if _, err := p.mallory.UploadPrekeys(ctx, 1, false); err != nil {
				t.Error(err)
			}
		},
	}
	for _, req := range p.writerRequests() {
		reqs[req.Method+" "+req.URL.Path] = func() { p.timed(req.Request, req.want) }
	}
	conn, err := p.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for what, send := range reqs {
		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); send() }()
		select {
		case <-done:
			t.Errorf("%s was answered while the writer was held", what)
		case <-time.After(probeStep + 50*time.Millisecond):
		}
		if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
			t.Fatal(err)
		}
		<-done
	}
}
