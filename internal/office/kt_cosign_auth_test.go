package office

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Authentication of cosign requests (PROTOCOL.md, section 16.9).

// forgedCosign sends a cosign request for w.test that claims to come from
// a.test but is signed with another key, and returns the answer's status.
func forgedCosign(t *testing.T, w *ktWorld, key *dearpost.SigningKey) int {
	t.Helper()
	body := []byte{0xa0}
	r, _ := http.NewRequest(http.MethodPost, w.offices["w.test"].base+"/v0/federation/kt/cosign/w.test", bytes.NewReader(body))
	if err := dearpost.SignRequest(r, body, dearpost.HeaderOffice, "a.test", key, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// Anyone can send cosign requests that claim a witnessed log and fail its
// signature. They do not make the witness fetch the log's descriptor for
// each (the office would reflect the flood onto the log), only once a
// minute at most, and beyond a budget per network they are answered
// rate-limited. The log's own requests still pass.
func TestKTForgedCosignNoReflection(t *testing.T) {
	var fetched atomic.Int64
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/.well-known/dearpost" {
					fetched.Add(1)
				}
				h.ServeHTTP(rw, r)
			})
		}},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	stranger, _ := dearpost.NewSigningKey()
	before := fetched.Load()
	codes := map[int]int{}
	for i := 0; i < 200; i++ {
		codes[forgedCosign(t, w, stranger)]++
	}
	if got := fetched.Load() - before; got > 1 {
		t.Fatalf("200 forged cosign requests made the witness fetch a.test's descriptor %d times", got)
	}
	if codes[http.StatusUnauthorized] != 60 || codes[http.StatusTooManyRequests] != 140 {
		t.Fatalf("answers %v, want 60 unauthorized, then rate-limited", codes)
	}
	// Minutes later, the descriptor may have changed: one more fetch.
	w.clk.Advance(2 * time.Minute)
	before = fetched.Load()
	for i := 0; i < 50; i++ {
		forgedCosign(t, w, stranger)
	}
	if got := fetched.Load() - before; got != 1 {
		t.Fatalf("50 forged requests two minutes on fetched the descriptor %d times, want 1", got)
	}
	// The log's own cosign requests pass all the same.
	w.epoch()
	h := w.head("a.test", w.meta("a.test").Published)
	var cs []dearpost.Cosignature
	if err := dearpost.Unmarshal(h.Cosigs, &cs); err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 {
		t.Fatalf("after the forged requests the head has %d cosignatures", len(cs))
	}
}

// sendForged is forgedCosign for use from any goroutine.
func sendForged(w *ktWorld, key *dearpost.SigningKey, now time.Time) (int, error) {
	body := []byte{0xa0}
	r, _ := http.NewRequest(http.MethodPost, w.offices["w.test"].base+"/v0/federation/kt/cosign/w.test", bytes.NewReader(body))
	if err := dearpost.SignRequest(r, body, dearpost.HeaderOffice, "a.test", key, now); err != nil {
		return 0, err
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// descriptorServer wraps a log's office to count fetches of its
// descriptor, slow them down, or answer them with 503.
type descriptorServer struct {
	fetched atomic.Int64
	slow    atomic.Bool
	down    atomic.Bool
}

func (d *descriptorServer) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/dearpost" {
			d.fetched.Add(1)
			if d.slow.Load() {
				time.Sleep(300 * time.Millisecond)
			}
			if d.down.Load() {
				rw.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		h.ServeHTTP(rw, r)
	})
}

// Forged cosign requests that arrive together, while the witness fetches
// the log's descriptor again, share one fetch.
func TestKTForgedCosignConcurrent(t *testing.T) {
	ds := &descriptorServer{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: ds.wrap},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	w.clk.Advance(2 * time.Minute) // the descriptor held may be fetched again
	stranger, _ := dearpost.NewSigningKey()
	ds.slow.Store(true)
	before := ds.fetched.Load()
	var wg sync.WaitGroup
	codes := make([]int, 50)
	errs := make([]error, 50)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], errs[i] = sendForged(w, stranger, w.clk.Now())
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
		if codes[i] != http.StatusUnauthorized {
			t.Fatalf("forged request %d: %d", i, codes[i])
		}
	}
	if got := ds.fetched.Load() - before; got > 1 {
		t.Fatalf("50 concurrent forged cosign requests fetched the descriptor %d times", got)
	}
}

// While the log's descriptor cannot be had, forged cosign requests fetch
// it at most once a minute and do not take away the descriptor the
// witness holds: the log's own cosign requests keep passing, also once
// the descriptor held is older than the cache keeps it.
func TestKTForgedCosignDuringOutage(t *testing.T) {
	ds := &descriptorServer{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: ds.wrap},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	ds.down.Store(true)
	stranger, _ := dearpost.NewSigningKey()
	before := ds.fetched.Load()
	codes := map[int]int{}
	for minute := 0; minute < 4; minute++ {
		w.clk.Advance(time.Minute)
		for i := 0; i < 25; i++ {
			code, err := sendForged(w, stranger, w.clk.Now())
			if err != nil {
				t.Fatal(err)
			}
			codes[code]++
		}
	}
	if got := ds.fetched.Load() - before; got > 4 {
		t.Fatalf("100 forged requests in 4 minutes of an outage fetched the descriptor %d times", got)
	}
	if codes[http.StatusUnauthorized]+codes[http.StatusTooManyRequests] != 100 {
		t.Fatalf("answers %v", codes)
	}
	cosigned := func(when string) {
		t.Helper()
		h := w.head("a.test", w.meta("a.test").Published)
		var cs []dearpost.Cosignature
		if err := dearpost.Unmarshal(h.Cosigs, &cs); err != nil {
			t.Fatal(err)
		}
		if len(cs) != 1 {
			t.Fatalf("%s: the head has %d cosignatures", when, len(cs))
		}
	}
	w.epoch()
	cosigned("during the outage")
	w.epoch() // the descriptor held is now older than the cache keeps it
	cosigned("an hour into the outage")
}

// A cosign request names the witness in its path, which the log's
// signature covers: another witness of the same log that receives it
// refuses it before reading its body, and rewriting the path breaks the
// signature.
func TestKTCosignReplayToAnotherWitness(t *testing.T) {
	type captured struct {
		path   string
		header http.Header
		body   []byte
	}
	var mu sync.Mutex
	var got []captured
	w := newKTWorld(t,
		ktSpec{name: "w1.test", domain: "w1.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/v0/federation/kt/cosign/") {
					body, _ := io.ReadAll(r.Body)
					mu.Lock()
					got = append(got, captured{r.URL.Path, r.Header.Clone(), body})
					mu.Unlock()
					r.Body = io.NopCloser(bytes.NewReader(body))
				}
				h.ServeHTTP(rw, r)
			})
		}},
		ktSpec{name: "w2.test", domain: "w2.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w1.test", "w2.test"}},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	mu.Lock()
	if len(got) == 0 {
		mu.Unlock()
		t.Fatal("no cosign request reached w1.test")
	}
	c := got[len(got)-1]
	mu.Unlock()
	if c.path != "/v0/federation/kt/cosign/w1.test" {
		t.Fatalf("cosign request to w1.test at %s", c.path)
	}
	replay := func(path string) int {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(c.body))
		r.Header = c.header.Clone()
		rw := httptest.NewRecorder()
		w.offices["w2.test"].Handler().ServeHTTP(rw, r)
		return rw.Code
	}
	if code := replay(c.path); code != http.StatusForbidden {
		t.Fatalf("replayed to another witness: %d", code)
	}
	if code := replay("/v0/federation/kt/cosign/w2.test"); code != http.StatusUnauthorized {
		t.Fatalf("replayed with the path rewritten: %d", code)
	}
}

// The deadline of a cosign body runs from the headers, as section 16.9
// says, not from when the witness, after authenticating the request,
// starts to read the body: time the witness spends fetching the log's
// descriptor counts.
func TestKTCosignDeadlineFromHeaders(t *testing.T) {
	var slow atomic.Bool
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if slow.Load() && r.URL.Path == "/.well-known/dearpost" {
					time.Sleep(time.Second)
				}
				h.ServeHTTP(rw, r)
			})
		}},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	wo := w.offices["w.test"]
	wo.kt.witness.mu.Lock()
	wo.kt.witness.readBase = 300 * time.Millisecond
	wo.kt.witness.mu.Unlock()
	wo.resolver.Forget("a.test")
	slow.Store(true)
	slowBefore := wo.kt.metrics.cosignSlow.Load()

	body := []byte{0xa0}
	r := httptest.NewRequest(http.MethodPost, "/v0/federation/kt/cosign/w.test", nil)
	if err := dearpost.SignRequest(r, body, dearpost.HeaderOffice, "a.test", w.offices["a.test"].key, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", wo.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /v0/federation/kt/cosign/w.test HTTP/1.1\r\nHost: w.test\r\n")
	for _, h := range []string{dearpost.HeaderOffice, dearpost.HeaderTime, dearpost.HeaderNonce, dearpost.HeaderSignature, dearpost.HeaderBodySHA256} {
		fmt.Fprintf(conn, "%s: %s\r\n", h, r.Header.Get(h))
	}
	fmt.Fprintf(conn, "Content-Length: %d\r\n\r\n", len(body))
	// The body comes 500 ms after the headers, while the witness still
	// fetches the descriptor: past the deadline of 300 ms from the
	// headers, within 300 ms of when the witness starts to read.
	time.Sleep(500 * time.Millisecond)
	conn.Write(body)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout || wo.kt.metrics.cosignSlow.Load() != slowBefore+1 {
		t.Fatalf("a body after its deadline from the headers: %d, slow bodies %d", resp.StatusCode, wo.kt.metrics.cosignSlow.Load()-slowBefore)
	}
}

// Cosign requests count toward the limit of the log's registrable domain,
// as other requests between post offices do, so that a log cannot
// multiply its budget with subdomains.
func TestKTCosignLimitPerRegistrableDomain(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"log.a.test"}},
		ktSpec{name: "log.a.test", domain: "log.a.test", witnesses: []string{"w.test"}},
	)
	w.userAt("log.a.test", "alice@log.a.test", nil)
	lim := w.offices["w.test"].fedLimit
	lim.mu.Lock()
	clear(lim.buckets)
	lim.mu.Unlock()
	body := []byte{0xa0}
	r := httptest.NewRequest(http.MethodPost, "/v0/federation/kt/cosign/w.test", bytes.NewReader(body))
	if err := dearpost.SignRequest(r, body, dearpost.HeaderOffice, "log.a.test", w.offices["log.a.test"].key, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	w.offices["w.test"].Handler().ServeHTTP(httptest.NewRecorder(), r)
	lim.mu.Lock()
	_, sub := lim.buckets["log.a.test"]
	_, reg := lim.buckets["a.test"]
	lim.mu.Unlock()
	if sub || !reg {
		t.Fatalf("a cosign request of log.a.test counted under the subdomain %v, under a.test %v", sub, reg)
	}
	for _, tc := range [][2]string{{"log.a.test", "a.test"}, {"a.b.example.co.uk", "example.co.uk"}, {"example.org", "example.org"}} {
		if got := registrable(tc[0]); got != tc[1] {
			t.Fatalf("registrable domain of %s: %s", tc[0], got)
		}
	}
}

// Forged cosign requests that arrive at once from one network get no
// more signature checks than the network's budget holds; the rest are
// answered rate-limited.
func TestKTForgedBurstWithinBudget(t *testing.T) {
	ds := &descriptorServer{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: ds.wrap},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	w.clk.Advance(2 * time.Minute)
	ds.slow.Store(true) // the refetch the first of them starts takes a while
	stranger, _ := dearpost.NewSigningKey()
	const n = 400
	// In memory: so many connections at once overflow the listen queue of
	// some systems (128 on macOS), which then resets the rest.
	l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: w.offices["w.test"].srv.Config.Handler}
	go srv.Serve(l)
	defer srv.Close()
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		s, c := net.Pipe()
		l.conns <- loopbackConn{s}
		return c, nil
	}}}
	var signed, wg sync.WaitGroup
	start := make(chan struct{})
	var mu sync.Mutex
	codes := map[int]int{}
	body := []byte{0xa0}
	for range n {
		signed.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := http.NewRequest(http.MethodPost, w.offices["w.test"].base+"/v0/federation/kt/cosign/w.test", bytes.NewReader(body))
			err := dearpost.SignRequest(r, body, dearpost.HeaderOffice, "a.test", stranger, w.clk.Now())
			signed.Done()
			if err != nil {
				t.Error(err)
				return
			}
			<-start
			resp, err := hc.Do(r)
			if err != nil {
				t.Error(err)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			mu.Lock()
			codes[resp.StatusCode]++
			mu.Unlock()
		}()
	}
	signed.Wait()
	close(start)
	wg.Wait()
	budget := 60 // newNarrowLimiter(600, 60, ...): the burst
	if codes[http.StatusUnauthorized] > budget || codes[http.StatusUnauthorized]+codes[http.StatusTooManyRequests] != n {
		t.Fatalf("%d forged requests at once from one network: %v, budget %d", n, codes, budget)
	}
}

// A network past its budget of cosign requests is refused before the
// witness checks a signature or asks for the log's descriptor.
func TestKTCosignPastBudgetUnchecked(t *testing.T) {
	ds := &descriptorServer{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: ds.wrap},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	w.clk.Advance(2 * time.Minute) // a failed signature may ask for the descriptor again
	wo := w.offices["w.test"]
	spent := 0
	for ok := true; ok; spent++ {
		ok, _ = wo.kt.cosignFailures.allow(netip.MustParseAddr("127.0.0.1"), w.clk.Now())
	}
	stranger, _ := dearpost.NewSigningKey()
	before := ds.fetched.Load()
	if code := forgedCosign(t, w, stranger); code != http.StatusTooManyRequests {
		t.Fatalf("a forged request past the budget: %d", code)
	}
	if n := ds.fetched.Load() - before; n != 0 {
		t.Fatalf("its signature was checked: %d fetches of the descriptor", n)
	}
	if spent < 2 {
		t.Fatalf("the budget held %d requests", spent-1)
	}
}

// A signature under a domain key that does not count yet keeps the token
// of its request, like one that fails.
func TestKTCosignWithAWaitingKeyKeepsToken(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, skipStartCheck: true},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, skipStartCheck: true},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	if err := w.restart("a.test", "", func(c *Config) { changeKeyIn(t, c.DataDir, true) }); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(2 * time.Minute)
	budget := func() int { // what is left, without the refill of a moment
		n, now := 0, w.clk.Now()
		lim := w.offices["w.test"].kt.cosignFailures
		for a := netip.MustParseAddr("127.0.0.1"); ; n++ {
			if ok, _ := lim.allow(a, now); !ok {
				for range n {
					lim.refund(a)
				}
				return n
			}
		}
	}
	before := budget()
	if code := forgedCosign(t, w, w.offices["a.test"].key); code != http.StatusServiceUnavailable {
		t.Fatalf("signed with a key that waits: %d", code)
	}
	if after := budget(); after != before-1 {
		t.Fatalf("the budget went from %d to %d", before, after)
	}
}
