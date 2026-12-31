package office

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// The step follows the writer: twice its 99.9th percentile over the last
// hour once that passes the configured step, and down again to the most it
// wanted in the last day, at most once an hour, never below the configured
// step, logged, and kept across a restart.
func TestStepFollowsWriter(t *testing.T) {
	var logs bytes.Buffer
	var logMu sync.Mutex
	w := newWorldCfg(t, func(c *Config) {
		c.answerStep = 100 * time.Millisecond
		c.Logger = slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &logMu}, nil))
	}, "a.test")
	a := w.offices["a.test"]
	var p999 time.Duration
	var samples int64
	fake := func(float64) (time.Duration, int64) { return p999, samples }
	a.steps.latency = fake
	now := w.clk.Now()
	ms := time.Millisecond
	check := func(at time.Duration, want time.Duration) {
		t.Helper()
		a.adjustStep(context.Background(), now.Add(at))
		if got := a.steps.current(); got != want {
			t.Fatalf("at +%v with p99.9 %v of %d: step %v, want %v", at, p999, samples, got, want)
		}
	}
	logged := func(what string) int {
		logMu.Lock()
		defer logMu.Unlock()
		return strings.Count(logs.String(), what)
	}
	h := time.Hour
	p999, samples = 70*ms, 500
	check(time.Minute, 100*ms) // too few times to tell
	samples = 5000
	check(2*time.Minute, 140*ms)
	p999 = 300 * ms
	check(30*time.Minute, 140*ms) // within the hour of the change
	check(63*time.Minute, 600*ms)
	// A day after the last hour that needed it the step falls, at once, to
	// the most the writer wanted since: the hard minute, on its way out of
	// the hour measured, does not count for longer than itself.
	p999 = 290 * ms
	check(64*time.Minute, 600*ms)
	p999 = 3 * ms
	check(2*h, 600*ms)
	p999 = 90 * ms // the busy hour of an ordinary day
	check(10*h, 600*ms)
	p999 = 3 * ms
	check(25*h, 600*ms)
	check(63*time.Minute+24*h, 580*ms)
	check(26*h, 580*ms) // within the hour of the change
	check(27*h, 180*ms)
	// The next day's busy hour keeps it there.
	p999 = 90 * ms
	check(33*h, 180*ms)
	p999 = 3 * ms
	check(56*h, 180*ms)
	check(57*h, 100*ms)
	// An hour with few times cannot raise it, but counts for the day.
	p999, samples = time.Second, 10
	check(60*h, 100*ms)
	p999, samples = 200*ms, 5000
	check(61*h, 400*ms)
	p999, samples = 150*ms, 10
	check(80*h, 400*ms)
	p999 = 3 * ms
	check(85*h, 300*ms)
	// A disk too slow for the longest step: the longest, reported once
	// an hour.
	p999, samples = 3*time.Second, 5000
	check(91*h, maxStep)
	check(91*h+30*time.Minute, maxStep)
	check(91*h+59*time.Minute, maxStep)
	check(92*h+time.Minute, maxStep)
	if n := logged("the disk is too slow"); n != 2 {
		t.Fatalf("disk too slow reported %d times, want 2:\n%s", n, logs.String())
	}
	if n := logged("answer step changed"); n != 8 {
		t.Fatalf("%d changes logged, want 8:\n%s", n, logs.String())
	}

	// After a restart the step and the time of its change hold, and it
	// falls only after a day, as what came before is not known.
	w.restart("a.test", nil)
	a = w.offices["a.test"]
	if got := a.steps.current(); got != maxStep {
		t.Fatalf("step after a restart %v", got)
	}
	a.steps.latency = fake
	p999 = 3 * ms
	check(120*h, maxStep)
	check(143*h, maxStep)
	check(144*h, 100*ms)
	// A configured step above the one chosen wins after a restart.
	w.restart("a.test", func(c *Config) { c.answerStep = 4 * time.Second })
	if got := w.offices["a.test"].steps.current(); got != 4*time.Second {
		t.Fatalf("step after raising the configured one %v", got)
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// A stepped answer is held whole and written with its length: no chunks,
// nothing before the step, whatever the handler flushed.
func TestSteppedAnswerFraming(t *testing.T) {
	const step = 150 * time.Millisecond
	w := newWorldCfg(t, func(c *Config) { c.answerStep = step }, "a.test")
	a := w.offices["a.test"]
	alice := w.user("alice@a.test")
	for _, c := range []struct {
		path   string
		body   []byte
		status int
	}{
		{"/v0/inbox/ack", []byte{0xff}, http.StatusBadRequest},
		{"/v0/blocks", dearpost.MustMarshal(dearpost.BlockRequest{Address: "spam@far.test"}), http.StatusNoContent},
	} {
		head := signedFor(t, alice.Base+c.path, c.body, alice.Device.ID, alice.Device.Key, w.clk.Now())
		conn := rawPost(t, a, c.path, len(c.body), head)
		start := time.Now()
		conn.Write(c.body)
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		took := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		conn.Close()
		if resp.StatusCode != c.status || took < step || took > step+step/2 {
			t.Fatalf("%s: %d after %v, want %d after %v", c.path, resp.StatusCode, took, c.status, step)
		}
		if len(resp.TransferEncoding) > 0 || (c.status != http.StatusNoContent && resp.ContentLength != int64(len(data))) {
			t.Fatalf("%s: framing %v, length %d of %d bytes", c.path, resp.TransferEncoding, resp.ContentLength, len(data))
		}
	}
	// Reads are answered at once.
	start := time.Now()
	if _, err := alice.Inbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took >= step {
		t.Fatalf("an inbox page waited %v", took)
	}
}

// An online device acknowledging letter after letter takes the writer once
// per batch, not once per letter.
func TestAcksBatched(t *testing.T) {
	w := newWorld(t, 256<<20, "a.test")
	a := w.offices["a.test"]
	ctx := context.Background()
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")
	s, err := bob.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const letters = 60
	for range letters {
		if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 500)); err != nil {
			t.Fatal(err)
		}
	}
	before := a.acks.batches.Load()
	for got := 0; got < letters; {
		m, err := s.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if m.T == dearpost.StreamItem {
			if err := s.Ack(ctx, *m.Item); err != nil {
				t.Fatal(err)
			}
			got++
		}
	}
	eventually(t, "all acknowledged", func() bool {
		n, _ := a.store.CacheUsed(ctx)
		return n == 0
	})
	if n := a.acks.batches.Load() - before; n > letters/4 {
		t.Fatalf("%d transactions for %d acknowledgements", n, letters)
	}
}

// The writer of acknowledgements splits what is larger than a batch,
// gives every request its result, and refuses requests once closed.
func TestAckWriterBatches(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	ctx := context.Background()
	refs := make([]store.AckRef, 3*maxAckBatch+7)
	for i := range refs {
		refs[i] = store.AckRef{Kind: dearpost.ItemEnvelope, ID: dearpost.RandomBytes(16), Device: dearpost.RandomBytes(32)}
	}
	before := a.acks.batches.Load()
	var wg sync.WaitGroup
	for _, part := range [][]store.AckRef{refs[:maxAckBatch+5], refs[maxAckBatch+5:]} {
		wg.Go(func() {
			if err := a.acks.write(ctx, part); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := a.acks.batches.Load() - before; n < 4 || n > 6 {
		t.Fatalf("%d transactions for %d acknowledgements", n, len(refs))
	}
	a.acks.close()
	if err := a.acks.write(ctx, refs[:1]); err != errAcksClosed {
		t.Fatalf("after close: %v", err)
	}
}

// A body that ends late is answered one step after its end, not after
// the request's arrival, and a request without a body one step after its
// headers.
func TestStepCountsFromBodyEnd(t *testing.T) {
	const step = 150 * time.Millisecond
	w := newWorldCfg(t, func(c *Config) { c.answerStep = step }, "a.test")
	a := w.offices["a.test"]
	alice := w.user("alice@a.test")
	w.user("bob@a.test")
	body := dearpost.MustMarshal(fakeEnvelope("bob@a.test", 3000))
	head := signedFor(t, alice.Base+"/v0/envelopes", body, alice.Device.ID, alice.Device.Key, w.clk.Now())
	conn := rawPost(t, a, "/v0/envelopes", len(body), head)
	defer conn.Close()
	conn.Write(body[:100])
	time.Sleep(step + step/3) // past the first step since the headers
	sent := time.Now()
	conn.Write(body[100:])
	status, code := answerOn(t, conn)
	took := time.Since(sent)
	if status != http.StatusAccepted {
		t.Fatalf("answered %d %s", status, code)
	}
	if judgeTimes && (took < step || took > step+step/2) {
		t.Fatalf("answered %v after the body's end, want one step", took)
	}
}

// headerTransport keeps the status and headers of the last answer.
type headerTransport struct {
	mu     sync.Mutex
	status int
	header http.Header
}

func (h *headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil {
		h.mu.Lock()
		h.status, h.header = resp.StatusCode, resp.Header.Clone()
		h.mu.Unlock()
	}
	return resp, err
}

// Every answer carries the office's time in Date and DearPost-Time, from
// the clock it checks requests with, also an error and a refusal before
// the request reaches a handler (PROTOCOL.md, section 9.2).
func TestEveryAnswerCarriesTheOfficeTime(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	bob := w.user("bob@a.test")
	w.clk.Advance(36*time.Hour + 1500*time.Millisecond) // away from the wall clock
	last := &headerTransport{}
	bob.HTTP = &http.Client{Transport: last}
	check := func(what string, status int) {
		t.Helper()
		last.mu.Lock()
		defer last.mu.Unlock()
		if last.status != status {
			t.Fatalf("%s: status %d, want %d", what, last.status, status)
		}
		now := w.clk.Now()
		if got := last.header.Get(dearpost.HeaderTime); got != strconv.FormatInt(now.Unix(), 10) {
			t.Errorf("%s: %s %q, the office's time is %d", what, dearpost.HeaderTime, got, now.Unix())
		}
		if date, err := http.ParseTime(last.header.Get("Date")); err != nil || !date.Equal(now.Truncate(time.Second)) {
			t.Errorf("%s: Date %q, the office's time is %v", what, last.header.Get("Date"), now)
		}
	}
	if _, _, err := bob.InboxPage(ctx); err != nil {
		t.Fatal(err)
	}
	check("an answer", http.StatusOK)
	if _, err := bob.Lookup(ctx, "absent@a.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("lookup of nobody: %v", err)
	}
	check("an error", http.StatusNotFound)
	id := string(bob.Device.ID)
	if !takeAll(deviceRequests, capKey{&a.requests, "d:" + id, deviceRequests}) {
		t.Fatal("device slots taken")
	}
	defer giveAll(deviceRequests, capKey{&a.requests, "d:" + id, deviceRequests})
	if _, _, err := bob.InboxPage(ctx); err == nil {
		t.Fatal("a device past its cap was answered")
	}
	check("a refusal before any handler", http.StatusTooManyRequests)
}
