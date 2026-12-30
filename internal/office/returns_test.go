package office

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// intercept answers POST /v0/federation/returns of an office with fn when
// fn returns true; everything else reaches the office.
func intercept(to *testOffice, fn func(w http.ResponseWriter, r *http.Request) bool) (restore func()) {
	real := *to.handler.Load()
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/federation/returns" && fn(w, r) {
			return
		}
		real.ServeHTTP(w, r)
	})
	to.handler.Store(&h)
	return func() { to.handler.Store(&real) }
}

func returnReasons(t *testing.T, c *client.Client) []string {
	t.Helper()
	var out []string
	for _, it := range drainInbox(t, c) {
		if it.Return != nil {
			out = append(out, it.Return.Reason)
		}
	}
	return out
}

// A shutdown right after envelopes left the cache loses none of their
// returns: they were queued in the same transaction and go out after the
// restart, to local and to remote senders.
func TestReturnsSurviveShutdown(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	carol := w.user("carol@b.test")
	w.user("bob@a.test")
	if _, err := alice.Send(ctx, "bob@a.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := carol.Send(ctx, "bob@a.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	a := w.offices["a.test"]
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	runCtx, stop := context.WithCancel(ctx)
	a.expire(runCtx, 0)
	stop() // the shutdown arrives here
	a.drainReturns(runCtx)
	if used, _ := a.store.CacheUsed(ctx); used != 0 {
		t.Fatalf("cache still holds %d bytes", used)
	}
	w.restart("a.test", nil)
	w.offices["a.test"].Sweep(ctx)
	if got := returnReasons(t, alice); len(got) != 1 || got[0] != dearpost.ReturnExpired {
		t.Fatalf("local sender got %v", got)
	}
	if got := returnReasons(t, carol); len(got) != 1 || got[0] != dearpost.ReturnExpired {
		t.Fatalf("remote sender got %v", got)
	}
}

// A post office that answers 429 or 503 gets the return again later,
// after its Retry-After, instead of losing it.
func TestReturnRetriedAfterRefusal(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	if _, err := alice.Send(ctx, "bob@b.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	var refused atomic.Int32
	restore := intercept(w.offices["a.test"], func(rw http.ResponseWriter, r *http.Request) bool {
		status := http.StatusTooManyRequests
		if refused.Add(1) == 2 {
			status = http.StatusServiceUnavailable
		}
		rw.Header().Set("Retry-After", "600")
		rw.WriteHeader(status)
		return true
	})
	b := w.offices["b.test"]
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	b.Sweep(ctx)
	w.clk.Advance(5 * time.Minute)
	b.Sweep(ctx) // not due yet: Retry-After asked for 10 minutes
	if n := refused.Load(); n != 1 {
		t.Fatalf("%d attempts before Retry-After passed", n)
	}
	w.clk.Advance(10 * time.Minute)
	b.Sweep(ctx)
	if n := refused.Load(); n != 2 {
		t.Fatalf("%d attempts", n)
	}
	restore()
	w.clk.Advance(time.Hour)
	b.Sweep(ctx)
	if got := returnReasons(t, alice); len(got) != 1 || got[0] != dearpost.ReturnExpired {
		t.Fatalf("after the refusals alice got %v", got)
	}
}

// A post office that does not know the reason "lost" answers 400; it gets
// the return again as "expired".
func TestLostReturnResentAsExpired(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	b := w.offices["b.test"]
	id := dearpost.RandomBytes(dearpost.EnvelopeIDSize)
	if err := b.store.QueueReturn(ctx, store.OutboundReturn{EnvelopeID: id, Sender: "alice@a.test", Reason: dearpost.ReturnLost}, w.clk.Now(), store.ReturnKeep); err != nil {
		t.Fatal(err)
	}
	var seen []string
	restore := intercept(w.offices["a.test"], func(rw http.ResponseWriter, r *http.Request) bool {
		body := make([]byte, r.ContentLength)
		r.Body.Read(body)
		var fr dearpost.FederatedReturn
		dearpost.Unmarshal(body, &fr)
		seen = append(seen, fr.Return.Reason)
		if fr.Return.Reason == dearpost.ReturnLost {
			writeErr(rw, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "unknown reason")
			return true
		}
		r.Body = readerCloser{bytes.NewReader(body)}
		return false
	})
	defer restore()
	b.Sweep(ctx)
	b.Sweep(ctx)
	if len(seen) != 2 || seen[0] != dearpost.ReturnLost || seen[1] != dearpost.ReturnExpired {
		t.Fatalf("reasons sent: %v", seen)
	}
	if got := returnReasons(t, alice); len(got) != 1 || got[0] != dearpost.ReturnExpired {
		t.Fatalf("alice got %v", got)
	}
}

type readerCloser struct{ *bytes.Reader }

func (readerCloser) Close() error { return nil }

// A post office that does not answer holds up only its own returns.
func TestHangingPeerHoldsUpOnlyItsReturns(t *testing.T) {
	old := returnTimeout
	returnTimeout = 300 * time.Millisecond
	defer func() { returnTimeout = old }()
	w := newWorld(t, 64<<20, "a.test", "b.test", "c.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	carol := w.user("carol@c.test")
	w.user("bob@b.test")
	for range 3 {
		if _, err := alice.Send(ctx, "bob@b.test", "hello", client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := carol.Send(ctx, "bob@b.test", "hello", client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	var calls atomic.Int32
	release := make(chan struct{})
	restore := intercept(w.offices["c.test"], func(rw http.ResponseWriter, r *http.Request) bool {
		calls.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return true
	})
	defer restore()
	defer close(release)
	b := w.offices["b.test"]
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	start := time.Now()
	b.Sweep(ctx)
	if d := time.Since(start); d > 5*returnTimeout {
		t.Fatalf("the sweep took %v", d)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d calls to the hanging office; the others should wait for the next round", n)
	}
	if got := returnReasons(t, alice); len(got) != 3 {
		t.Fatalf("alice got %d returns while c.test hung", len(got))
	}
	due, _ := b.store.DueReturns(ctx, w.clk.Now().Add(time.Hour), 10)
	if len(due) != 3 {
		t.Fatalf("%d returns for c.test kept", len(due))
	}
}

// Return notices from other post offices are kept apart from the cache:
// a full cache takes them, and each office has a cap of its own.
func TestFederatedReturnsApartFromCache(t *testing.T) {
	// A small domain share keeps the cap, and the test, short.
	w := newWorldCfg(t, func(c *Config) { c.CacheBytes, c.DomainShare = 64<<20, 0.02 }, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@a.test")
	carol := w.user("carol@b.test")
	for {
		err := carol.Post(ctx, fakeEnvelope("bob@a.test", 3<<20))
		if err != nil {
			break
		}
	}
	for {
		err := alice.Post(ctx, fakeEnvelope("bob@a.test", 3<<20))
		if err != nil {
			break
		}
	}
	a := w.offices["a.test"]
	rn := dearpost.ReturnNotice{EnvelopeID: dearpost.RandomBytes(dearpost.EnvelopeIDSize), Reason: dearpost.ReturnExpired}
	if err := a.deliverReturn(ctx, "alice@a.test", rn, "b.test"); err != nil {
		t.Fatalf("return into a full cache: %v", err)
	}
	q := a.returnQuota("b.test")
	a.returnLimit = newLimiter(1, 1<<30) // the cap per person has its own test
	for i := int64(1); i < q.DomainItems; i++ {
		rn.EnvelopeID = dearpost.RandomBytes(dearpost.EnvelopeIDSize)
		if err := a.deliverReturn(ctx, "alice@a.test", rn, "b.test"); err != nil {
			t.Fatalf("return %d: %v", i, err)
		}
	}
	rn.EnvelopeID = dearpost.RandomBytes(dearpost.EnvelopeIDSize)
	var full *store.FullError
	if err := a.deliverReturn(ctx, "alice@a.test", rn, "b.test"); !errors.As(err, &full) || full.Scope != store.ScopeDomain {
		t.Fatalf("over the cap: %v", err)
	}
	if err := a.deliverReturn(ctx, "alice@a.test", rn, "c.test"); err != nil {
		t.Fatalf("another office: %v", err)
	}
}

// One other post office leaves a person returnsPerPerson notices at once.
// It is answered as before for further ones, which are dropped, and other
// people and other post offices are not touched by it.
func TestReturnsPerPersonAreCapped(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	w.user("alice@a.test")
	w.user("anna@a.test")
	a := w.offices["a.test"]
	db := side(t, a)
	kept := func(to string) (n int) {
		if err := db.QueryRow(`SELECT COUNT(*) FROM items WHERE kind = 'return' AND address = ?`, to).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	leave := func(to, from string, n int) {
		t.Helper()
		for range n {
			rn := dearpost.ReturnNotice{EnvelopeID: dearpost.RandomBytes(dearpost.EnvelopeIDSize), Reason: dearpost.ReturnExpired}
			if err := a.deliverReturn(ctx, to, rn, from); err != nil {
				t.Fatal(err)
			}
		}
	}
	leave("alice@a.test", "b.test", returnsPerPerson+20)
	if n := kept("alice@a.test"); n != returnsPerPerson {
		t.Fatalf("%d notices kept", n)
	}
	if n := a.metrics.limits["returns"]; n != 20 {
		t.Fatalf("%d drops counted", n)
	}
	leave("anna@a.test", "b.test", 1)
	leave("alice@a.test", "c.test", 1)
	if n, m := kept("anna@a.test"), kept("alice@a.test"); n != 1 || m != returnsPerPerson+1 {
		t.Fatalf("%d for another person, %d with one of another post office", n, m)
	}
	w.clk.Advance(24 * time.Hour)
	leave("alice@a.test", "b.test", 1)
	if n := kept("alice@a.test"); n != returnsPerPerson+2 {
		t.Fatalf("%d notices a day later", n)
	}
}

// The return workers call other post offices with memory of their own:
// with the memory of senders and of pickups all held, a return still goes
// out.
func TestReturnsHaveMemoryOfTheirOwn(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	if _, err := alice.Send(ctx, "bob@b.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	b := w.offices["b.test"]
	for _, m := range []*budget{b.sendMem, b.pickMem} {
		h, err := m.hold(ctx, m.total, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer h.release()
	}
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	b.Sweep(ctx)
	if got := returnReasons(t, alice); len(got) != 1 || got[0] != dearpost.ReturnExpired {
		t.Fatalf("with senders' and pickups' memory held, alice got %v", got)
	}
}

// Return notices are taken, repeated and refused alike whether or not
// somebody has the address, so neither an answer nor what is left of the
// cap tells it.
func TestReturnsTellNoAddress(t *testing.T) {
	w := newWorldCfg(t, func(c *Config) { c.CacheBytes, c.DomainShare = 64<<20, 0.02 }, "a.test")
	ctx := context.Background()
	w.user("alice@a.test")
	a := w.offices["a.test"]
	a.returnLimit = newLimiter(1, 1e6) // that of one person would come first
	notice := func() dearpost.ReturnNotice {
		return dearpost.ReturnNotice{EnvelopeID: dearpost.RandomBytes(dearpost.EnvelopeIDSize), Reason: dearpost.ReturnExpired}
	}
	for to, from := range map[string]string{"alice@a.test": "b.test", "ghost@a.test": "c.test"} {
		most := a.returnQuota(from).DomainItems
		first, taken := notice(), int64(1)
		if err := a.deliverReturn(ctx, to, first, from); err != nil {
			t.Fatal(err)
		}
		var full *store.FullError
		for ; taken <= most; taken++ {
			err := a.deliverReturn(ctx, to, notice(), from)
			if errors.As(err, &full) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if taken != most || full == nil {
			t.Errorf("%s: %d notices taken, the cap is %d", to, taken, most)
		}
		if err := a.deliverReturn(ctx, to, first, from); err != nil {
			t.Errorf("%s: a notice sent again past the cap: %v", to, err)
		}
	}
}
