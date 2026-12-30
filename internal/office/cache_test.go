package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"

	"github.com/DearPost/postoffice/internal/store"
)

// testOffices are the offices of the running test by domain, so that
// fakeEnvelope can seal for a device of the recipient: an office refuses an
// envelope none of the recipient's active devices can open (409
// stale-record).
var testOffices = struct {
	sync.Mutex
	m map[string]*Office
}{m: map[string]*Office{}}

// trackOffice makes o the office of domain for fakeEnvelope until untrack.
func trackOffice(domain string, o *Office) (untrack func()) {
	testOffices.Lock()
	defer testOffices.Unlock()
	testOffices.m[domain] = o
	return func() {
		testOffices.Lock()
		defer testOffices.Unlock()
		if testOffices.m[domain] == o {
			delete(testOffices.m, domain)
		}
	}
}

// fakeKeyDevice returns an active device of the address if its office is
// tracked and the address exists, else a random device id.
func fakeKeyDevice(to string) []byte {
	_, domain := dearpost.SplitAddress(to)
	testOffices.Lock()
	o := testOffices.m[domain]
	testOffices.Unlock()
	if o != nil {
		if rec, err := o.storedRecord(context.Background(), to); err == nil {
			if ds := rec.ActiveDevices(o.cfg.Now()); len(ds) > 0 {
				return ds[0].DeviceID
			}
		}
	}
	return dearpost.RandomBytes(dearpost.DeviceIDSize)
}

// fakeEnvelope is a well-formed envelope with size bytes of ciphertext,
// with one key for a device of the recipient. A post office never opens
// envelopes, so it serves cache tests.
func fakeEnvelope(to string, size int) dearpost.Envelope {
	return dearpost.Envelope{
		V:          dearpost.Version,
		EnvelopeID: dearpost.RandomBytes(dearpost.EnvelopeIDSize),
		To:         to,
		Keys: []dearpost.SealedKey{{
			DeviceID:  fakeKeyDevice(to),
			PrekeyID:  1,
			Enc:       dearpost.RandomBytes(1120),
			SealedKey: dearpost.RandomBytes(48),
		}},
		Nonce:      dearpost.RandomBytes(12),
		Ciphertext: dearpost.RandomBytes(size),
	}
}

func wantFull(t *testing.T, err error) *client.APIError {
	t.Helper()
	var e *client.APIError
	if !errors.As(err, &e) || e.Status != http.StatusServiceUnavailable || e.Code != dearpost.ErrCodeCacheFull {
		t.Fatalf("want 503 cache-full, got %v", err)
	}
	// From 10 seconds for a busy office to a little over 7 days for a
	// share whose letters were all accepted just now.
	if e.RetryAfter < 10*time.Second || e.RetryAfter > dearpost.EnvelopeTTL+time.Hour+maxSpread+time.Second {
		t.Fatalf("Retry-After %v out of range", e.RetryAfter)
	}
	return e
}

// drainInbox reads every page of the inbox, acknowledging each.
func drainInbox(t *testing.T, c *client.Client) []dearpost.InboxItem {
	t.Helper()
	ctx := context.Background()
	var all []dearpost.InboxItem
	for {
		items, more, err := c.InboxPage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) > 0 {
			if err := c.Ack(ctx, items...); err != nil {
				t.Fatal(err)
			}
		}
		all = append(all, items...)
		if !more {
			return all
		}
	}
}

// One sender may fill only its share of the recipient's cache; the others
// continue, and the sender is told when to come back: when its letters'
// 7 days have passed, picked up or not.
func TestSenderShareBackpressure(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	w.exact()
	ctx := context.Background()
	alice := w.user("alice@a.test")
	carol := w.user("carol@b.test")
	bob := w.user("bob@b.test")
	// The share is 1/20 of the cache, but never less than one envelope of
	// the largest size: 33 MiB here, four envelopes of 8 MiB. (The domain
	// share of a.test is as large, so alice hits her own share first.)
	for range 4 {
		if err := alice.Post(ctx, fakeEnvelope("bob@b.test", 8<<20)); err != nil {
			t.Fatal(err)
		}
	}
	refused := wantFull(t, alice.Post(ctx, fakeEnvelope("bob@b.test", 8<<20)))
	if refused.RetryAfter < dearpost.EnvelopeTTL {
		t.Fatalf("Retry-After %v, want the end of the letters' 7 days", refused.RetryAfter)
	}
	if err := carol.Post(ctx, fakeEnvelope("bob@b.test", 8<<20)); err != nil {
		t.Fatalf("another sender was refused: %v", err)
	}
	// Bob picks up: alice's share still counts her letters, and she is
	// told exactly the same.
	if got := drainInbox(t, bob); len(got) != 5 {
		t.Fatalf("bob got %d", len(got))
	}
	if again := wantFull(t, alice.Post(ctx, fakeEnvelope("bob@b.test", 8<<20))); *again != *refused {
		t.Fatalf("after bob picked up: %+v, before: %+v", again, refused)
	}
	w.clk.Advance(refused.RetryAfter)
	if err := alice.Post(ctx, fakeEnvelope("bob@b.test", 8<<20)); err != nil {
		t.Fatal(err)
	}
}

// One other post office may fill only its domain's share.
func TestDomainShareBackpressure(t *testing.T) {
	w := newWorldCfg(t, func(c *Config) { c.DomainShare = 0.6 }, "a.test", "b.test", "c.test")
	ctx := context.Background()
	s1 := w.user("one@b.test")
	s2 := w.user("two@b.test")
	far := w.user("far@a.test")
	w.user("bob@c.test")
	for range 4 {
		if err := s1.Post(ctx, fakeEnvelope("bob@c.test", 8<<20)); err != nil {
			t.Fatal(err)
		}
	}
	// two@b.test has sent nothing, but its domain has used its share.
	wantFull(t, s2.Post(ctx, fakeEnvelope("bob@c.test", 8<<20)))
	if err := far.Post(ctx, fakeEnvelope("bob@c.test", 8<<20)); err != nil {
		t.Fatalf("a sender from another domain was refused: %v", err)
	}
}

func TestLargeEnvelopeRoundTrip(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@b.test")
	env := fakeEnvelope("bob@b.test", 30<<20)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	got := drainInbox(t, bob)
	if len(got) != 1 || got[0].Envelope == nil || !bytes.Equal(got[0].Envelope.Ciphertext, env.Ciphertext) {
		t.Fatal("large envelope changed on the way")
	}
	if n, _ := w.offices["b.test"].store.CacheUsed(ctx); n != 0 {
		t.Fatalf("%d bytes left after pickup", n)
	}
}

// Many unpicked letters expire in bounded batches; every sender gets its
// return, and the recipient's inbox is paged.
func TestManyReturnsAndPaging(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	carol := w.user("carol@b.test")
	bob := w.user("bob@b.test")
	// Bob writes first, so that alice's letters are replies, which no
	// budget of first letters from her post office limits (PROTOCOL.md,
	// section 13.2).
	if _, err := bob.Send(ctx, "alice@a.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters, items := inboxLetters(t, alice)
	held := heldFrom(alice, letters, items, "bob@b.test")
	if err := alice.Ack(ctx, items...); err != nil {
		t.Fatal(err)
	}
	const n = 280
	for i := range n {
		from, acc := alice, held
		if i%4 == 0 {
			from, acc = carol, nil // local sender: return without federation
		}
		if err := from.Post(ctx, fakeEnvelope("bob@b.test", 2000), acc...); err != nil {
			t.Fatal(err)
		}
	}
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	w.offices["b.test"].Sweep(ctx)
	if used, _ := w.offices["b.test"].store.CacheUsed(ctx); used > int64(n/4)*4096 {
		t.Fatalf("expired envelopes still cached: %d bytes", used)
	}
	// Queued federation returns go out in bounded rounds.
	for range 3 {
		w.offices["b.test"].Sweep(ctx)
	}
	returns := drainInbox(t, alice)
	if len(returns) != n-n/4 {
		t.Fatalf("alice got %d returns, want %d", len(returns), n-n/4)
	}
	for _, r := range returns {
		if r.Kind != dearpost.ItemReturn || r.Return.Reason != dearpost.ReturnExpired {
			t.Fatalf("unexpected item %+v", r)
		}
	}
	if got := drainInbox(t, carol); len(got) != n/4 {
		t.Fatalf("carol got %d returns, want %d", len(got), n/4)
	}
}

// A restart keeps cached letters; after a lost cache the senders get
// returns that tell them to send again.
func TestRestartAndLostCache(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@b.test")
	if _, err := alice.Send(ctx, "bob@b.test", "Kept across a restart.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	w.restart("b.test", nil)
	if l := openAll(t, bob); len(l) != 1 || l[0].Letter.Body != "Kept across a restart." {
		t.Fatalf("after restart bob got %+v", l)
	}

	env, err := alice.Send(ctx, "bob@b.test", "This one the disk loses.", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b := w.offices["b.test"]
	w.restart("b.test", func(c *Config) {
		os.Remove(filepath.Join(c.DataDir, "cache.area"))
	})
	if items, _ := bob.Inbox(ctx); len(items) != 0 {
		t.Fatalf("bob sees %d items from a lost cache", len(items))
	}
	b.Sweep(ctx) // sends the return to a.test
	w.offices["b.test"].Sweep(ctx)
	got := drainInbox(t, alice)
	if len(got) != 1 || got[0].Return == nil || got[0].Return.Reason != dearpost.ReturnLost || !bytes.Equal(got[0].Return.EnvelopeID, env.EnvelopeID) {
		t.Fatalf("alice got %+v", got)
	}
}

func TestShutdownEndsStreams(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bob := w.user("bob@a.test")
	st, err := bob.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	o := w.offices["a.test"]
	for !o.hub.connected("bob@a.test") {
		time.Sleep(10 * time.Millisecond)
	}
	done := make(chan error, 1)
	go func() {
		for {
			if _, err := st.Next(ctx); err != nil {
				done <- err
				return
			}
		}
	}()
	if err := o.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if websocket.CloseStatus(err) != websocket.StatusGoingAway {
			t.Fatalf("stream ended with %v, want going away", err)
		}
	case <-ctx.Done():
		t.Fatal("stream still open after shutdown")
	}
	if _, err := bob.OpenStream(ctx); err == nil {
		t.Fatal("a new stream was accepted while draining")
	}
	resp, err := http.Get(o.base + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("readyz while draining: %d", resp.StatusCode)
	}
}

func TestHealthAndMetrics(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	o := w.offices["a.test"]
	for _, path := range []string{"/healthz", "/readyz"} {
		resp, err := http.Get(o.base + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, resp.StatusCode)
		}
	}
	env := fakeEnvelope("bob@a.test", 5000)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	drainInbox(t, bob)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	charge := store.ChargeOf(int64(len(dearpost.MustMarshal(env))))
	srv := httptest.NewServer(o.MetricsHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	text := string(body)
	for _, want := range []string{
		`dearpost_envelopes_received_total 1`,
		`dearpost_items_acked_total 1`,
		`dearpost_cache_capacity_bytes 67104768`,
		`dearpost_cache_used_bytes 0`,
		fmt.Sprintf(`dearpost_cache_charged_bytes %d`, charge),
		fmt.Sprintf(`dearpost_cache_held_bytes %d`, charge),
		`dearpost_envelopes_repeated_total 1`,
		`dearpost_cache_repeat_tags{class="local"} 1`,
		`dearpost_cache_repeat_tags{class="remote"} 0`,
		`dearpost_memory_in_use_bytes{pool="pickups"} 0`,
		`dearpost_cache_repeat_tags_evicted_total 0`,
		`dearpost_cache_refused_total{limit="physical"} 0`,
		`dearpost_cache_refused_total{limit="remote"} 0`,
		`dearpost_http_requests_total{route="POST /v0/envelopes",status="2xx"} 2`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	for _, leak := range []string{"@", "127.0.0.1", "a.test"} {
		if strings.Contains(text, leak) {
			t.Errorf("metrics contain %q", leak)
		}
	}
}

func TestMemoryBudgetAsksToRetry(t *testing.T) {
	old := memWait
	memWait = 100 * time.Millisecond
	defer func() { memWait = old }()
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@a.test")
	o := w.offices["a.test"]
	if err := o.sendMem.acquire(ctx, o.sendMem.total, time.Second); err != nil {
		t.Fatal(err)
	}
	e := wantFull(t, alice.Post(ctx, fakeEnvelope("bob@a.test", 5000)))
	if e.RetryAfter > time.Minute {
		t.Fatalf("Retry-After %v for a busy office", e.RetryAfter)
	}
	o.sendMem.release(o.sendMem.total)
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 5000)); err != nil {
		t.Fatal(err)
	}
}

func TestConfigValidation(t *testing.T) {
	good := Config{Domains: []string{"a.test"}, APIBase: "https://post.a.test", DataDir: t.TempDir()}
	if err := good.Validate(); err != nil {
		t.Fatalf("good config: %v", err)
	}
	for name, c := range map[string]Config{
		"no domains":   {APIBase: "https://x.test", DataDir: "/x"},
		"bad domain":   {Domains: []string{"not a domain"}, APIBase: "https://x.test", DataDir: "/x"},
		"api path":     {Domains: []string{"a.test"}, APIBase: "https://x.test/api", DataDir: "/x"},
		"api host":     {Domains: []string{"a.test"}, APIBase: "https://b\u00fccher.test", DataDir: "/x"},
		"other api":    {Domains: []string{"a.test"}, APIBase: "https://x.test", OtherAPIs: []string{"old.x.test"}, DataDir: "/x"},
		"tiny cache":   {Domains: []string{"a.test"}, APIBase: "https://x.test", DataDir: "/x", CacheBytes: 1 << 20},
		"share":        {Domains: []string{"a.test"}, APIBase: "https://x.test", DataDir: "/x", SenderShare: 2},
		"memory":       {Domains: []string{"a.test"}, APIBase: "https://x.test", DataDir: "/x", MemoryBytes: 1 << 20},
		"registration": {Domains: []string{"a.test"}, APIBase: "https://x.test", DataDir: "/x", Registration: "maybe"},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDataDirIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Domains: []string{"a.test"}, APIBase: "https://post.a.test", DataDir: dir, CacheBytes: 64 << 20,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	o, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	for _, p := range []string{dir, filepath.Join(dir, "domain.key"), filepath.Join(dir, "postoffice.db"), filepath.Join(dir, "cache.area")} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %v", p, fi.Mode().Perm())
		}
	}
	// A second office on the same data directory is refused.
	if o2, err := New(cfg); err == nil {
		o2.Close()
		t.Fatal("two offices opened one data directory")
	}
}

// connected reports whether any device of the address has a stream open.
func (h *hub) connected(address string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.conns[address]) > 0
}
