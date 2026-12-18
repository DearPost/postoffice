package office

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
	// moved runs after the clock is moved, outside the lock: the test
	// world closes the epochs of key transparency logs that are due, as
	// the offices' background loops would within seconds.
	moved func()
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	moved := c.moved
	c.mu.Unlock()
	if moved != nil {
		moved()
	}
}

func (c *clock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	moved := c.moved
	c.mu.Unlock()
	if moved != nil {
		moved()
	}
}

// closeDueEpochs closes the epoch of every office's log whose end has
// passed, as Run does in the background.
func (w *world) closeDueEpochs() {
	ctx := context.Background()
	for _, to := range w.offices {
		if to.Office == nil {
			continue
		}
		if due, err := to.kt.due(ctx); err == nil && due {
			if err := to.kt.closeEpoch(ctx); err != nil && !errors.Is(err, errKTHeld) {
				w.t.Errorf("close epoch of %s: %v", to.conf.Domains[0], err)
			}
		}
	}
}

type testOffice struct {
	*Office
	base    string
	srv     *httptest.Server
	handler atomic.Pointer[http.Handler]
	// conf is the config the office starts from; the running office's
	// own is Office.cfg.
	conf Config
}

type world struct {
	t        *testing.T
	clk      *clock
	offices  map[string]*testOffice
	peers    map[string]string
	noSpread bool // see exact
}

// exact makes the offices answer a full cache without the random spread
// of Retry-After, also after a restart, so tests compare answers exactly.
func (w *world) exact() {
	w.noSpread = true
	for _, to := range w.offices {
		to.spread = noSpread
	}
}

func noSpread(time.Duration) time.Duration { return 0 }

// newWorld starts one office per domain, all on loopback, each knowing
// where the others are.
func newWorld(t *testing.T, cacheBytes int64, domains ...string) *world {
	return newWorldCfg(t, func(c *Config) { c.CacheBytes = cacheBytes }, domains...)
}

// newWorldCfg is newWorld with a hook to adjust each office's config.
func newWorldCfg(t *testing.T, adjust func(*Config), domains ...string) *world {
	return newWorldMod(t, func(_ *world, c *Config) {
		if adjust != nil {
			adjust(c)
		}
	}, domains...)
}

// newWorldWith is newWorld with a hook that adjusts each office's config
// and may use the world (its peers, for hosted domains).
func newWorldWith(t *testing.T, cacheBytes int64, mod func(w *world, c *Config), domains ...string) *world {
	return newWorldMod(t, func(w *world, c *Config) {
		c.CacheBytes = cacheBytes
		if mod != nil {
			mod(w, c)
		}
	}, domains...)
}

func newWorldMod(t *testing.T, adjust func(*world, *Config), domains ...string) *world {
	t.Helper()
	w := &world{t: t, clk: &clock{t: time.Now()}, offices: map[string]*testOffice{}}
	w.clk.moved = w.closeDueEpochs
	peers := map[string]string{}
	for _, d := range domains {
		to := &testOffice{}
		to.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			(*to.handler.Load()).ServeHTTP(rw, r)
		}))
		to.base = "http://" + to.srv.Listener.Addr().String()
		peers[d] = to.base
		w.offices[d] = to
	}
	w.peers = peers
	for _, d := range domains {
		to := w.offices[d]
		to.conf = Config{
			Domains:      []string{d},
			APIBase:      peers[d],
			DataDir:      t.TempDir(),
			CacheBytes:   64 << 20,
			Registration: RegistrationOpen,
			Peers:        peers,
			Now:          w.clk.Now,
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			noFullFsync:  true,
			answerStep:   -1,
		}
		if adjust != nil {
			adjust(w, &to.conf)
		}
		w.start(to)
		to.srv.Start()
		t.Cleanup(func() {
			to.srv.CloseClientConnections()
			to.srv.Close()
			to.Office.Close()
		})
	}
	return w
}

// start opens the office of to from its config and routes its server to it.
func (w *world) start(to *testOffice) {
	w.t.Helper()
	o, err := New(to.conf)
	if err != nil {
		w.t.Fatal(err)
	}
	// Every test registers and sends from the same loopback IP and address.
	o.registerLimit = newNetLimiter(1e6, 1000, 1e6, 1000, 1e6)
	o.challengeLimit = newNarrowLimiter(1e6, 1000, 1e6)
	o.rebindLimit = newNetLimiter(1e6, 1000, 1e6, 1000, 1e6)
	o.sendLimit = newLimiter(1e6, 10000)
	if w.noSpread {
		o.spread = noSpread
	}
	to.Office = o
	w.t.Cleanup(trackOffice(to.conf.Domains[0], o))
	h := o.Handler()
	to.handler.Store(&h)
}

// restart stops an office the way an operator does and starts it again on
// the same data directory and address.
func (w *world) restart(domain string, adjust func(*Config)) {
	w.t.Helper()
	to := w.offices[domain]
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := to.Office.Shutdown(ctx); err != nil {
		w.t.Fatal(err)
	}
	if err := to.Office.Close(); err != nil {
		w.t.Fatal(err)
	}
	if adjust != nil {
		adjust(&to.conf)
	}
	w.start(to)
}

func (w *world) user(address string) *client.Client {
	w.t.Helper()
	_, domain := dearpost.SplitAddress(address)
	d, err := dearpost.NewDevice(address, nil, w.clk.Now())
	if err != nil {
		w.t.Fatal(err)
	}
	c := client.New(w.offices[domain].base, d)
	c.Now = w.clk.Now
	if _, err := c.Register(context.Background(), 10); err != nil {
		w.t.Fatalf("register %s: %v", address, err)
	}
	return c
}

func openAll(t *testing.T, c *client.Client) []dearpost.SignedLetter {
	t.Helper()
	ctx := context.Background()
	items, err := c.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []dearpost.SignedLetter
	for _, it := range items {
		if it.Envelope == nil {
			continue
		}
		sl, err := c.Device.Open(*it.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, sl)
	}
	if len(items) > 0 {
		if err := c.Ack(ctx, items...); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestFederatedLetter(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@b.test")

	rec, err := alice.Lookup(ctx, "bob@b.test")
	if err != nil {
		t.Fatal(err)
	}
	if !rec.IdentityKey.Equal(bob.Device.Identity.Public()) {
		t.Fatal("wrong identity for bob")
	}
	if _, err := alice.Send(ctx, "bob@b.test", "Dear Bob, hello from A.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters := openAll(t, bob)
	if len(letters) != 1 || letters[0].Letter.Body != "Dear Bob, hello from A." || letters[0].Letter.From != "alice@a.test" {
		t.Fatalf("bob got %+v", letters)
	}
	if !letters[0].SenderCert.IdentityKey.Equal(alice.Device.Identity.Public()) {
		t.Fatal("sender identity mismatch")
	}
	// Picked up and acknowledged: nothing left on the server.
	if n, _ := w.offices["b.test"].store.CacheUsed(ctx); n != 0 {
		t.Fatalf("cache still holds %d bytes", n)
	}
	// And back.
	if _, err := bob.Send(ctx, "alice@a.test", "Dear Alice, got it.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if l := openAll(t, alice); len(l) != 1 || l[0].Letter.Body != "Dear Alice, got it." {
		t.Fatalf("alice got %+v", l)
	}
}

func TestLookupAnswers(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	if _, err := alice.Lookup(ctx, "nobody@b.test"); !client.IsCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("remote unknown address: %v", err)
	}
	if _, err := alice.Lookup(ctx, "nobody@a.test"); !client.IsCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("local unknown address: %v", err)
	}
	if _, err := alice.Lookup(ctx, "someone@no-office.invalid"); !client.IsCode(err, dearpost.ErrCodeNoPostOffice) {
		t.Fatalf("domain without office: %v", err)
	}
	w.offices["b.test"].srv.Close()
	w.offices["a.test"].resolver.Forget("b.test")
	if _, err := alice.Lookup(ctx, "bob@b.test"); !client.IsCode(err, dearpost.ErrCodeOfficeDown) && !client.IsCode(err, dearpost.ErrCodeNoPostOffice) {
		t.Fatalf("office down: %v", err)
	}
}

// A letter for a connected device is stored like any other, reaches the
// stream at once, and leaves the cache with the acknowledgement.
func TestStreamGetsLetterAtOnce(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	alice := w.user("alice@a.test")
	bob := w.user("bob@b.test")

	st, err := bob.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for !w.offices["b.test"].hub.connected("bob@b.test") {
		time.Sleep(10 * time.Millisecond)
	}
	got := make(chan dearpost.SignedLetter, 1)
	go func() {
		for {
			m, err := st.Next(ctx)
			if err != nil {
				return
			}
			if m.T != dearpost.StreamItem || m.Item.Envelope == nil {
				continue
			}
			sl, err := bob.Device.Open(*m.Item.Envelope)
			if err != nil {
				t.Error(err)
				return
			}
			st.Ack(ctx, *m.Item)
			got <- sl
		}
	}()
	if _, err := alice.Send(ctx, "bob@b.test", "Straight to you.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	select {
	case sl := <-got:
		if sl.Letter.Body != "Straight to you." {
			t.Fatalf("got %q", sl.Letter.Body)
		}
	case <-ctx.Done():
		t.Fatal("no letter on the stream")
	}
	eventually(t, "cache empty after the ack", func() bool {
		n, _ := w.offices["b.test"].store.CacheUsed(context.Background())
		return n == 0
	})
}

func TestStreamDeliversStored(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	alice := w.user("alice@a.test")
	carol := w.user("carol@a.test")
	if _, err := alice.Send(ctx, "carol@a.test", "Waiting for you.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := carol.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for {
		m, err := st.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if m.T == dearpost.StreamItem {
			if _, err := carol.Device.Open(*m.Item.Envelope); err != nil {
				t.Fatal(err)
			}
			if err := st.Ack(ctx, *m.Item); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, _ := w.offices["a.test"].store.CacheUsed(ctx)
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("envelope not deleted after ack, %d bytes", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestReturnAfterSevenDays(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	env, err := alice.Send(ctx, "bob@b.test", "Are you there?", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	w.offices["b.test"].Sweep(ctx)
	if n, _ := w.offices["b.test"].store.CacheUsed(ctx); n != 0 {
		t.Fatalf("expired envelope still cached: %d bytes", n)
	}
	items, err := alice.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Kind != dearpost.ItemReturn || string(items[0].Return.EnvelopeID) != string(env.EnvelopeID) {
		t.Fatalf("alice expected one return, got %+v", items)
	}
	if items[0].Return.Reason != dearpost.ReturnExpired {
		t.Fatalf("reason %q", items[0].Return.Reason)
	}
}

func TestPickedUpMeansNoReturn(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	carol := w.user("carol@a.test")
	if _, err := alice.Send(ctx, "carol@a.test", "Hi", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	openAll(t, carol)
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	w.offices["a.test"].Sweep(ctx)
	if items, _ := alice.Inbox(ctx); len(items) != 0 {
		t.Fatalf("unexpected items for alice: %+v", items)
	}
}

func TestBlockDiscardsSilently(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@b.test")
	if err := bob.Block(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send(ctx, "bob@b.test", "Let me in", client.SendOptions{}); err != nil {
		t.Fatalf("blocked send must look accepted: %v", err)
	}
	if items, _ := bob.Inbox(ctx); len(items) != 0 {
		t.Fatalf("blocked letter delivered: %d items", len(items))
	}
}

func TestNames(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	for _, name := range []string{"postmaster@a.test", "dear-p0st@a.test", "Admin@a.test", "writeme.fan@a.test"} {
		addr, _ := dearpost.NormalizeAddress(name)
		d, _ := dearpost.NewDevice(addr, nil, w.clk.Now())
		c := client.New(w.offices["a.test"].base, d)
		c.Now = w.clk.Now
		if _, err := c.Register(ctx, 1); !client.IsCode(err, dearpost.ErrCodeNameReserved) {
			t.Errorf("%s: want name-reserved, got %v", name, err)
		}
	}
	w.user("anna@a.test")
	d, _ := dearpost.NewDevice("anna@a.test", nil, w.clk.Now())
	c := client.New(w.offices["a.test"].base, d)
	c.Now = w.clk.Now
	if _, err := c.Register(ctx, 1); !client.IsCode(err, dearpost.ErrCodeNameTaken) {
		t.Fatalf("second anna: %v", err)
	}
}

func TestAddDevice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@b.test")

	// A new Mac of Bob, with the identity key from the keychain.
	mac, _ := dearpost.NewDevice("bob@b.test", bob.Device.Identity, w.clk.Now())
	macClient := client.New(w.offices["b.test"].base, mac)
	macClient.Now = w.clk.Now

	// Unconfirmed and active at once: refused.
	rec, _ := dearpost.NewRecord(bob.Device.Identity, "bob@b.test", 2, []dearpost.DeviceCertificate{bob.Device.Cert, mac.Cert}, nil)
	if err := macClient.UpdateRecord(ctx, rec); !client.IsCode(err, dearpost.ErrCodeForbidden) {
		t.Fatalf("unconfirmed active device: %v", err)
	}
	// Confirmed with one tap on the phone: the phone uploads the record.
	if err := bob.UpdateRecord(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := macClient.UploadPrekeys(ctx, 5, true); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send(ctx, "bob@b.test", "To both of your devices.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if l := openAll(t, bob); len(l) != 1 {
		t.Fatalf("phone got %d", len(l))
	}
	if l := openAll(t, macClient); len(l) != 1 || l[0].Letter.Body != "To both of your devices." {
		t.Fatalf("mac got %+v", l)
	}

	// Revoke the Mac: it can no longer authenticate.
	rec3, _ := dearpost.NewRecord(bob.Device.Identity, "bob@b.test", 3, []dearpost.DeviceCertificate{bob.Device.Cert, mac.Cert}, [][]byte{mac.ID})
	if err := bob.UpdateRecord(ctx, rec3); err != nil {
		t.Fatal(err)
	}
	if _, err := macClient.Inbox(ctx); !client.IsCode(err, dearpost.ErrCodeUnauthorized) {
		t.Fatalf("revoked device still works: %v", err)
	}

	// A device adding itself without confirmation waits 24 hours.
	tablet, _ := dearpost.NewDevice("bob@b.test", bob.Device.Identity, w.clk.Now().Add(24*time.Hour))
	tc := client.New(w.offices["b.test"].base, tablet)
	tc.Now = w.clk.Now
	rec4, _ := dearpost.NewRecord(bob.Device.Identity, "bob@b.test", 4, []dearpost.DeviceCertificate{bob.Device.Cert, mac.Cert, tablet.Cert}, [][]byte{mac.ID})
	if err := tc.UpdateRecord(ctx, rec4); err != nil {
		t.Fatalf("self-added device with 24h hold: %v", err)
	}
	r, _ := alice.Lookup(ctx, "bob@b.test")
	if len(r.ActiveDevices(w.clk.Now())) != 1 {
		t.Fatal("tablet must not be active yet")
	}
}

func TestForwardSecrecyOnServer(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	carol := w.user("carol@a.test")
	// Each claim consumes a one-time prekey on the server.
	before, _ := w.offices["a.test"].store.OneTimeCount(ctx, carol.Device.ID)
	if _, err := alice.Claim(ctx, "carol@a.test"); err != nil {
		t.Fatal(err)
	}
	after, _ := w.offices["a.test"].store.OneTimeCount(ctx, carol.Device.ID)
	if after != before-1 {
		t.Fatalf("one-time prekeys %d -> %d", before, after)
	}
}
