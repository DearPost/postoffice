package office

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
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
	base string
	srv  *httptest.Server
	// handler is the running office's handler, shared by the endpoints of
	// one office.
	handler *atomic.Pointer[http.Handler]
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

	tapMu sync.Mutex
	tap   func(domain string, r *http.Request, body []byte) // sees every request an office gets
}

// setTap makes f see every request the offices get, with its body.
func (w *world) setTap(f func(domain string, r *http.Request, body []byte)) {
	w.tapMu.Lock()
	defer w.tapMu.Unlock()
	w.tap = f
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
//
// A cacheBytes below the smallest cache area stands for a small cache: the
// area is smallCacheArea, and the shares are those of a cache of
// cacheBytes. A letter share is never below one envelope of the largest
// size (shareFloor), so senders fill theirs with fillShare; old email
// takes the domain share of cacheBytes.
func newWorld(t *testing.T, cacheBytes int64, domains ...string) *world {
	return newWorldCfg(t, func(c *Config) { smallCache(c, cacheBytes) }, domains...)
}

// smallCacheArea holds the full shares of two senders and some room.
const smallCacheArea = 128 << 20

// smallCache sizes c's cache as newWorld does.
func smallCache(c *Config, cacheBytes int64) {
	c.CacheBytes = cacheBytes
	if cacheBytes < store.MinAreaBytes {
		scale := float64(cacheBytes) / smallCacheArea
		c.CacheBytes = smallCacheArea
		c.SenderShare = DefaultSenderShare * scale
		c.DomainShare = DefaultDomainShare * scale
	}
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
	offices := make([][][]string, len(domains))
	for i, d := range domains {
		offices[i] = [][]string{{d}}
	}
	return newWorldOffices(t, adjust, offices...)
}

// newWorldGroups starts one office per group of domains, serving all of
// them at one endpoint.
func newWorldGroups(t *testing.T, cacheBytes int64, groups ...[]string) *world {
	t.Helper()
	offices := make([][][]string, len(groups))
	for i, g := range groups {
		offices[i] = [][]string{g}
	}
	return newWorldEndpoints(t, cacheBytes, offices...)
}

// newWorldEndpoints starts one office per entry: it serves all the
// domains of the entry, and those of one inner list at one endpoint of
// their own, as an office that serves domains from several hosts. The
// tap is called with the first domain of the office.
func newWorldEndpoints(t *testing.T, cacheBytes int64, offices ...[][]string) *world {
	t.Helper()
	return newWorldOffices(t, func(_ *world, c *Config) { c.CacheBytes = cacheBytes }, offices...)
}

// newWorldOffices starts the offices of newWorldEndpoints, adjusting each
// one's config.
func newWorldOffices(t *testing.T, adjust func(*world, *Config), offices ...[][]string) *world {
	t.Helper()
	w := &world{t: t, clk: &clock{t: time.Now()}, offices: map[string]*testOffice{}}
	w.clk.moved = w.closeDueEpochs
	peers := map[string]string{}
	type endpoint struct {
		to      *testOffice
		domains []string
	}
	eps := make([][]endpoint, len(offices))
	for i, endpoints := range offices {
		handler := new(atomic.Pointer[http.Handler])
		var first string
		for _, ds := range endpoints {
			if first == "" {
				first = ds[0]
			}
			to := &testOffice{handler: handler}
			from := first
			to.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				w.tapMu.Lock()
				tap := w.tap
				w.tapMu.Unlock()
				if tap != nil {
					body, _ := io.ReadAll(r.Body)
					r.Body = io.NopCloser(bytes.NewReader(body))
					tap(from, r, body)
				}
				(*handler.Load()).ServeHTTP(rw, r)
			}))
			to.base = "http://" + to.srv.Listener.Addr().String()
			for _, d := range ds {
				peers[d] = to.base
			}
			eps[i] = append(eps[i], endpoint{to, ds})
		}
	}
	w.peers = peers
	for i, endpoints := range offices {
		var domains []string
		for _, ds := range endpoints {
			domains = append(domains, ds...)
		}
		conf := Config{
			Domains:      domains,
			APIBase:      peers[domains[0]],
			DataDir:      t.TempDir(),
			CacheBytes:   64 << 20,
			Registration: RegistrationOpen,
			Peers:        peers,
			Now:          w.clk.Now,
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			OldMail:      OldMailConfig{Domains: domains},
			noFullFsync:  true,
			answerStep:   -1,
		}
		for _, ds := range endpoints[1:] {
			conf.OtherAPIs = append(conf.OtherAPIs, peers[ds[0]])
		}
		if adjust != nil {
			adjust(w, &conf)
		}
		first := eps[i][0].to
		first.conf = conf
		w.start(first)
		for _, ep := range eps[i] {
			ep.to.Office, ep.to.conf = first.Office, conf
			for _, d := range ep.domains {
				// Every domain of an endpoint gets its own entry, so a
				// restart can update them all.
				to := *ep.to
				w.offices[d] = &to
			}
			ep.to.srv.Start()
		}
		t.Cleanup(func() {
			for _, ep := range eps[i] {
				ep.to.srv.CloseClientConnections()
				ep.to.srv.Close()
			}
			w.offices[domains[0]].Office.Close()
		})
	}
	return w
}

// start opens the office of to from its config and routes its servers to
// it.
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
// the same data directory and addresses: what it held in memory is gone,
// what it stored is not.
func (w *world) restart(domain string, adjust func(*Config)) {
	w.t.Helper()
	to := w.offices[domain]
	old := to.Office
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := old.Shutdown(ctx); err != nil {
		w.t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		w.t.Fatal(err)
	}
	if adjust != nil {
		adjust(&to.conf)
	}
	w.start(to)
	for _, other := range w.offices {
		if other.Office == old {
			other.Office, other.conf = to.Office, to.conf
		}
	}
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
	// Picked up and acknowledged: nothing of the letter left on the
	// server, only its size charged to its sender until it expires.
	if stored := storedBytes(t, w.offices["b.test"]); stored != 0 {
		t.Fatalf("cache still holds %d bytes of letters", stored)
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
	if _, err := alice.Lookup(ctx, "absent@b.test"); !client.IsCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("remote unknown address: %v", err)
	}
	if _, err := alice.Lookup(ctx, "absent@a.test"); !client.IsCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("local unknown address: %v", err)
	}
	if _, err := alice.Lookup(ctx, "someone@no-office.invalid"); !client.IsCode(err, dearpost.ErrCodeNoPostOffice) {
		t.Fatalf("domain without office: %v", err)
	}
	w.offices["b.test"].srv.Close()
	w.offices["a.test"].resolver.Forget("b.test")
	// Her client knows that b.test has a post office: whatever a.test says
	// now, the address is never ordinary email (section 5.2).
	if _, err := alice.Lookup(ctx, "bob@b.test"); !retriable(err) {
		t.Fatalf("office down: %v", err)
	}
}

// A connected device gets a letter from the cache at once: it is stored
// like any other, reaches the stream at once, and leaves the cache with
// the acknowledgement, while its size stays charged to its sender until it
// expires (section 13.4).
func TestConnectedDeviceGetsLetterAtOnce(t *testing.T) {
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
	if n := sharesHeld(t, w.offices["b.test"]); n == 0 {
		t.Fatal("the letter taken is no longer charged to its sender")
	}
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
		n := storedBytes(t, w.offices["a.test"])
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

// The longest way of a return: the sender's post office cannot be reached
// for almost a week after the envelope expired, and the sender's only
// device is away for a month after that. The return still comes.
func TestReturnWaitsForTheSender(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	env, err := alice.Send(ctx, "bob@b.test", "Are you there?", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sent := w.clk.Now()
	a, b := w.offices["a.test"], w.offices["b.test"]
	answers := a.srv.Config.Handler
	a.srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusBadGateway) })
	for w.clk.Now().Sub(sent) < dearpost.EnvelopeTTL+dearpost.ReturnTTL-12*time.Hour {
		w.clk.Advance(time.Hour)
		b.Sweep(ctx)
	}
	a.srv.Config.Handler = answers
	w.clk.Advance(8 * time.Hour)
	b.Sweep(ctx)
	if d := w.clk.Now().Sub(sent); d > dearpost.SentCopyKeep {
		t.Fatalf("the return comes %v after the letter", d)
	}
	w.clk.Advance(dearpost.ReturnNoticeTTL - time.Hour)
	a.Sweep(ctx)
	items, err := alice.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Return == nil || !bytes.Equal(items[0].Return.EnvelopeID, env.EnvelopeID) {
		t.Fatalf("alice got %+v", items)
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
	for _, name := range []string{"postmaster@a.test", "dear-p0st@a.test", "Admin@a.test", "dearpost.fan@a.test"} {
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
	carol.UploadPrekeys(ctx, historyReserve, false) // more than strangers may never take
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

// sharesHeld is what the cache of an office charges now to all parties
// together: every item accepted counts until it expires, whatever became
// of it (section 13.4).
func sharesHeld(t *testing.T, o *testOffice) int64 {
	t.Helper()
	var n int64
	if err := side(t, o).QueryRow(`SELECT COALESCE(SUM(bytes), 0) FROM cache_charges WHERE until > ?`, o.cfg.Now().Unix()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func asAPIError(err error, out **client.APIError) bool {
	e, ok := err.(*client.APIError)
	if ok {
		*out = e
	}
	return ok
}

// do sends a small signed request to the post office of domain, as
// another post office does, and returns its answer.
func (f *fedClient) do(ctx context.Context, domain, method, path, signer string, body []byte) (*http.Response, []byte, error) {
	ans, err := f.call(ctx, domain, outbound{method: method, path: path, signer: signer, small: body, limit: 1 << 20})
	if err != nil {
		return nil, nil, err
	}
	defer ans.release()
	resp := &http.Response{StatusCode: ans.status, Header: http.Header{}}
	if ans.retryAfter > 0 {
		resp.Header.Set("Retry-After", strconv.Itoa(int(ans.retryAfter/time.Second)))
	}
	return resp, bytes.Clone(ans.data), nil
}

// sumOf is the SHA-256 of an envelope's encoding, as a delivery names it.
func sumOf(env dearpost.Envelope) []byte {
	sum := sha256.Sum256(dearpost.MustMarshal(env))
	return sum[:]
}
