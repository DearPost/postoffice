package office

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// The device checks the promise of its own upload, a lookup of its own
// address, after the operator rebound the address: the rebind is still an
// alarm in the next history check (section 16.8).
func TestKTOwnPromiseKeepsRebind(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	known := map[string]bool{string(alice.Device.ID): true}
	owner := kt.Owner{KnownDevice: func(id []byte) bool { return known[string(id)] }}
	if ev, err := alice.Monitor(ctx, owner); err != nil || len(ev) != 0 {
		t.Fatalf("first check: %v %+v", err, ev)
	}
	w.epoch("a.test")
	laptop := addDevice(t, alice, w.clk.Now())
	known[string(laptop.ID)] = true
	raw, _, _ := w.offices["a.test"].store.Record(ctx, "alice@a.test")
	var cur dearpost.AddressRecord
	if err := dearpost.Unmarshal(raw, &cur); err != nil {
		t.Fatal(err)
	}
	evil, _ := dearpost.NewDevice("alice@a.test", nil, w.clk.Now())
	forged, _ := dearpost.NewRecord(evil.Identity, cur.Address, cur.Version+1, []dearpost.DeviceCertificate{evil.Cert}, nil)
	if err := w.offices["a.test"].store.UpdateRecord(ctx, forged.Address, cur.Version, forged.Version, dearpost.MustMarshal(forged), nil, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	w.epoch("a.test")
	w.epoch("a.test")
	w.clk.Advance(kt.PromiseCheckDelay)
	_ = alice.CheckPromises(ctx, 10) // locked out of its own address: 401
	ev, err := alice.Monitor(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range ev {
		if e.Kind == kt.AlarmIdentityChanged {
			found = true
			w.verifyEvidence(*e.Evidence)
		}
		if bytes.Equal(e.DeviceID, laptop.ID) {
			t.Fatalf("own upload reported back: %+v", ev)
		}
	}
	if !found {
		t.Fatalf("rebind not reported: %+v", ev)
	}
}

// A sibling's change is reported even when this device read its own record
// after it, as every device does to build its next version.
func TestKTOwnLookupKeepsSiblingChange(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	phone := w.userAt("a.test", "alice@a.test", nil)
	w.epoch("a.test")
	laptopDev := addDevice(t, phone, w.clk.Now())
	w.epoch("a.test")
	laptop := w.clientFor("a.test", laptopDev, nil, false)
	known := map[string]bool{string(phone.Device.ID): true, string(laptopDev.ID): true}
	owner := kt.Owner{KnownDevice: func(id []byte) bool { return known[string(id)] }}
	for _, c := range []*client.Client{laptop, phone} {
		if _, err := c.Monitor(ctx, owner); err != nil {
			t.Fatal(err)
		}
	}
	w.epoch("a.test")
	// Someone with the unlocked phone adds a device; the phone records it
	// in the copy the owner's devices synchronise.
	stranger := addDevice(t, phone, w.clk.Now())
	known[string(stranger.ID)] = true
	w.epoch("a.test")
	// The laptop adds a tablet, reading its own record first.
	tablet := addDevice(t, laptop, w.clk.Now())
	known[string(tablet.ID)] = true
	w.epoch("a.test")
	check := func(c *client.Client) []kt.Event {
		ev, err := c.Monitor(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	added := func(ev []kt.Event, id []byte) bool {
		for _, e := range ev {
			if e.Kind == kt.EventDeviceAdded && bytes.Equal(e.DeviceID, id) {
				return true
			}
		}
		return false
	}
	lev, pev := check(laptop), check(phone)
	if !added(lev, stranger.ID) || added(lev, tablet.ID) {
		t.Fatalf("laptop: %+v", lev)
	}
	if added(pev, stranger.ID) || !added(pev, tablet.ID) {
		t.Fatalf("phone: %+v", pev)
	}
}

// An outage of a witness is not a post office that hides the history: no
// alarm while heads lack the quorum, and checks succeed again once the
// witness is back (section 16.8). With 3 witnesses, one away changes
// nothing.
func TestKTWitnessOutageNoAlarm(t *testing.T) {
	for _, n := range []int{2, 3} {
		var down atomic.Bool
		names := []string{"w1.test", "w2.test", "w3.test"}[:n]
		var specs []ktSpec
		for i, name := range names {
			s := ktSpec{name: name, domain: name, witnessFor: []string{"a.test"}}
			if i == 0 {
				s.wrap = func(h http.Handler) http.Handler {
					return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
						if down.Load() {
							rw.WriteHeader(http.StatusServiceUnavailable)
							return
						}
						h.ServeHTTP(rw, r)
					})
				}
			}
			specs = append(specs, s)
		}
		specs = append(specs, ktSpec{name: "a.test", domain: "a.test", witnesses: names})
		w := newKTWorld(t, specs...)
		ctx := context.Background()
		pol := func(domain string) kt.Policy {
			if domain != "a.test" {
				return kt.Policy{}
			}
			keys := map[string]dearpost.HybridPublicKey{}
			for _, name := range names {
				keys[name] = w.offices[name].DomainKey()
			}
			return kt.Policy{Require: true, Witnesses: kt.WitnessPolicy{Keys: keys, Quorum: kt.Majority(len(keys))}}
		}
		alice := w.userAt("a.test", "alice@a.test", nil)
		w.epoch()
		alice.KT.Policy = pol
		if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
			t.Fatal(err)
		}
		down.Store(true)
		for i := 0; i < 50; i++ {
			w.epoch(append([]string{"a.test"}, names[1:]...)...)
			_, err := alice.Monitor(ctx, kt.Owner{})
			var a *kt.AlarmError
			if errors.As(err, &a) {
				t.Fatalf("%d witnesses: alarm after %d hours of a witness outage: %v", n, i+1, err)
			}
			if n == 3 && err != nil {
				t.Fatalf("3 witnesses, one away: %v", err)
			}
		}
		// The witness catches up on the missing epochs and cosigns again.
		down.Store(false)
		w.epoch()
		w.offices[names[0]].kt.witness.wait()
		w.clk.Advance(2 * time.Minute)
		w.offices["a.test"].kt.retryCosigs(ctx)
		if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
			t.Fatalf("%d witnesses: after the outage: %v", n, err)
		}
	}
}

// A restart after a witness cosigned the head of an epoch and before the
// office published it is not a witness ahead of the office: the office
// publishes the head it stored, the one the witness cosigned.
func TestKTRestartDuringCosign(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch("a.test")
	w.epoch("a.test")
	o := w.offices["a.test"].Office
	w.clk.Advance(time.Hour)
	// closeEpoch up to the cosign round of epoch 3, then the process stops.
	m, err := o.store.KTSeal(ctx, 3, w.clk.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := o.kt.build(ctx, m, 3)
	if err != nil {
		t.Fatal(err)
	}
	if cs := o.kt.collectCosigs(ctx, u, nil); len(cs) != 1 {
		t.Fatalf("cosignatures %d", len(cs))
	}
	if err := w.restart("a.test", "", nil); err != nil {
		t.Fatal(err)
	}
	a := w.offices["a.test"]
	if err := a.kt.closeEpoch(ctx); err != nil {
		t.Fatalf("first epoch after the restart: %v", err)
	}
	if got := w.head("a.test", 3); !bytes.Equal(got.Chain, u.Head.Head.Chain()) {
		t.Fatal("epoch 3 published with another head than the witness cosigned")
	}
	w.epoch("a.test")
	if m := a.KTMetrics(ctx); m["behind"] != 0 || m["published_epoch"] < 4 {
		t.Fatalf("metrics after the restart: %v", m)
	}
}

// Requests that fail to authenticate cannot lock a device out of its own
// history: not from its network, not from behind the same reverse proxy
// (section 16.8). Failures are limited per network, successes per device.
func TestKTHistoryLimits(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	w.epoch("a.test")
	fail := func(remote, xff string) int {
		r := httptest.NewRequest(http.MethodGet, "/v0/kt/history/alice@a.test", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		rw := httptest.NewRecorder()
		w.offices["a.test"].Handler().ServeHTTP(rw, r)
		return rw.Code
	}
	// Without trusted proxies everyone behind the proxy shares its
	// address: its failures are limited, Alice still gets her history.
	limited := 0
	for i := 0; i < 400; i++ {
		switch fail("127.0.0.1:1234", "") {
		case http.StatusTooManyRequests:
			limited++
		case http.StatusUnauthorized:
		default:
			t.Fatal("unauthenticated request answered")
		}
	}
	if limited == 0 {
		t.Fatal("failures not limited")
	}
	if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatalf("history after others' failures from the same address: %v", err)
	}

	// Behind a trusted proxy each client is its own network.
	if err := w.restart("a.test", "", func(c *Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/8")}
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 400; i++ {
		fail("127.0.0.1:1234", "198.51.100.7, 10.1.2.3")
	}
	if c := fail("127.0.0.1:1234", "198.51.100.7"); c != http.StatusTooManyRequests {
		t.Fatalf("failing network: %d", c)
	}
	if c := fail("127.0.0.1:1234", "198.51.100.8"); c != http.StatusUnauthorized {
		t.Fatalf("another network behind the proxy: %d", c)
	}
	// A client cannot choose its network by forging the header: only the
	// right-most address that is not a trusted proxy counts.
	if c := fail("127.0.0.1:1234", "203.0.113.1, 198.51.100.7"); c != http.StatusTooManyRequests {
		t.Fatalf("forged left-most address: %d", c)
	}
	// Nor through a peer that is not a trusted proxy.
	if c := fail("192.0.2.9:1234", "198.51.100.7"); c != http.StatusUnauthorized {
		t.Fatalf("header from an untrusted peer: %d", c)
	}
	if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatalf("history behind the proxy: %v", err)
	}

	// A device that asks too often is limited, by itself.
	var err error
	for i := 0; i < 100 && err == nil; i++ {
		_, err = alice.Monitor(ctx, kt.Owner{})
	}
	if !client.IsCode(err, dearpost.ErrCodeRateLimited) {
		t.Fatalf("device limit: %v", err)
	}
	bob := w.userAt("a.test", "bob@a.test", nil)
	if _, err := bob.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatalf("another device: %v", err)
	}
}

func TestClientAddrMapped(t *testing.T) {
	o := &Office{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}}}
	for _, c := range []struct{ remote, xff, want string }{
		{"192.0.2.1:5", "", "192.0.2.1"},
		{"192.0.2.1:5", "198.51.100.1", "192.0.2.1"},
		{"10.0.0.1:5", "", "10.0.0.1"},
		{"10.0.0.1:5", "198.51.100.1", "198.51.100.1"},
		{"10.0.0.1:5", "203.0.113.5, 198.51.100.1, 10.9.9.9", "198.51.100.1"},
		{"[::1]:5", "2001:db8::7", "2001:db8::7"},
		{"10.0.0.1:5", "not-an-address", "10.0.0.1"},
		{"[::ffff:10.0.0.1]:5", "::ffff:198.51.100.2", "198.51.100.2"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := o.clientAddr(r).String(); got != c.want {
			t.Errorf("%s %q: %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
	if n, _ := networkKeys(netip.MustParseAddr("2001:db8:1:2:3:4:5:6"), false); n != "2001:db8:1:2::/64" {
		t.Errorf("IPv6 network %s", n)
	}
}

// The operator can lower the number of new addresses an epoch admits;
// the rest go to later epochs.
func TestKTNewPerEpochFlag(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewPerEpoch = ktNewPerEpoch + 1 }); err == nil {
		t.Fatal("a cap above half an epoch accepted")
	}
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewPerEpoch = 2 }); err != nil {
		t.Fatal(err)
	}
	epochs := map[uint64]int{}
	for _, name := range []string{"ann", "ben", "cat", "dan", "eve"} {
		c := w.userAt("a.test", name+"@a.test", nil)
		a, ok := c.KT.Anchor(name + "@a.test")
		if !ok || a.Promise == nil {
			t.Fatalf("%s: no promise", name)
		}
		epochs[a.Promise.Epoch]++
	}
	if len(epochs) != 3 {
		t.Fatalf("new addresses per epoch: %v", epochs)
	}
	for e, n := range epochs {
		if n > 2 {
			t.Fatalf("epoch %d admitted %d new addresses", e, n)
		}
	}
}

// The cosign endpoint checks who sends an update, and its declared size,
// before it reads the body.
func TestKTCosignHeadersFirst(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	send := func(from string, body []byte, length int64) int {
		r := httptest.NewRequest(http.MethodPost, "/v0/federation/kt/cosign/w.test", bytes.NewReader(body))
		if err := dearpost.SignRequest(r, body, dearpost.HeaderOffice, from, w.offices[from].key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		r.ContentLength = length
		rw := httptest.NewRecorder()
		w.offices["w.test"].Handler().ServeHTTP(rw, r)
		return rw.Code
	}
	small := []byte{0xa0}
	if c := send("b.test", small, 1); c != http.StatusForbidden {
		t.Fatalf("a log the witness does not audit: %d", c)
	}
	if c := send("a.test", small, ktMaxUpdateBody+1); c != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared length above the cap: %d", c)
	}
	if c := send("a.test", small, -1); c != http.StatusBadRequest {
		t.Fatalf("unknown length: %d", c)
	}
	r := httptest.NewRequest(http.MethodPost, "/v0/federation/kt/cosign/w.test", bytes.NewReader(small))
	rw := httptest.NewRecorder()
	w.offices["w.test"].Handler().ServeHTTP(rw, r)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned: %d", rw.Code)
	}
	// Headers out of time do not authenticate (section 9.2).
	r = httptest.NewRequest(http.MethodPost, "/v0/federation/kt/cosign/w.test", bytes.NewReader(small))
	if err := dearpost.SignRequest(r, small, dearpost.HeaderOffice, "a.test", w.offices["a.test"].key, w.clk.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	rw = httptest.NewRecorder()
	w.offices["w.test"].Handler().ServeHTTP(rw, r)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("headers an hour old: %d", rw.Code)
	}
	// A well-formed request passes the signature over the body and is
	// judged as an update.
	if c := send("a.test", small, 1); c != http.StatusUnprocessableEntity {
		t.Fatalf("signed request with an empty update: %d", c)
	}
}

// A log that withholds an update and then starts a new generation escapes
// the stall, but the witness keeps the fact past the reset and reports it
// (section 16.9).
func TestKTWitnessReportsRestartWhileStalled(t *testing.T) {
	var down atomic.Bool
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if down.Load() && strings.HasPrefix(r.URL.Path, "/v0/federation/kt/cosign/") {
					rw.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				h.ServeHTTP(rw, r)
			})
		}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	ctx := context.Background()
	wit := w.offices["w.test"]
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	// The office drops updates the witness still needs.
	down.Store(true)
	for i := 0; i < 3; i++ {
		w.epoch() // epochs 2 to 4
	}
	w.prune("a.test", 4, 0, ktKeepSigs)
	down.Store(false)
	w.epoch() // epoch 5
	wit.kt.witness.wait()
	w.clk.Advance(2 * time.Minute)
	w.offices["a.test"].kt.retryCosigs(ctx)
	wit.kt.witness.wait()
	report := func() dearpost.KTWitnessReport {
		r := httptest.NewRequest(http.MethodGet, "/v0/kt/witness/a.test", nil)
		r.RemoteAddr = "192.0.2.1:1"
		rw := httptest.NewRecorder()
		wit.Handler().ServeHTTP(rw, r)
		if rw.Code != http.StatusOK {
			t.Fatalf("report: %d", rw.Code)
		}
		var rep dearpost.KTWitnessReport
		if err := dearpost.Unmarshal(rw.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rep := report(); rep.Stalled == nil || rep.Stalled.Epoch != 2 || rep.Head == nil || len(rep.Restarts) != 0 {
		t.Fatalf("stalled report %+v", rep)
	}

	// The operator starts a new generation; the witness accepts it.
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	w.epoch("a.test")
	wit.kt.witness.wait()
	rep := report()
	if rep.Stalled != nil || rep.Head == nil || rep.Head.Head.Gen != 1 {
		t.Fatalf("report after the new generation %+v", rep)
	}
	if len(rep.Restarts) != 1 || rep.Restarts[0].Gen != 1 || rep.Restarts[0].Stall.Epoch != 2 || rep.Restarts[0].Stall.Since == 0 {
		t.Fatalf("restarts %+v", rep.Restarts)
	}
	if m := wit.KTMetrics(ctx); m["stalled_restarts"] != 1 || m["stalled_logs"] != 0 {
		t.Fatalf("witness metrics %v", m)
	}
	// Only logs this office witnesses are reported.
	r := httptest.NewRequest(http.MethodGet, "/v0/kt/witness/b.test", nil)
	rw := httptest.NewRecorder()
	wit.Handler().ServeHTTP(rw, r)
	if rw.Code != http.StatusNotFound {
		t.Fatalf("report of another log: %d", rw.Code)
	}
}

// A witness accepts a new generation only if it starts after every head
// it accepted, signed or crossed, and its first head is not older than
// its start.
func TestKTWitnessGenerationStart(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	w.epoch()
	a := w.offices["a.test"]
	wit := w.offices["w.test"].kt.witness
	st, err := wit.state(ctx, "a.test")
	if err != nil || !st.ok {
		t.Fatal(err)
	}
	signedAt := st.signed.Head.Time
	// As if the witness had crossed a gap to a later head.
	st.head = dearpost.SignedHead{Head: st.signed.Head}
	st.head.Head.Epoch += 5
	st.head.Head.Time += 5 * 3600
	desc := func(start uint64) dearpost.OfficeDescriptor {
		d, err := a.Descriptor("a.test")
		if err != nil {
			t.Fatal(err)
		}
		d.KTGeneration, d.KTStart = 1, start
		if err := d.Sign(a.key); err != nil {
			t.Fatal(err)
		}
		return d
	}
	head := func(at uint64) dearpost.TreeHead {
		h := st.signed.Head
		h.Gen, h.Epoch, h.Time = 1, 0, at
		return h
	}
	now := time.Unix(int64(st.head.Head.Time)+7200, 0)
	for _, c := range []struct {
		name      string
		start, at uint64
		evidence  bool
	}{
		{"before the crossed head", st.head.Head.Time - 60, st.head.Head.Time - 60, false},
		{"before the signed head", signedAt - 60, signedAt - 60, true},
		{"first head older than the start", st.head.Head.Time + 60, st.head.Head.Time, false},
	} {
		before, _ := w.offices["w.test"].store.KTWitnessEvidenceOf(ctx, "a.test", 100)
		err := wit.newGeneration(ctx, desc(c.start), st, head(c.at), now)
		if !errors.Is(err, kt.ErrRejected) {
			t.Fatalf("%s: %v", c.name, err)
		}
		after, _ := w.offices["w.test"].store.KTWitnessEvidenceOf(ctx, "a.test", 100)
		if (len(after) > len(before)) != c.evidence {
			t.Fatalf("%s: evidence %d -> %d", c.name, len(before), len(after))
		}
	}
	if err := wit.newGeneration(ctx, desc(st.head.Head.Time+60), st, head(st.head.Head.Time+60), now); err != nil {
		t.Fatalf("a generation after every head: %v", err)
	}
}

// An office without witnesses whose database comes back from a backup
// does not sign heads that contradict the ones it handed out: the mark
// file next to the database holds publishing until a new generation, which
// must be higher than any it handed out and start after its last head.
func TestKTMarkHoldsRestoredOffice(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	dir := w.dirs["a.test"]
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	w.epoch()
	backup := w.backup("a.test")
	w.epoch() // epoch 3 is handed out
	mk, err := readKTMark(dir)
	if err != nil || mk == nil || mk.Gen != 0 || mk.Epoch != 3 {
		t.Fatalf("mark %+v %v", mk, err)
	}
	held := func() {
		t.Helper()
		a := w.offices["a.test"]
		w.clk.Advance(time.Hour)
		if err := a.kt.closeEpoch(ctx); !errors.Is(err, errKTHeld) {
			t.Fatalf("closing an epoch: %v", err)
		}
		if m := a.KTMetrics(ctx); m["behind"] != 1 {
			t.Fatalf("metrics %v", m)
		}
	}

	if err := w.restart("a.test", backup, nil); err != nil {
		t.Fatal(err)
	}
	held()
	// Restarting does not release it.
	if err := w.restart("a.test", "", nil); err != nil {
		t.Fatal(err)
	}
	held()
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	w.epoch()
	if mk, _ := readKTMark(dir); mk.Gen != 1 || mk.Epoch != 1 {
		t.Fatalf("mark in the new generation %+v", mk)
	}
	if m := w.offices["a.test"].KTMetrics(ctx); m["behind"] != 0 || m["generation"] != 1 {
		t.Fatalf("metrics %v", m)
	}

	// A database from before generation 2 started: the next generation
	// is 3, not 2 again.
	gen1 := w.backup("a.test")
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 2 }); err != nil {
		t.Fatal(err)
	}
	w.epoch()
	if err := w.restart("a.test", gen1, noNewGeneration); err != nil {
		t.Fatal(err)
	}
	held()
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 2 }); err == nil || !strings.Contains(err.Error(), "must be 3") {
		t.Fatalf("generation 2 again: %v", err)
	}
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 3 }); err != nil {
		t.Fatal(err)
	}
	w.epoch()

	// A generation never starts before the last head: not with the clock
	// behind it.
	mk, _ = readKTMark(dir)
	ahead := *mk
	ahead.Time = uint64(w.clk.Now().Add(time.Hour).Unix())
	if err := writeKTMark(dir, ahead); err != nil {
		t.Fatal(err)
	}
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 4 }); err == nil || !strings.Contains(err.Error(), "clock is behind") {
		t.Fatalf("a generation before the last head: %v", err)
	}
	if err := writeKTMark(dir, *mk); err != nil {
		t.Fatal(err)
	}
	// The refused generation did not touch the log.
	w.epoch()
	if mk, _ := readKTMark(dir); mk.Gen != 3 || mk.Epoch != 2 {
		t.Fatalf("mark after the refused generation %+v", mk)
	}

	// A damaged mark holds publishing too; a new generation writes it
	// again.
	if err := os.WriteFile(filepath.Join(dir, ktMarkFile), []byte{0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.restart("a.test", "", noNewGeneration); err != nil {
		t.Fatal(err)
	}
	held()
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 4 }); err != nil {
		t.Fatal(err)
	}
	w.epoch()
	if mk, err := readKTMark(dir); err != nil || mk.Gen != 4 {
		t.Fatalf("mark after the damaged one %+v %v", mk, err)
	}
}

func noNewGeneration(c *Config) { c.KTNewGeneration = 0 }

// An office asks a witness that failed again after 5, 10, 20, 40 and then
// every 60 seconds, and not in between; an answer ends the backoff.
func TestKTCosignBackoff(t *testing.T) {
	var down atomic.Bool
	var asked atomic.Int64
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/v0/federation/kt/cosign/") {
					asked.Add(1)
					if down.Load() {
						rw.WriteHeader(http.StatusServiceUnavailable)
						return
					}
				}
				h.ServeHTTP(rw, r)
			})
		}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	ctx := context.Background()
	a := w.offices["a.test"]
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	down.Store(true)
	asked.Store(0)
	w.epoch("a.test") // the first attempt fails
	if asked.Load() != 1 {
		t.Fatalf("%d requests at the close", asked.Load())
	}
	for i, wait := range []time.Duration{5, 10, 20, 40, 60, 60} {
		wait *= time.Second
		w.clk.Advance(wait - time.Second)
		a.kt.retryCosigs(ctx)
		if asked.Load() != int64(i+1) {
			t.Fatalf("attempt %d: asked %d times %v after the last failure", i+2, asked.Load(), wait-time.Second)
		}
		w.clk.Advance(time.Second)
		a.kt.retryCosigs(ctx)
		if asked.Load() != int64(i+2) {
			t.Fatalf("attempt %d: asked %d times %v after the last failure", i+2, asked.Load(), wait)
		}
	}
	down.Store(false)
	w.clk.Advance(time.Minute)
	a.kt.retryCosigs(ctx)
	_, sh, err := a.kt.latestHead(ctx)
	if err != nil || len(sh.Cosigs) != 1 {
		t.Fatalf("cosignatures after the witness came back: %d %v", len(sh.Cosigs), err)
	}
	n := asked.Load()
	w.clk.Advance(time.Minute)
	a.kt.retryCosigs(ctx)
	if asked.Load() != n {
		t.Fatal("asked again for a head it has a cosignature on")
	}
	a.kt.cosignMu.Lock()
	left := len(a.kt.cosignFails) + len(a.kt.nextTryAt)
	a.kt.cosignMu.Unlock()
	if left != 0 {
		t.Fatalf("backoff state left after the answer: %d", left)
	}
}

// Pruning runs at least one bounded transaction an epoch, however small
// its time budget, so a backlog shrinks by a batch an epoch.
func TestKTPruneBudget(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	for i := 0; i < 4; i++ {
		addDevice(t, alice, w.clk.Now())
		w.epoch()
	}
	db := w.db("a.test")
	versions := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT COUNT(*) FROM kt_versions`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	if n := versions(); n != 5 {
		t.Fatalf("%d versions", n)
	}
	a := w.offices["a.test"]
	a.kt.pruneBatch, a.kt.pruneBudget = 1, 0
	m := w.meta("a.test")
	// As if 30 days had passed: four superseded versions are due.
	for want := 4; want >= 1; want-- {
		a.kt.prune(ctx, m.Published+ktKeepVersions)
		if n := versions(); n != want {
			t.Fatalf("%d versions after a pruning, want %d", n, want)
		}
	}
	a.kt.prune(ctx, m.Published+ktKeepVersions)
	if n := versions(); n != 1 {
		t.Fatalf("%d versions left", n)
	}
	// With room in the budget, one call clears the backlog.
	for i := 0; i < 3; i++ {
		addDevice(t, alice, w.clk.Now())
		w.epoch()
	}
	a.kt.pruneBudget = time.Minute
	m = w.meta("a.test")
	a.kt.prune(ctx, m.Published+ktKeepVersions)
	if n := versions(); n != 1 {
		t.Fatalf("%d versions after pruning with a budget", n)
	}
}
