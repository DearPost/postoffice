package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/DearPost/postoffice/internal/outgoing"
	"github.com/DearPost/protocol/go/dearpost"
)

// farOffices serves the descriptors of the domains under any name, all with
// one key, as a post office with many domains does. While hold is set,
// answers wait for it.
type farOffices struct {
	srv     *httptest.Server
	key     *dearpost.SigningKey
	fetched atomic.Int64
	mu      sync.Mutex
	hold    map[string]chan struct{} // by domain suffix
}

func newFarOffices(t *testing.T, now func() time.Time) *farOffices {
	t.Helper()
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &farOffices{key: key, hold: map[string]chan struct{}{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain := r.URL.Query().Get("domain")
		f.mu.Lock()
		var wait chan struct{}
		for suffix, c := range f.hold {
			if strings.HasSuffix(domain, suffix) {
				wait = c
			}
		}
		f.mu.Unlock()
		f.fetched.Add(1)
		if wait != nil {
			<-wait
		}
		d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: domain, API: "https://post.far.test", KT: true, ValidUntil: uint64(now().Add(24 * time.Hour).Unix())}
		if err := d.Sign(f.key); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", dearpost.ContentType)
		w.Write(dearpost.MustMarshal(d))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// slow makes the descriptors of the domains with suffix wait until the
// returned function is called.
func (f *farOffices) slow(suffix string) (release func()) {
	c := make(chan struct{})
	f.mu.Lock()
	f.hold[suffix] = c
	f.mu.Unlock()
	return sync.OnceFunc(func() {
		f.mu.Lock()
		delete(f.hold, suffix)
		f.mu.Unlock()
		close(c)
	})
}

func (f *farOffices) peers(c *Config, domains ...string) {
	for _, d := range domains {
		c.Peers[d] = f.srv.URL
	}
}

func names(format string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i)
	}
	return out
}

// askAs sends a small signed request in the name of domain from the network
// of the address from, and returns the answer.
func askAs(ctx context.Context, w *world, from, domain string, key *dearpost.SigningKey) (*http.Response, error) {
	body := dearpost.MustMarshal(dearpost.FederatedReturn{To: "nobody@a.test"})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.offices["a.test"].base+"/v0/federation/returns", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	req.Header.Set("X-Forwarded-For", from)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderOffice, domain, key, w.clk.Now()); err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp, nil
}

func strangeFlights(o *Office) int { return int(o.strangers.flights.get("")) }

// Requests signed for domains whose hosts answer slowly take places of their
// own: the office's own calls find their post offices, and a post office
// known here is heard. A network or a registrable domain holds only its
// share of the places, also after its clients left, and whoever is refused
// is asked to come back.
func TestStrangersLookupsApart(t *testing.T) {
	var far *farOffices
	slow := make([][]string, 5)
	w := newWorldCfg(t, func(c *Config) {
		behindProxy(64 << 20)(c)
		far = newFarOffices(t, c.Now)
		for i := range slow {
			slow[i] = names(fmt.Sprintf("n%d-%%d.test", i), 20)
			far.peers(c, slow[i]...)
		}
		far.peers(c, "known.test", "new.test", "friend.test")
		far.peers(c, names("s%d.one.test", 20)...)
	}, "a.test")
	a := w.offices["a.test"].Office
	if resp, err := askAs(t.Context(), w, "192.0.2.200", "known.test", far.key); err != nil || resp.StatusCode/100 == 5 || resp.StatusCode == http.StatusUnauthorized {
		t.Fatalf("a post office nobody holds up: %v, %v", resp, err)
	}

	release := far.slow("")
	defer release()
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	var clients sync.WaitGroup
	ask := func(from string, domains []string) {
		for _, d := range domains {
			clients.Go(func() { askAs(ctx, w, from, d, far.key) })
		}
	}
	// One address, then its neighbours, then one domain from everywhere.
	ask("192.0.2.1", slow[0])
	waitUntil(t, "one network's places", func() bool { return strangeFlights(a) == strangerPerNetwork })
	ask("192.0.2.2", slow[1])
	waitUntil(t, "one site's places", func() bool { return strangeFlights(a) == strangerPerSite })
	for i, d := range names("s%d.one.test", 20) {
		ask(fmt.Sprintf("198.51.%d.1", i), []string{d})
	}
	waitUntil(t, "one domain's places", func() bool { return strangeFlights(a) == strangerPerSite+strangerPerDomain })

	// The clients leave; the fetches go on and keep their places.
	leave()
	clients.Wait()
	if n := strangeFlights(a); n != strangerPerSite+strangerPerDomain {
		t.Fatalf("%d places held after the clients left", n)
	}
	resp, err := askAs(t.Context(), w, "192.0.2.3", "new.test", far.key)
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("a request past its site's places: %v, %v, want 503 with Retry-After", resp, err)
	}
	if got := strings.Join(a.metrics.limitLines(), "\n"); !strings.Contains(got, `{limit="descriptor-lookups"}`) {
		t.Errorf("the refusal is not counted: %q", got)
	}

	// All places taken: a held descriptor still serves, from any network.
	ctx, leave = context.WithCancel(t.Context())
	defer leave()
	for i, d := range slow[2] {
		ask(fmt.Sprintf("203.0.%d.1", i), []string{d})
	}
	for i, d := range append(slow[3], slow[4]...) {
		ask(fmt.Sprintf("203.1.%d.1", i), []string{d})
	}
	waitUntil(t, "all places", func() bool { return strangeFlights(a) == strangerFlights })
	if resp, err := askAs(t.Context(), w, "192.0.2.4", "known.test", far.key); err != nil || resp.StatusCode/100 == 5 {
		t.Fatalf("a known post office while strangers hold all places: %v, %v", resp, err)
	}
	// The office's own calls are not held up: only this domain is slow.
	started := far.fetched.Load()
	own := make(chan error, 1)
	go func() {
		_, err := a.fed.discover(t.Context(), "friend.test")
		own <- err
	}()
	waitUntil(t, "the office's own lookup starts", func() bool { return far.fetched.Load() > started })
	release()
	if err := <-own; err != nil {
		t.Fatalf("the office's own lookup: %v", err)
	}
	clients.Wait()
	waitUntil(t, "every place given back", func() bool { return a.strangers.flights.size() == 0 })
	if resp, err := askAs(t.Context(), w, "192.0.2.3", "new.test", far.key); err != nil || resp.StatusCode/100 == 5 {
		t.Fatalf("the refused post office, coming back: %v, %v", resp, err)
	}
}

// A network whose requests fail runs out of lookups for a while; a post
// office with thousands of domains, whose requests verify, never does, and
// is heard again as soon as its descriptors can be had.
func TestStrangersFailedLookups(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	l := newStrangerLookups(func() time.Time { return now })
	from, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	lookup := func(from netip.Addr, i int, good bool) bool {
		s := &stranger{l: l, from: from}
		end, err := s.start(fmt.Sprintf("d%d.test", i))
		if err != nil {
			return false
		}
		end()
		if good {
			s.verified()
		}
		return true
	}
	for i := range 5000 {
		if !lookup(from, i, true) {
			t.Fatalf("lookup %d of a post office whose requests verify refused", i)
		}
	}
	failed := 0
	for lookup(from, failed, false) {
		failed++
	}
	if failed != lookupFailuresBurst {
		t.Errorf("%d failed lookups before the network waits, want %d", failed, lookupFailuresBurst)
	}
	if !lookup(other, 0, false) {
		t.Error("another network pays for the failures of this one")
	}
	now = now.Add(time.Minute)
	for i := range 1000 {
		if !lookup(from, i, true) {
			t.Fatalf("lookup %d refused a minute later, though they verify", i)
		}
	}
	if n := l.flights.size(); n != 0 {
		t.Errorf("%d places left taken", n)
	}
}

// The office itself has no such limits.
func TestOwnLookupsUnbounded(t *testing.T) {
	var own *stranger
	end, err := own.start("a.test")
	if err != nil {
		t.Fatal(err)
	}
	end()
	own.verified()
}

// Names made up under one registrable domain drop its own descriptors, the
// oldest first, and nobody else's.
func TestResolverDescriptorsPerOwner(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	far := newFarOffices(t, func() time.Time { return now })
	r, clock := testResolver(far.srv, "known.test")
	many := names("s%d.many.test", maxPerOwner+10)
	for _, d := range many {
		r.Overrides[d] = far.srv.URL
	}
	for _, d := range append([]string{"known.test"}, many...) {
		if _, err := r.Descriptor(t.Context(), d); err != nil {
			t.Fatal(err)
		}
		*clock = clock.Add(time.Second)
	}
	if len(r.cache) != maxPerOwner+1 {
		t.Errorf("%d descriptors held, want %d", len(r.cache), maxPerOwner+1)
	}
	for d, want := range map[string]bool{"known.test": true, many[0]: false, many[9]: false, many[10]: true, many[len(many)-1]: true} {
		if _, held := r.cache[d]; held != want {
			t.Errorf("%s held: %v, want %v", d, held, want)
		}
	}
}

// A post office is remembered for good, so names under one registrable
// domain are remembered only so fast: the next one is asked to come back
// and is then heard. Those already known, and other domains, are not held.
func TestNewDomainsPerOwner(t *testing.T) {
	many := names("s%d.many.test", 4)
	var far *farOffices
	w := newWorldCfg(t, func(c *Config) {
		behindProxy(64 << 20)(c)
		far = newFarOffices(t, c.Now)
		far.peers(c, many...)
		far.peers(c, "other.test")
	}, "a.test")
	a := w.offices["a.test"].Office
	a.newDomainKeys = newLimiter(newDomainKeysPerDay/24.0, 3)
	ask := func(domain string) *http.Response {
		t.Helper()
		resp, err := askAs(t.Context(), w, "192.0.2.1", domain, far.key)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, d := range append(many[:3:3], many[0], "other.test") {
		if resp := ask(d); resp.StatusCode/100 == 5 || resp.StatusCode == http.StatusUnauthorized {
			t.Fatalf("%s: %d", d, resp.StatusCode)
		}
	}
	resp := ask(many[3])
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("a name past the limit: %d, want 503 with Retry-After", resp.StatusCode)
	}
	if fp, _, err := a.store.DomainKey(t.Context(), many[3]); err != nil || fp != nil {
		t.Fatalf("the refused name is remembered: %x, %v", fp, err)
	}
	if got := strings.Join(a.metrics.limitLines(), "\n"); !strings.Contains(got, `{limit="new-domains"}`) {
		t.Errorf("the refusal is not counted: %q", got)
	}
	w.clk.Advance(10 * time.Minute)
	if resp := ask(many[3]); resp.StatusCode/100 == 5 || resp.StatusCode == http.StatusUnauthorized {
		t.Fatalf("the refused name, coming back: %d", resp.StatusCode)
	}
}

// A post office is looked for only at public addresses (PROTOCOL.md,
// section 5.1). At the domain's own host any other address means there is
// none, as a refused connection does; at the target of an SRV record it is
// down. A redirect is not followed, and an API without TLS is not used,
// except where the operator named the post office.
func TestResolverPublicOnly(t *testing.T) {
	now := time.Now()
	var inside atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { inside.Add(1) }))
	defer target.Close()
	leads := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer leads.Close()
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: r.URL.Query().Get("domain"), API: "http://office-b:8080", KT: true, ValidUntil: uint64(now.Add(time.Hour).Unix())}
		if err := d.Sign(key); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", dearpost.ContentType)
		w.Write(dearpost.MustMarshal(d))
	}))
	defer plain.Close()
	peers := map[string]string{"leads.test": leads.URL, "plain.test": plain.URL}
	var port int
	fmt.Sscanf(target.URL, "http://127.0.0.1:%d", &port)
	r := &Resolver{
		Client: outgoing.Public(5*time.Second, 5*time.Second, leads.URL, plain.URL), Overrides: peers, CacheFor: time.Hour, Now: func() time.Time { return now },
		DNS: udpDNS(t, map[string]fakeName{
			"_dearpost._tcp.target.test": {srv: "localhost.", port: uint16(port)},
			"_dearpost._tcp.localhost":   {rcode: dnsmessage.RCodeNameError},
		}),
	}
	for domain, want := range map[string]error{"localhost": ErrNoOffice, "target.test": ErrOfficeDown, "leads.test": ErrNoOffice, "plain.test": nil} {
		if _, err := r.Descriptor(t.Context(), domain); !errors.Is(err, want) || errors.Is(err, errNoOfficeSaid) {
			t.Errorf("%s: %v, want %v", domain, err, want)
		}
	}
	if n := inside.Load(); n != 0 {
		t.Errorf("%d requests reached the server at a private address", n)
	}
	// The same descriptor, of a post office nobody named: its override is
	// only how the test reaches it.
	d, _, err := r.fetch(t.Context(), "plain.test", now)
	if err != nil || d.API != plain.URL {
		t.Fatalf("a named post office: API %q, %v", d.API, err)
	}
}
