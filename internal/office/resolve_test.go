package office

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// testResolver returns a resolver whose every domain is served by srv,
// with a clock the test moves.
func testResolver(srv *httptest.Server, domains ...string) (*Resolver, *time.Time) {
	now := time.Unix(1_900_000_000, 0)
	r := &Resolver{Client: srv.Client(), Overrides: map[string]string{}, CacheFor: time.Hour, Now: func() time.Time { return now }}
	for _, d := range domains {
		r.Overrides[d] = srv.URL
	}
	return r, &now
}

// A domain whose descriptor cannot be had is fetched at most once a
// minute, however often it is asked for.
func TestResolverFailedDomainOncePerMinute(t *testing.T) {
	var fetched atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetched.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	r, now := testResolver(srv, "down.test")
	for i := 0; i < 20; i++ {
		if _, err := r.Descriptor(context.Background(), "down.test"); !errors.Is(err, ErrOfficeDown) {
			t.Fatalf("descriptor of a domain whose office is down: %v", err)
		}
		*now = now.Add(2 * time.Second)
	}
	if n := fetched.Load(); n != 1 {
		t.Fatalf("fetched %d times in 40 seconds", n)
	}
	*now = now.Add(refreshAfter)
	if _, _, err := r.Refresh(context.Background(), "down.test"); !errors.Is(err, ErrOfficeDown) {
		t.Fatal(err)
	}
	if n := fetched.Load(); n != 2 {
		t.Fatalf("fetched %d times after a minute", n)
	}
}

// Fetches under way are bounded: past maxFlights a domain that needs one
// is answered as down at once, and nothing is remembered against it.
func TestResolverBoundsFlights(t *testing.T) {
	release := make(chan struct{})
	var started sync.WaitGroup
	started.Add(maxFlights)
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	domains := make([]string, maxFlights+1)
	for i := range domains {
		domains[i] = fmt.Sprintf("d%d.test", i)
	}
	r, _ := testResolver(srv, domains...)
	// No connections: so many at once overflow the listen queue of a busy
	// computer, and those it drops would never start.
	r.Client = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		started.Done()
		<-release
		return nil, errors.New("no answer")
	})}
	var wg sync.WaitGroup
	for _, d := range domains[:maxFlights] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Descriptor(context.Background(), d)
		}()
	}
	started.Wait()
	last := domains[maxFlights]
	if _, err := r.Descriptor(context.Background(), last); !errors.Is(err, ErrOfficeDown) {
		t.Fatalf("a fetch past the bound: %v", err)
	}
	close(release)
	wg.Wait()
	r.mu.Lock()
	flights, remembered := len(r.flights), !r.failed[last].at.IsZero()
	r.mu.Unlock()
	if flights != 0 || remembered {
		t.Fatalf("%d flights left; the domain refused a fetch remembered as failed: %v", flights, remembered)
	}
}

// The descriptors held are bounded; making room drops those past CacheFor
// or their validity first.
func TestResolverBoundsDescriptors(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	r := &Resolver{CacheFor: time.Hour, Now: func() time.Time { return now }, cache: map[string]cachedDescriptor{}}
	valid := uint64(now.Add(24 * time.Hour).Unix())
	for i := 0; i < maxDescriptors; i++ {
		c := cachedDescriptor{d: dearpost.OfficeDescriptor{ValidUntil: valid}, fetched: now}
		switch i % 4 {
		case 1:
			c.fetched = now.Add(-2 * time.Hour) // past CacheFor
		case 2:
			c.d.ValidUntil = uint64(now.Unix()) // past its validity
		}
		r.cache[fmt.Sprintf("d%d.test", i)] = c
	}
	r.makeRoom("new.test", now)
	if n := len(r.cache); n != maxDescriptors/2 {
		t.Fatalf("%d descriptors held after making room, want the %d fresh ones", n, maxDescriptors/2)
	}
	for k, c := range r.cache {
		if c.d.ValidUntil <= uint64(now.Unix()) || !within(now, c.fetched, r.CacheFor) {
			t.Fatalf("%s kept though stale", k)
		}
	}
	for i := len(r.cache); i < maxDescriptors; i++ {
		r.cache[fmt.Sprintf("e%d.test", i)] = cachedDescriptor{d: dearpost.OfficeDescriptor{ValidUntil: valid}, fetched: now}
	}
	r.makeRoom("new.test", now)
	if n := len(r.cache); n != maxDescriptors-1 {
		t.Fatalf("%d descriptors held when all are fresh, want %d", n, maxDescriptors-1)
	}
}

// The descriptor of a newer post office, with a field this one does not
// know, verifies here: the signature covers every field as received
// (PROTOCOL.md, section 5.1).
func TestResolverTakesNewerDescriptor(t *testing.T) {
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", dearpost.ContentType)
		w.Write(body)
	}))
	defer srv.Close()
	r, now := testResolver(srv, "newer.test")
	d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: "newer.test", API: "https://newer.test", Registration: dearpost.RegistrationAttested, ValidUntil: uint64(now.Add(24 * time.Hour).Unix())}
	if err := d.Sign(key); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := dearpost.Unmarshal(dearpost.MustMarshal(d), &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "sig")
	fields["a_later_field"] = map[string]any{"limit": 3}
	msg, err := dearpost.SignedBytes(dearpost.TypeOfficeDescriptor, fields)
	if err != nil {
		t.Fatal(err)
	}
	if fields["sig"], err = key.SignRaw(msg); err != nil {
		t.Fatal(err)
	}
	body = dearpost.MustMarshal(fields)
	got, err := r.Descriptor(context.Background(), "newer.test")
	if err != nil {
		t.Fatalf("descriptor with a field this office does not know: %v", err)
	}
	if !got.DomainKey.Equal(key.Public()) || got.Registration != dearpost.RegistrationAttested {
		t.Fatalf("descriptor %+v", got)
	}
}

// roundTrip answers requests without a connection.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A descriptor that does not decode, names another domain or does not
// verify is a post office that cannot be used now, never one that is not
// there or a failure of this one (PROTOCOL.md, section 10.1).
func TestResolverInvalidDescriptorIsDown(t *testing.T) {
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	valid := uint64(time.Unix(1_900_000_000, 0).Add(24 * time.Hour).Unix())
	signed := func(domain string, until uint64) dearpost.OfficeDescriptor {
		d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: domain, API: "https://" + domain, Registration: dearpost.RegistrationAttested, ValidUntil: until}
		if err := d.Sign(key); err != nil {
			t.Fatal(err)
		}
		return d
	}
	changed := signed("a.test", valid)
	changed.API = "https://b.test"
	for name, body := range map[string][]byte{
		"not CBOR":          []byte("no descriptor"),
		"of another domain": dearpost.MustMarshal(signed("b.test", valid)),
		"changed":           dearpost.MustMarshal(changed),
		"expired":           dearpost.MustMarshal(signed("a.test", 1_800_000_000)),
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", dearpost.ContentType)
			w.Write(body)
		}))
		r, _ := testResolver(srv, "a.test")
		if _, err := r.Descriptor(context.Background(), "a.test"); !errors.Is(err, ErrOfficeDown) {
			t.Errorf("a descriptor %s: %v", name, err)
		}
		srv.Close()
	}
}
