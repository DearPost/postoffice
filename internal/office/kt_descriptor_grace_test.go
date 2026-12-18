package office

import (
	"io"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// How long a post office trusts a descriptor it holds of another domain
// (PROTOCOL.md, section 10.1): through fetches that fail, for 24 hours
// after it last fetched one; not at all once the domain says it has no
// post office or serves a descriptor with another key.

// descriptorAnswer wraps a log's office to answer fetches of its
// descriptor otherwise: with a status, or with a descriptor of its own.
type descriptorAnswer struct {
	fetched atomic.Int64
	status  atomic.Int64
	page    atomic.Bool
	desc    atomic.Pointer[[]byte]
}

func (d *descriptorAnswer) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/dearpost" {
			d.fetched.Add(1)
			switch {
			case d.status.Load() != 0:
				rw.WriteHeader(int(d.status.Load()))
				return
			case d.page.Load():
				rw.Header().Set("Content-Type", "text/html")
				io.WriteString(rw, "<html>Nothing here</html>")
				return
			case d.desc.Load() != nil:
				rw.Header().Set("Content-Type", dearpost.ContentType)
				rw.Write(*d.desc.Load())
				return
			}
		}
		h.ServeHTTP(rw, r)
	})
}

// signedBy sends a cosign request for w.test signed as a.test with key and
// returns the status of the answer.
func signedBy(t *testing.T, w *ktWorld, key *dearpost.SigningKey) int {
	t.Helper()
	code, err := sendForged(w, key, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// authenticated tells whether a cosign request got past authentication:
// with an empty body it is refused later, as malformed.
func authenticated(code int) bool {
	return code != http.StatusUnauthorized && code != http.StatusForbidden && code != http.StatusTooManyRequests
}

// leakWorld is a log a.test witnessed by w.test, and a copy of a.test's
// domain key, as whoever stole it holds it.
func leakWorld(t *testing.T) (*ktWorld, *descriptorAnswer, *dearpost.SigningKey) {
	t.Helper()
	da := &descriptorAnswer{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: da.wrap},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	k1, err := loadOrCreateKey(filepath.Join(w.dirs["a.test"], "domain.key"))
	if err != nil {
		t.Fatal(err)
	}
	if code := signedBy(t, w, k1); !authenticated(code) {
		t.Fatalf("a request signed with a.test's key: %d", code)
	}
	return w, da, k1
}

// A leaked domain key stays usable while the domain's office is down for
// at most 24 hours after the witness last fetched its descriptor.
func TestKTLeakedKeyThroughOutage(t *testing.T) {
	w, da, k1 := leakWorld(t)
	da.status.Store(http.StatusServiceUnavailable)
	start := w.clk.Now()
	for _, at := range []time.Duration{2 * time.Hour, 12 * time.Hour, 23 * time.Hour} {
		w.clk.Advance(start.Add(at).Sub(w.clk.Now()))
		if code := signedBy(t, w, k1); !authenticated(code) {
			t.Fatalf("%v into an outage, within the grace: %d", at, code)
		}
	}
	for _, at := range []time.Duration{24*time.Hour + 2*time.Minute, 7 * 24 * time.Hour, 29 * 24 * time.Hour} {
		w.clk.Advance(start.Add(at).Sub(w.clk.Now()))
		if code := signedBy(t, w, k1); authenticated(code) {
			t.Fatalf("%v into an outage, a.test's key still authenticates: %d", at, code)
		}
	}
	// The office is back: its descriptor serves again.
	da.status.Store(0)
	w.clk.Advance(2 * time.Minute)
	if code := signedBy(t, w, k1); !authenticated(code) {
		t.Fatalf("the office is back: %d", code)
	}
}

// The 24 hours count from the last successful fetch: requests with
// forged signatures, which make the witness fetch the descriptor again
// as often as it may, do not extend them through an outage.
func TestKTLeakedKeyGraceNotExtended(t *testing.T) {
	w, da, k1 := leakWorld(t)
	da.status.Store(http.StatusServiceUnavailable)
	stranger, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	start := w.clk.Now()
	var last time.Duration
	for at := 10 * time.Minute; at <= 26*time.Hour; at += 10 * time.Minute {
		w.clk.Advance(start.Add(at).Sub(w.clk.Now()))
		if code := signedBy(t, w, stranger); authenticated(code) {
			t.Fatalf("a forged signature authenticated: %d", code)
		}
		if authenticated(signedBy(t, w, k1)) {
			last = at
		}
	}
	if last < 23*time.Hour || last > 24*time.Hour+time.Minute {
		t.Fatalf("a.test's key last authenticated %v into the outage, want within the 24-hour grace", last)
	}
}

// A domain that says it has no post office (404 or 410 at .well-known of
// its own host) ends the descriptor held at the next fetch: the first
// request after it is refused.
func TestKTLeakedKeyAfterNoOffice(t *testing.T) {
	for _, how := range []string{"404", "410"} {
		t.Run(how, func(t *testing.T) {
			w, da, k1 := leakWorld(t)
			switch how {
			case "404":
				da.status.Store(http.StatusNotFound)
			case "410":
				da.status.Store(http.StatusGone)
			}
			w.clk.Advance(time.Hour + time.Minute) // the descriptor held is due to be fetched again
			before := da.fetched.Load()
			if code := signedBy(t, w, k1); authenticated(code) {
				t.Fatalf("after the domain said it has no office: %d", code)
			}
			if da.fetched.Load() != before+1 {
				t.Fatalf("fetched the descriptor %d times", da.fetched.Load()-before)
			}
			w.clk.Advance(2 * time.Hour)
			if code := signedBy(t, w, k1); authenticated(code) {
				t.Fatalf("two hours later: %d", code)
			}
		})
	}
}

// A page that is not a descriptor does not say the domain has no post
// office: a web server may answer for the domain while its office is
// down or moving. It counts as a failed fetch, and the descriptor held
// serves for 24 hours after it was last fetched.
func TestKTLeakedKeyAfterPage(t *testing.T) {
	w, da, k1 := leakWorld(t)
	da.page.Store(true)
	start := w.clk.Now()
	for _, at := range []time.Duration{time.Hour + time.Minute, 23 * time.Hour} {
		w.clk.Advance(start.Add(at).Sub(w.clk.Now()))
		if code := signedBy(t, w, k1); !authenticated(code) {
			t.Fatalf("%v after a page came instead of the descriptor: %d", at, code)
		}
	}
	w.clk.Advance(start.Add(24*time.Hour + 2*time.Minute).Sub(w.clk.Now()))
	if code := signedBy(t, w, k1); authenticated(code) {
		t.Fatalf("a day after the last fetch, the key still authenticates: %d", code)
	}
}

// A new descriptor with another domain key replaces the one held: the
// old key is refused from the first request after it is fetched.
func TestKTRotatedKeyRefused(t *testing.T) {
	w, da, k1 := leakWorld(t)
	k2, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := w.offices["a.test"].Descriptor("a.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Sign(k2); err != nil {
		t.Fatal(err)
	}
	data := dearpost.MustMarshal(d)
	da.desc.Store(&data)
	w.clk.Advance(time.Hour + time.Minute)
	if code := signedBy(t, w, k1); authenticated(code) {
		t.Fatalf("the old key after the new descriptor was fetched: %d", code)
	}
	w.clk.Advance(30 * time.Minute)
	if code := signedBy(t, w, k1); authenticated(code) {
		t.Fatalf("the old key half an hour later: %d", code)
	}
}

// Forged requests during an outage do not take the descriptor held away
// within the grace, nor make the witness fetch it more than once a
// minute: the log's own cosign requests keep passing for the 24 hours of
// the grace.
func TestKTReflectionThroughGrace(t *testing.T) {
	w, da, _ := leakWorld(t)
	da.status.Store(http.StatusServiceUnavailable)
	stranger, _ := dearpost.NewSigningKey()
	cosigned := func(when string) bool {
		t.Helper()
		h := w.head("a.test", w.meta("a.test").Published)
		var cs []dearpost.Cosignature
		if err := dearpost.Unmarshal(h.Cosigs, &cs); err != nil {
			t.Fatal(err)
		}
		return len(cs) == 1
	}
	start := w.clk.Now()
	before := da.fetched.Load()
	for hour := 1; hour <= 22; hour++ {
		for i := 0; i < 20; i++ {
			if code := signedBy(t, w, stranger); code != http.StatusUnauthorized && code != http.StatusTooManyRequests {
				t.Fatalf("forged request: %d", code)
			}
		}
		w.epoch()
		if !cosigned("") {
			t.Fatalf("%v into the outage, the log's head was not cosigned", w.clk.Now().Sub(start))
		}
	}
	// Each hour: at most one fetch for the forged requests sent within a
	// minute, and one for the cache.
	if got := da.fetched.Load() - before; got > 2*22 {
		t.Fatalf("the descriptor was fetched %d times in 22 hours", got)
	}
}
