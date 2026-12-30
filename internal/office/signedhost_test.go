package office

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// requestAt makes a request to path at the post office at base, signed for
// it by sign.
func requestAt(t *testing.T, base, method, path string, body []byte, sign func(*http.Request, []byte) error) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, base+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if path == "/v0/stream" {
		for k, v := range map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="} {
			req.Header.Set(k, v)
		}
	}
	if err := sign(req, body); err != nil {
		t.Fatal(err)
	}
	return req
}

func byDevice(c *client.Client) func(*http.Request, []byte) error {
	return func(req *http.Request, body []byte) error {
		return dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now())
	}
}

func byIdentity(c *client.Client) func(*http.Request, []byte) error {
	return func(req *http.Request, body []byte) error {
		return dearpost.SignRequest(req, body, dearpost.HeaderIdentity, c.Device.Address, c.Device.Identity, c.Now())
	}
}

// unnamed signs like the test versions of the apps: without the host.
func unnamed(header, signer string, key *dearpost.SigningKey, now time.Time) func(*http.Request, []byte) error {
	return func(req *http.Request, body []byte) error {
		sum := sha256.Sum256(body)
		obj := dearpost.RequestToSign{Method: req.Method, Path: req.URL.EscapedPath(), Time: uint64(now.Unix()), Nonce: dearpost.RandomBytes(16), BodySHA256: sum[:], Signer: signer}
		signed, err := dearpost.SignedBytesOf(dearpost.TypeRequest, obj)
		if err != nil {
			return err
		}
		sig, err := key.SignRaw(signed)
		if err != nil {
			return err
		}
		req.Header.Set(header, signer)
		req.Header.Set(dearpost.HeaderTime, fmt.Sprint(obj.Time))
		req.Header.Set(dearpost.HeaderNonce, dearpost.B64(obj.Nonce))
		req.Header.Set(dearpost.HeaderSignature, dearpost.B64(dearpost.MustMarshal(sig)))
		req.Header.Set(dearpost.HeaderBodySHA256, dearpost.B64(sum[:]))
		return nil
	}
}

func unnamedDevice(c *client.Client) func(*http.Request, []byte) error {
	return unnamed(dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now())
}

// statusSent sends req and returns the status; body is what req carries.
func statusSent(t *testing.T, req *http.Request, body []byte) int {
	t.Helper()
	req.Body = io.NopCloser(bytes.NewReader(body))
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// repeatAt sends a request that the post office it was made for received to
// the one at base, which is told every way that it was made for it.
func repeatAt(t *testing.T, got *http.Request, body []byte, base string) int {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	req := got.Clone(context.Background())
	req.URL.Scheme, req.URL.Host, req.Host = u.Scheme, u.Host, u.Host
	req.Header.Set("X-Forwarded-Host", u.Host)
	req.Header.Set("Forwarded", "host="+u.Host)
	return statusSent(t, req, body)
}

// A person moves to another post office with the same device and identity
// keys. The one they leave gets requests of theirs that are good for 5
// minutes, and can use none of them at the new one: not to open their
// stream there, read their inbox and settings, or stop their notices.
func TestOldPostOfficeCannotPassRequestsOn(t *testing.T) {
	w := newWorld(t, 64<<20, "x.test", "y.test")
	ctx := context.Background()
	x, y := w.offices["x.test"], w.offices["y.test"]
	alice := w.user("alice@x.test")
	alice.Discover = func(_ context.Context, domain string) (string, error) { return w.offices[domain].base, nil }
	here, err := alice.RegisterElsewhere(ctx, "alice@y.test", client.RegisterOptions{Prekeys: 5})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(here.Device.ID, alice.Device.ID) {
		t.Fatal("the device has another id at the new post office")
	}
	prekeys, err := here.Device.MakePrekeys(2, false, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodGet, "/v0/stream", nil},
		{http.MethodGet, "/v0/inbox", nil},
		{http.MethodGet, "/v0/settings", nil},
		{http.MethodGet, "/v0/domains", nil},
		{http.MethodGet, "/v0/push/gateways", nil},
		{http.MethodPost, "/v0/push/remove", nil},
		{http.MethodPost, "/v0/address/delete/cancel", nil},
		{http.MethodPost, dearpost.PathPrekeys, dearpost.MustMarshal(dearpost.PrekeysUpload{Prekeys: prekeys})},
	} {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			req := requestAt(t, x.base, c.method, c.path, c.body, byDevice(alice))
			if got := repeatAt(t, req, c.body, y.base); got != http.StatusUnauthorized {
				t.Fatalf("passed on to the new post office: %d", got)
			}
			// It was a good request, at the post office it was made for,
			// and the same made for the new one is good there.
			if got := statusSent(t, req, c.body); got == http.StatusUnauthorized {
				t.Fatal("refused by its own post office")
			}
			own := requestAt(t, y.base, c.method, c.path, c.body, byDevice(alice))
			if got := statusSent(t, own, c.body); got == http.StatusUnauthorized || got >= 500 {
				t.Fatalf("made for the new post office: %d", got)
			}
			// What a test version of the apps signs can still be passed on,
			// until the operator requires the host.
			old := requestAt(t, x.base, c.method, c.path, c.body, unnamedDevice(alice))
			if got := repeatAt(t, old, c.body, y.base); got == http.StatusUnauthorized {
				t.Fatal("the old form is refused by default")
			}
		})
	}
	w.restart("y.test", func(c *Config) { c.RequireSignedHost = true })
	for _, path := range []string{"/v0/stream", "/v0/inbox"} {
		if got := repeatAt(t, requestAt(t, x.base, http.MethodGet, path, nil, unnamedDevice(alice)), nil, y.base); got != http.StatusUnauthorized {
			t.Fatalf("%s without the host, which the operator requires: %d", path, got)
		}
	}
	if _, err := here.Inbox(ctx); err != nil {
		t.Fatalf("her own request: %v", err)
	}
}

// A domain hosted for its owner moves to another post office, and a person
// on it keeps the address: the same address, identity key and device at
// both. The one that hosted it before can use neither the requests of the
// device nor those of the identity key at the new one.
func TestFormerHostOfADomainCannotPassRequestsOn(t *testing.T) {
	ctx := context.Background()
	before, after := newWorld(t, 64<<20, "example.org"), newWorld(t, 64<<20, "example.org")
	x, y := before.offices["example.org"], after.offices["example.org"]
	old := before.user("anna@example.org")
	anna := client.New(y.base, old.Device)
	anna.Now = after.clk.Now
	if _, err := anna.Register(ctx, 5); err != nil {
		t.Fatal(err)
	}
	path := "/v0/address/" + url.PathEscape("anna@example.org")
	for name, sign := range map[string]func(*http.Request, []byte) error{"device": byDevice(old), "identity": byIdentity(old)} {
		req := requestAt(t, x.base, http.MethodGet, path, nil, sign)
		if got := repeatAt(t, req, nil, y.base); got != http.StatusUnauthorized {
			t.Errorf("a request of the %s key passed on: %d", name, got)
		}
		if got := statusSent(t, req, nil); got != http.StatusOK {
			t.Errorf("a request of the %s key at its own post office: %d", name, got)
		}
		if got := statusSent(t, requestAt(t, y.base, http.MethodGet, path, nil, sign), nil); got != http.StatusOK {
			t.Errorf("a request of the %s key made for the new post office: %d", name, got)
		}
	}
}

// The post office knows its hosts from its configuration: how the operator
// writes them, which name of several a device uses and what a proxy makes
// of the Host header change nothing.
func TestSignedHostsOfThePostOffice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	loopback := w.offices["a.test"].base
	w.restart("a.test", func(c *Config) {
		c.APIBase = "https://Post.A.Test.:443"
		c.OtherAPIs = []string{"https://old.a.test:8443/", "https://a.test"}
	})
	o := w.offices["a.test"]
	if want := []string{"post.a.test", "old.a.test:8443", "a.test"}; !slices.Equal(o.signedHosts, want) {
		t.Fatalf("hosts %q, want %q", o.signedHosts, want)
	}
	// ask sends a request signed for base with another Host header.
	ask := func(base, host string) int {
		req := requestAt(t, base, http.MethodGet, "/v0/inbox", nil, byDevice(alice))
		req.Host = host
		req.Header.Set("X-Forwarded-Host", host)
		rec := httptest.NewRecorder()
		o.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	for _, base := range []string{"https://post.a.test", "https://POST.a.test.", "https://old.a.test:8443", "https://a.test"} {
		for _, host := range []string{"post.a.test", "127.0.0.1:8080", "elsewhere.test", ""} {
			if got := ask(base, host); got != http.StatusOK {
				t.Errorf("signed for %s, Host %q: %d", base, host, got)
			}
		}
	}
	for _, base := range []string{"https://old.a.test", "https://post.a.test:8443", "https://b.test", "http://a.test", loopback} {
		for _, host := range []string{"post.a.test", "b.test"} {
			if got := ask(base, host); got != http.StatusUnauthorized {
				t.Errorf("signed for %s, Host %q: %d", base, host, got)
			}
		}
	}
	for _, d := range []string{"old.a.test", "x.old.a.test", "post.a.test"} {
		if o.claimable(d) {
			t.Errorf("%s, a name of the API, can be claimed as a hosted domain", d)
		}
	}
}

// Requests without the host are taken from devices, identity keys and for
// the key history, and counted, until the operator refuses them.
func TestRequestsWithoutHost(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	address := url.PathEscape("alice@a.test")
	paths := []struct {
		name, path string
		old, named func(*http.Request, []byte) error
	}{
		{"device", "/v0/inbox", unnamedDevice(alice), byDevice(alice)},
		{"history", "/v0/kt/history/" + address, unnamedDevice(alice), byDevice(alice)},
		{"identity", "/v0/address/" + address, unnamed(dearpost.HeaderIdentity, "alice@a.test", alice.Device.Identity, w.clk.Now()), byIdentity(alice)},
	}
	metric := func() string {
		rec := httptest.NewRecorder()
		w.offices["a.test"].MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		for _, l := range strings.Split(rec.Body.String(), "\n") {
			if n, ok := strings.CutPrefix(l, "dearpost_requests_unnamed_host_total "); ok {
				return n
			}
		}
		return "none"
	}
	base := w.offices["a.test"].base
	for i, c := range paths {
		if got := statusSent(t, requestAt(t, base, http.MethodGet, c.path, nil, c.named), nil); got != http.StatusOK {
			t.Fatalf("%s: %d", c.name, got)
		}
		if got := metric(); got != fmt.Sprint(i) {
			t.Fatalf("%s: a request with the host was counted: %s", c.name, got)
		}
		if got := statusSent(t, requestAt(t, base, http.MethodGet, c.path, nil, c.old), nil); got != http.StatusOK {
			t.Fatalf("%s without the host: %d", c.name, got)
		}
		if got := metric(); got != fmt.Sprint(i+1) {
			t.Fatalf("%s: counted %s, want %d", c.name, got, i+1)
		}
	}
	w.restart("a.test", func(c *Config) { c.RequireSignedHost = true })
	for _, c := range paths {
		if got := statusSent(t, requestAt(t, base, http.MethodGet, c.path, nil, c.old), nil); got != http.StatusUnauthorized {
			t.Errorf("%s without the host, which is required: %d", c.name, got)
		}
		if got := statusSent(t, requestAt(t, base, http.MethodGet, c.path, nil, c.named), nil); got != http.StatusOK {
			t.Errorf("%s with the host: %d", c.name, got)
		}
	}
	if got := metric(); got != "0" {
		t.Errorf("refused requests were counted: %s", got)
	}
}

// However many hosts a failing request is tried with, it counts once
// against the network's limit.
func TestFailedRequestCountsOnce(t *testing.T) {
	w := newWorldCfg(t, func(c *Config) {
		c.OtherAPIs = []string{"https://one.test", "https://two.test", "https://three.test"}
	}, "a.test")
	alice := w.user("alice@a.test")
	stranger, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	base := w.offices["a.test"].base
	for i := range identityFailuresBurst + 1 {
		want := http.StatusUnauthorized
		if i == identityFailuresBurst {
			want = http.StatusTooManyRequests
		}
		got := getOwnAnswer(t, base, alice.Device.Address, asIdentity(t, alice.Device.Address, stranger, w.clk.Now()))
		if got.status != want {
			t.Fatalf("failure %d: %d, want %d", i+1, got.status, want)
		}
	}
}
