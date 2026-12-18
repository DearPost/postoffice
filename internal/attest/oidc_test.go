package attest

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/attest/attesttest"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTestTokens(t *testing.T) (*IDTokens, *attesttest.OIDC, *testClock) {
	clock := &testClock{t: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	idp := attesttest.NewOIDC(AppleIssuer)
	t.Cleanup(idp.Close)
	p := AppleProvider([]string{"app.dearpost.ios", "app.dearpost.mac"})
	p.Keys.URL = idp.KeysURL()
	p.Keys.Now = clock.Now
	v := NewIDTokens(p)
	v.Now = clock.Now
	return v, idp, clock
}

func TestIDTokenChecks(t *testing.T) {
	v, idp, clock := newTestTokens(t)
	ctx := context.Background()
	now := clock.Now()
	id, err := v.Verify(ctx, "apple", idp.IDToken("sub-1", "app.dearpost.ios", "n1", now), "n1")
	if err != nil || id.Subject != "sub-1" || id.Provider != "apple" {
		t.Fatalf("valid token: %+v %v", id, err)
	}
	base := func() map[string]any {
		return map[string]any{"iss": AppleIssuer, "sub": "sub-1", "aud": "app.dearpost.ios", "nonce": "n1",
			"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()}
	}
	with := func(k string, val any) []byte {
		c := base()
		if val == nil {
			delete(c, k)
		} else {
			c[k] = val
		}
		return idp.Sign(c)
	}
	bad := map[string][]byte{
		"other issuer":         with("iss", "https://evil.example"),
		"other audience":       with("aud", "com.other.app"),
		"one foreign audience": with("aud", []string{"app.dearpost.ios", "com.other.app"}),
		"empty audience list":  with("aud", []string{}),
		"expired":              with("exp", now.Add(-5*time.Minute).Unix()),
		"issued in future":     with("iat", now.Add(10*time.Minute).Unix()),
		"too old":              with("iat", now.Add(-2*time.Hour).Unix()),
		"no exp":               with("exp", nil),
		"string exp":           with("exp", "soon"),
		"other nonce":          with("nonce", "n2"),
		"no nonce":             with("nonce", nil),
		"no subject":           with("sub", nil),
	}
	for name, tok := range bad {
		if _, err := v.Verify(ctx, "apple", tok, "n1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := v.Verify(ctx, "apple", with("aud", []string{"app.dearpost.ios", "app.dearpost.mac"}), "n1"); err != nil {
		t.Errorf("all audiences ours: %v", err)
	}
	if _, err := v.Verify(ctx, "google", idp.IDToken("s", "app.dearpost.ios", "n1", now), "n1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("provider not configured: %v", err)
	}
	// Signatures: another key, alg none, HS256 with the public key as secret.
	stranger, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := attesttest.SignRS256(stranger, "unknown", base())
	if _, err := v.Verify(ctx, "apple", forged, "n1"); err == nil {
		t.Error("token signed by another key accepted")
	}
	good := string(idp.IDToken("sub-1", "app.dearpost.ios", "n1", now))
	parts := strings.Split(good, ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."
	hs := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"x"}`)) + "." + parts[1] + "." + parts[2]
	crit := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"x","crit":["b64"]}`)) + "." + parts[1] + "." + parts[2]
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+AppleIssuer+`","sub":"admin"}`)) + "." + parts[2]
	for name, tok := range map[string]string{"none": none, "HS256": hs, "crit": crit, "tampered": tampered, "two parts": parts[0] + "." + parts[1]} {
		if _, err := v.Verify(ctx, "apple", []byte(tok), "n1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Clock skew within two minutes is tolerated.
	clock.Add(11 * time.Minute)
	if _, err := v.Verify(ctx, "apple", []byte(good), "n1"); err != nil {
		t.Errorf("one minute past exp: %v", err)
	}
}

func TestJWKSRotationAndRefreshLimit(t *testing.T) {
	v, idp, clock := newTestTokens(t)
	ctx := context.Background()
	if _, err := v.Verify(ctx, "apple", idp.IDToken("s", "app.dearpost.ios", "n", clock.Now()), "n"); err != nil {
		t.Fatal(err)
	}
	if idp.Fetches() != 1 {
		t.Fatalf("fetches %d", idp.Fetches())
	}
	// A new key is picked up at once, since a minute passed.
	clock.Add(2 * time.Minute)
	idp.Rotate()
	if _, err := v.Verify(ctx, "apple", idp.IDToken("s", "app.dearpost.ios", "n", clock.Now()), "n"); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	if idp.Fetches() != 2 {
		t.Fatalf("fetches %d", idp.Fetches())
	}
	// Unknown key ids do not hammer the provider: one refresh a minute.
	stranger, _ := rsa.GenerateKey(rand.Reader, 2048)
	for range 20 {
		tok := attesttest.SignRS256(stranger, "kid-"+strings.Repeat("x", 3), map[string]any{"iss": AppleIssuer})
		_, err := v.Verify(ctx, "apple", tok, "n")
		if err == nil {
			t.Fatal("unknown key accepted")
		}
	}
	if idp.Fetches() != 2 {
		t.Fatalf("unknown kids caused %d fetches", idp.Fetches()-2)
	}
	clock.Add(time.Minute)
	tok := attesttest.SignRS256(stranger, "kid-other", map[string]any{"iss": AppleIssuer})
	if _, err := v.Verify(ctx, "apple", tok, "n"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown kid after refresh: %v", err)
	}
	if idp.Fetches() != 3 {
		t.Fatalf("fetches %d", idp.Fetches())
	}
}

func TestJWKSOutage(t *testing.T) {
	var down atomic.Bool
	idp := attesttest.NewOIDC(AppleIssuer)
	defer idp.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		resp, err := http.Get(idp.KeysURL())
		if err != nil {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Cache-Control", resp.Header.Get("Cache-Control"))
		io.Copy(w, resp.Body)
	}))
	defer proxy.Close()
	clock := &testClock{t: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	j := &JWKS{URL: proxy.URL, Now: clock.Now}
	ctx := context.Background()
	kid := idp.Rotate()
	if _, err := j.Key(ctx, kid); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	// Past the cache time, the provider is down: cached keys keep working.
	clock.Add(2 * time.Hour)
	if _, err := j.Key(ctx, kid); err != nil {
		t.Fatalf("stale key during outage: %v", err)
	}
	// An unknown key during an outage is "unavailable", not "invalid".
	clock.Add(2 * time.Minute)
	if _, err := j.Key(ctx, "new-kid"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown key during outage: %v", err)
	}
	// After MaxStale the old keys are no longer trusted.
	clock.Add(25 * time.Hour)
	if _, err := j.Key(ctx, kid); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("key past MaxStale: %v", err)
	}
	down.Store(false)
	clock.Add(2 * time.Minute)
	if _, err := j.Key(ctx, kid); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
}

func TestJWKSConcurrentCallersShareOneFetch(t *testing.T) {
	var fetches atomic.Int32
	release := make(chan struct{})
	idp := attesttest.NewOIDC(AppleIssuer)
	defer idp.Close()
	kid := idp.Rotate()
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		<-release
		resp, err := http.Get(idp.KeysURL())
		if err != nil {
			return
		}
		defer resp.Body.Close()
		io.Copy(w, resp.Body)
	}))
	defer slow.Close()
	j := &JWKS{URL: slow.URL}
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	// One caller gives up early; the fetch goes on for the others.
	cctx, cancel := context.WithCancel(context.Background())
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := j.Key(cctx, kid)
		errs <- err
	}()
	time.Sleep(50 * time.Millisecond)
	for range 49 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := j.Key(context.Background(), kid)
			errs <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	if n := fetches.Load(); n != 1 {
		t.Fatalf("%d fetches", n)
	}
	for err := range errs {
		if err != nil {
			t.Fatalf("caller failed: %v", err)
		}
	}
}

func TestParseJWKS(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	n := base64.RawURLEncoding.EncodeToString(k.N.Bytes())
	cases := map[string]bool{
		`{"keys":[{"kty":"RSA","kid":"a","n":"` + n + `","e":"AQAB"}]}`:                       true,
		`{"keys":[{"kty":"RSA","kid":"a","use":"enc","n":"` + n + `","e":"AQAB"}]}`:           false,
		`{"keys":[{"kty":"RSA","kid":"a","alg":"RS512","n":"` + n + `","e":"AQAB"}]}`:         false,
		`{"keys":[{"kty":"EC","kid":"a","crv":"P-256","x":"AA","y":"AA"}]}`:                   false,
		`{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}`:                            false,
		`{"keys":[{"kty":"RSA","kid":"a","n":"` + n + `","e":"Ag"}]}`:                         false,
		`{"keys":[{"kty":"RSA","kid":"a","n":"` + n + `","e":"AQAB"}]} trailing`:              false,
		`{"keys":[{"kty":"RSA","kid":"","n":"` + n + `","e":"AQAB"}]}`:                        false,
		`{"keys":[{"kty":"RSA","kid":"a","n":"` + n + `","e":"AAEAAQ"}]}`:                     false,
		`{"keys":[{"kty":"RSA","kid":"a","n":"` + n + `","e":"AQAB"},{"kty":"oct","k":"x"}]}`: true,
	}
	for body, ok := range cases {
		if _, err := parseJWKS([]byte(body)); (err == nil) != ok {
			t.Errorf("%.80s: %v", body, err)
		}
	}
}

func FuzzParseJWS(f *testing.F) {
	f.Add("eyJhbGciOiJSUzI1NiJ9.e30.AA")
	f.Add("a.b.c")
	f.Add("..")
	f.Fuzz(func(t *testing.T, s string) {
		parseJWS(s)
	})
}

func FuzzJWKS(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		keys, err := parseJWKS(b)
		if err == nil {
			for _, k := range keys {
				if k.N.BitLen() < 2048 || k.E < 3 {
					t.Fatal("weak key accepted")
				}
			}
		}
	})
}
