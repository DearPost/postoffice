package pushgw

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/pushgw/pushtest"
	"github.com/DearPost/protocol/go/dearpost"
)

func apnsConfig(f *pushtest.APNs, clk *clock) APNsConfig {
	// The gateway's own production transport, trusting the fake.
	c := newHTTP2Client()
	pool := x509.NewCertPool()
	pool.AddCert(f.Certificate())
	c.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	return APNsConfig{
		KeyPEM:        f.KeyPEM,
		KeyID:         f.KeyID,
		TeamID:        f.TeamID,
		Topics:        []string{"app.dearpost.ios", "app.dearpost.mac"},
		AllowSandbox:  true,
		ProductionURL: f.URL,
		SandboxURL:    f.URL + pushtest.SandboxPrefix,
		HTTPClient:    c,
		Now:           clk.Now,
	}
}

func TestAPNsDelivers(t *testing.T) {
	f := pushtest.NewAPNs(t)
	clk := newClock()
	a, err := NewAPNs(apnsConfig(f, clk))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tok := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if o := a.Send(ctx, Target{Platform: "apns", App: "app.dearpost.ios", Token: tok}); o.Result != Delivered {
		t.Fatalf("production: %+v", o)
	}
	if o := a.Send(ctx, Target{Platform: "apns", App: "app.dearpost.mac", Sandbox: true, Token: tok}); o.Result != Delivered {
		t.Fatalf("sandbox: %+v", o)
	}
	got := f.Pushes()
	if len(got) != 2 || got[0].Token != hex.EncodeToString(tok) || got[0].Sandbox || got[0].Topic != "app.dearpost.ios" || !got[1].Sandbox || got[1].Topic != "app.dearpost.mac" {
		t.Fatalf("pushes %+v", got)
	}
	if !a.Accepts("app.dearpost.ios", false) || a.Accepts("com.other.app", false) {
		t.Fatal("topic check")
	}
}

// The two notices, as Apple sees them: pushtest accepts only the exact
// payloads and headers. A notice does not outlive the letters it speaks of.
func TestAPNsNotices(t *testing.T) {
	f := pushtest.NewAPNs(t)
	clk := newClock()
	a, err := NewAPNs(apnsConfig(f, clk))
	if err != nil {
		t.Fatal(err)
	}
	for _, notice := range []string{"", dearpost.NoticeLetters, dearpost.NoticeSecurity} {
		if o := a.Send(context.Background(), Target{Platform: "apns", App: "app.dearpost.ios", Token: []byte{9}, Notice: notice}); o.Result != Delivered {
			t.Fatalf("%q: %+v", notice, o)
		}
		p := f.Pushes()
		got := p[len(p)-1]
		keep := 6 * 24 * time.Hour
		if notice == "" {
			keep = 7 * 24 * time.Hour
		}
		if got.Notice != notice || got.Expires != clk.Now().Add(keep).Unix() {
			t.Fatalf("%q: %+v", notice, got)
		}
	}
}

func TestAPNsProviderTokenLifetime(t *testing.T) {
	f := pushtest.NewAPNs(t)
	clk := newClock()
	a, _ := NewAPNs(apnsConfig(f, clk))
	ctx := context.Background()
	send := func() {
		t.Helper()
		if o := a.Send(ctx, Target{Platform: "apns", App: "app.dearpost.ios", Token: []byte{9}}); o.Result != Delivered {
			t.Fatalf("%+v", o)
		}
	}
	send()
	clk.Advance(49 * time.Minute)
	send()
	if n := f.ProviderTokens(); n != 1 {
		t.Fatalf("token reused within 50 minutes: %d tokens", n)
	}
	clk.Advance(2 * time.Minute)
	send()
	if n := f.ProviderTokens(); n != 2 {
		t.Fatalf("token not refreshed after 50 minutes: %d tokens", n)
	}
	if p := f.Pushes(); p[2].JWTIat != clk.Now().Unix() {
		t.Fatal("refreshed token carries the wrong iat")
	}

	// Apple says the token expired (clock skew): a token younger than 20
	// minutes is not replaced, an older one is, and the push is retried.
	expired := true
	f.SetAnswer(func(string) (int, string) {
		if expired {
			expired = false
			return http.StatusForbidden, pushtest.APNsError("ExpiredProviderToken")
		}
		return http.StatusOK, ""
	})
	clk.Advance(21 * time.Minute)
	send()
	if n := f.ProviderTokens(); n != 3 {
		t.Fatalf("expired token not replaced: %d tokens", n)
	}
	expired = true
	clk.Advance(time.Minute)
	if o := a.Send(ctx, Target{Platform: "apns", App: "app.dearpost.ios", Token: []byte{9}}); o.Result != Delivered {
		t.Fatalf("retry with the same young token: %+v", o)
	}
	if n := f.ProviderTokens(); n != 3 {
		t.Fatalf("young token replaced: %d tokens", n)
	}
}

func TestAPNsOutcomes(t *testing.T) {
	f := pushtest.NewAPNs(t)
	clk := newClock()
	a, _ := NewAPNs(apnsConfig(f, clk))
	unregistered := time.UnixMilli(1_799_999_000_123)
	cases := []struct {
		status int
		body   string
		want   Result
		minRA  time.Duration
		outage bool // fails for every device of the app
	}{
		{410, fmt.Sprintf(`{"reason":"Unregistered","timestamp":%d}`, unregistered.UnixMilli()), Gone, 0, false},
		{410, pushtest.APNsError("ExpiredToken"), Gone, 0, false},
		{400, pushtest.APNsError("BadDeviceToken"), Gone, 0, false},
		{400, pushtest.APNsError("DeviceTokenNotForTopic"), Gone, 0, false},
		{400, pushtest.APNsError("TopicDisallowed"), Failed, 0, true},
		{400, pushtest.APNsError("PayloadEmpty"), Failed, 0, true},
		{400, pushtest.APNsError("SomethingNew"), Failed, 0, false},
		{403, pushtest.APNsError("InvalidProviderToken"), Failed, 0, true},
		{413, pushtest.APNsError("PayloadTooLarge"), Failed, 0, true},
		{429, pushtest.APNsError("TooManyRequests"), Retry, 5 * time.Minute, false},
		{429, pushtest.APNsError("TooManyProviderTokenUpdates"), Retry, time.Minute, true},
		{500, pushtest.APNsError("InternalServerError"), Retry, 0, true},
		{503, pushtest.APNsError("ServiceUnavailable"), Retry, 0, true},
	}
	for _, c := range cases {
		f.SetAnswer(func(string) (int, string) { return c.status, c.body })
		o := a.Send(context.Background(), Target{Platform: "apns", App: "app.dearpost.ios", Token: []byte{7}})
		if o.Result != c.want || o.RetryAfter < c.minRA || o.Outage != c.outage {
			t.Errorf("%d %s: got %+v", c.status, c.body, o)
		}
		if strings.Contains(c.body, "timestamp") && !o.Since.Equal(unregistered) {
			t.Errorf("unregistered since %v", o.Since)
		}
	}
	// A push service that does not answer is a temporary failure.
	cfg := apnsConfig(f, clk)
	cfg.ProductionURL = "https://127.0.0.1:1"
	b, _ := NewAPNs(cfg)
	if o := b.Send(context.Background(), Target{Platform: "apns", App: "app.dearpost.ios", Token: []byte{7}}); o.Result != Retry || !o.Outage {
		t.Fatalf("unreachable: %+v", o)
	}
}

func TestAPNsConfigChecks(t *testing.T) {
	f := pushtest.NewAPNs(t)
	good := apnsConfig(f, newClock())
	for name, mutate := range map[string]func(*APNsConfig){
		"no key id": func(c *APNsConfig) { c.KeyID = "" },
		"no team":   func(c *APNsConfig) { c.TeamID = "" },
		"no topics": func(c *APNsConfig) { c.Topics = nil },
		"not PEM":   func(c *APNsConfig) { c.KeyPEM = []byte("nope") },
	} {
		c := good
		mutate(&c)
		if _, err := NewAPNs(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c := good
	c.AllowSandbox = false
	a, _ := NewAPNs(c)
	if a.Accepts("app.dearpost.ios", true) {
		t.Fatal("sandbox accepted while disabled")
	}
}

func fcmConfig(f *pushtest.FCM, clk *clock) FCMConfig {
	return FCMConfig{CredentialsJSON: f.Credentials, Apps: []string{"app.dearpost.android"}, Endpoint: f.URL, Now: clk.Now}
}

func TestFCMDelivers(t *testing.T) {
	f := pushtest.NewFCM(t)
	clk := newClock()
	p, err := NewFCM(fcmConfig(f, clk))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tg := Target{Platform: "fcm", App: "app.dearpost.android", Token: []byte("tok:abc")}
	for range 3 {
		if o := p.Send(ctx, tg); o.Result != Delivered {
			t.Fatalf("%+v", o)
		}
	}
	if got := f.Pushes(); len(got) != 3 || got[0].Token != "tok:abc" || got[0].App != "app.dearpost.android" {
		t.Fatalf("pushes %+v", got)
	}
	if n := f.TokenFetches(); n != 1 {
		t.Fatalf("access token fetched %d times", n)
	}
	// The access token lives an hour and is replaced five minutes early.
	clk.Advance(53 * time.Minute)
	p.Send(ctx, tg)
	if n := f.TokenFetches(); n != 1 {
		t.Fatalf("token replaced too early: %d", n)
	}
	clk.Advance(2 * time.Minute)
	p.Send(ctx, tg)
	if n := f.TokenFetches(); n != 2 {
		t.Fatalf("token not replaced: %d", n)
	}
	// A revoked access token is dropped and the message sent again.
	f.RevokeAccessTokens()
	if o := p.Send(ctx, tg); o.Result != Delivered {
		t.Fatalf("after revocation: %+v", o)
	}
	if n := f.TokenFetches(); n != 3 {
		t.Fatalf("revoked token not replaced: %d", n)
	}
	if p.Accepts("app.dearpost.android", true) || p.Accepts("com.other", false) || !p.Accepts("app.dearpost.android", false) {
		t.Fatal("app check")
	}
}

// An Android app shows its own notification, so it always gets an empty
// push; only a security notice is urgent enough to end the phone's sleep.
func TestFCMNotices(t *testing.T) {
	f := pushtest.NewFCM(t)
	p, err := NewFCM(fcmConfig(f, newClock()))
	if err != nil {
		t.Fatal(err)
	}
	for _, notice := range []string{"", dearpost.NoticeLetters, dearpost.NoticeSecurity} {
		if o := p.Send(context.Background(), Target{Platform: "fcm", App: "app.dearpost.android", Token: []byte("t"), Notice: notice}); o.Result != Delivered {
			t.Fatalf("%q: %+v", notice, o)
		}
		if got := f.Pushes(); got[len(got)-1].High != (notice == dearpost.NoticeSecurity) {
			t.Fatalf("%q: %+v", notice, got[len(got)-1])
		}
	}
}

func TestFCMOneTokenFetchForManySenders(t *testing.T) {
	f := pushtest.NewFCM(t)
	clk := newClock()
	p, _ := NewFCM(fcmConfig(f, clk))
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			tg := Target{Platform: "fcm", App: "app.dearpost.android", Token: fmt.Appendf(nil, "tok:%d", i)}
			if o := p.Send(context.Background(), tg); o.Result != Delivered {
				t.Errorf("%+v", o)
			}
		})
	}
	wg.Wait()
	if n := f.TokenFetches(); n != 1 {
		t.Fatalf("%d token fetches for one expiry", n)
	}
}

func TestFCMTokenEndpointDown(t *testing.T) {
	f := pushtest.NewFCM(t)
	clk := newClock()
	p, _ := NewFCM(fcmConfig(f, clk))
	f.SetTokenStatus(http.StatusInternalServerError)
	tg := Target{Platform: "fcm", App: "app.dearpost.android", Token: []byte("t")}
	for range 5 {
		if o := p.Send(context.Background(), tg); o.Result != Retry || o.RetryAfter < time.Minute || !o.Outage {
			t.Fatalf("%+v", o)
		}
	}
	if n := f.TokenFetches(); n != 1 {
		t.Fatalf("failing endpoint asked %d times within the backoff", n)
	}
	f.SetTokenStatus(0)
	clk.Advance(fcmTokenBackoff)
	if o := p.Send(context.Background(), tg); o.Result != Delivered {
		t.Fatalf("after recovery: %+v", o)
	}
}

func TestFCMOutcomes(t *testing.T) {
	f := pushtest.NewFCM(t)
	clk := newClock()
	p, _ := NewFCM(fcmConfig(f, clk))
	cases := []struct {
		status int
		body   string
		want   Result
		outage bool
	}{
		{404, pushtest.FCMError(404, "UNREGISTERED", "Requested entity was not found."), Gone, false},
		{403, pushtest.FCMError(403, "SENDER_ID_MISMATCH", "SenderId mismatch"), Gone, false},
		{400, pushtest.FCMError(400, "INVALID_ARGUMENT", "The registration token is not a valid FCM registration token"), Gone, false},
		{400, pushtest.FCMError(400, "INVALID_ARGUMENT", "Invalid value at 'message.android.ttl'"), Failed, false},
		{429, pushtest.FCMError(429, "QUOTA_EXCEEDED", "quota"), Retry, false},
		{503, pushtest.FCMError(503, "UNAVAILABLE", "try later"), Retry, true},
		{500, pushtest.FCMError(500, "INTERNAL", "oops"), Retry, true},
		{401, pushtest.FCMError(401, "THIRD_PARTY_AUTH_ERROR", "apns"), Failed, false},
		{403, pushtest.FCMError(403, "PERMISSION_DENIED", "no rights"), Failed, true},
		{404, `{"error":{"code":404,"status":"NOT_FOUND"}}`, Failed, false},
	}
	for _, c := range cases {
		f.SetAnswer(func(string) (int, string) { return c.status, c.body })
		o := p.Send(context.Background(), Target{Platform: "fcm", App: "app.dearpost.android", Token: []byte("x")})
		if o.Result != c.want || o.Outage != c.outage {
			t.Errorf("%d %s: got %+v", c.status, c.body, o)
		}
	}
}
