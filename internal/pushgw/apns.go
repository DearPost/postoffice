package pushgw

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// APNs endpoints.
const (
	APNsProduction = "https://api.push.apple.com"
	APNsSandbox    = "https://api.sandbox.push.apple.com"
)

// Apple devices get background notifications (PROTOCOL.md, section 11.7):
// "content-available" with no alert, sound or badge, push type background,
// priority 5. The app wakes for about 30 seconds, fetches its envelopes and
// schedules one local notification for the user's delivery hour. iOS
// throttles such pushes (Apple asks for no more than two or three an hour,
// which the gateway's window enforces) and may delay them, which suits
// letters: nothing is shown before the delivery hour anyway.
//
// An alert is shown when it arrives, which would break the delivery hour
// and tell the user that someone wrote. The only way to hide it is a
// Notification Service Extension that suppresses it, which Apple allows only
// with the notification filtering entitlement, and which shows the alert
// anyway when the extension runs out of time or memory. So a push is never
// an alert, with two exceptions. Both are for what iOS does not do: it
// delivers no background push to an app the person swiped away, so such a
// person would learn of nothing until they open the app by themselves.
//
//   - NoticeLetters: a letter waited a day and no device of the address
//     fetched it. By then every delivery hour of any schedule has passed, so
//     the alert is not ahead of one. It has no sound and lights no screen.
//   - NoticeSecurity: a warning about the person's address that this device
//     has not fetched. It is the one thing that comes at once and with a
//     sound.
//
// Their texts are in the app (loc-key), in the person's language. The push
// carries nothing: not who wrote, how many letters wait, or for which
// address. Only an app that says it has the texts gets them (Target.Texts),
// only its post office asks for them, one that the directory lists
// (Gateway.noticeOf), and the gateway bounds how many a person sees
// (sender.allowNotice).
type apnsPush struct {
	pushType string
	priority string
	collapse string // apns-collapse-id: a newer one replaces it on the device; "" for none
	payload  []byte
	expires  time.Duration
}

var apnsPushes = map[string]apnsPush{
	"": {pushType: "background", priority: "5", // 5 is required for background notifications
		payload: []byte(`{"aps":{"content-available":1}}`), expires: apnsSignalExpires},
	dearpost.NoticeLetters: {pushType: "alert", priority: "5", collapse: "waiting",
		payload: []byte(`{"aps":{"alert":{"title-loc-key":"push.waiting.title","loc-key":"push.waiting.body"},"interruption-level":"passive","content-available":1}}`), expires: noticeExpires},
	dearpost.NoticeSecurity: {pushType: "alert", priority: "10", collapse: "security",
		payload: []byte(`{"aps":{"alert":{"title-loc-key":"push.security.title","loc-key":"push.security.body"},"interruption-level":"active","sound":"default","content-available":1}}`), expires: noticeExpires},
}

// APNsConfig configures delivery to Apple devices with token-based
// authentication (a .p8 key from the Apple developer account).
type APNsConfig struct {
	KeyPEM       []byte   // the .p8 signing key, PKCS#8 PEM
	KeyID        string   // its key id
	TeamID       string   // the developer team id
	Topics       []string // bundle ids of the apps (iOS, macOS) allowed to register
	AllowSandbox bool     // accept development-environment tokens

	ProductionURL string       // default APNsProduction
	SandboxURL    string       // default APNsSandbox
	HTTPClient    *http.Client // default: HTTP/2 client with a 15 s timeout
	Now           func() time.Time
}

const (
	// Apple rejects provider tokens older than one hour and refuses new
	// ones more often than every 20 minutes. Replace the token after 50.
	apnsTokenRefresh = 50 * time.Minute
	apnsTokenMinAge  = 20 * time.Minute
	// A device that is offline gets the last signal when it comes back,
	// for as long as letters wait for it at the post office.
	apnsSignalExpires = 7 * 24 * time.Hour
	// A notice says that something waits, and a letter goes back on day 7,
	// a day after the earliest notice: one that arrived later would lie.
	noticeExpires = 6 * 24 * time.Hour
)

// APNs sends notifications over HTTP/2.
type APNs struct {
	cfg APNsConfig
	key *ecdsa.PrivateKey

	mu       sync.Mutex
	jwt      string
	issuedAt time.Time
}

// NewAPNs checks the configuration and parses the signing key.
func NewAPNs(cfg APNsConfig) (*APNs, error) {
	if cfg.KeyID == "" || cfg.TeamID == "" || len(cfg.Topics) == 0 {
		return nil, errors.New("pushgw: APNs needs a key id, a team id and at least one topic")
	}
	block, _ := pem.Decode(cfg.KeyPEM)
	if block == nil {
		return nil, errors.New("pushgw: APNs key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("pushgw: APNs key must be an ECDSA P-256 key")
	}
	if cfg.ProductionURL == "" {
		cfg.ProductionURL = APNsProduction
	}
	if cfg.SandboxURL == "" {
		cfg.SandboxURL = APNsSandbox
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newHTTP2Client()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &APNs{cfg: cfg, key: ek}, nil
}

func newHTTP2Client() *http.Client {
	t := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     10 * time.Minute,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP2(true) // APNs speaks HTTP/2 only
	return &http.Client{Transport: t, Timeout: 15 * time.Second}
}

// Accepts reports whether the topic is one of ours.
func (a *APNs) Accepts(app string, sandbox bool) bool {
	return contains(a.cfg.Topics, app) && (!sandbox || a.cfg.AllowSandbox)
}

// providerToken returns the cached ES256 provider token. It makes a new one
// when the cached one is older than apnsTokenRefresh, or when force is set
// and the cached one is at least apnsTokenMinAge old.
func (a *APNs) providerToken(force bool) (string, error) {
	now := a.cfg.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	age := now.Sub(a.issuedAt)
	if a.jwt != "" && age >= 0 && age < apnsTokenRefresh && !(force && age >= apnsTokenMinAge) {
		return a.jwt, nil
	}
	hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.cfg.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": a.cfg.TeamID, "iat": now.Unix()})
	signing := b64url(hdr) + "." + b64url(claims)
	digest := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64) // JWS ES256: r || s, 32 bytes each
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	a.jwt = signing + "." + b64url(sig)
	a.issuedAt = now
	return a.jwt, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Send delivers a push: t.Notice, or a background notification.
func (a *APNs) Send(ctx context.Context, t Target) Outcome {
	out := a.send(ctx, t, false)
	if out.Reason == "ExpiredProviderToken" {
		out = a.send(ctx, t, true)
	}
	return out
}

func (a *APNs) send(ctx context.Context, t Target, forceToken bool) Outcome {
	jwt, err := a.providerToken(forceToken)
	if err != nil {
		return Outcome{Result: Failed, Reason: "provider-key", Outage: true}
	}
	base := a.cfg.ProductionURL
	if t.Sandbox {
		base = a.cfg.SandboxURL
	}
	push := apnsPushes[t.Notice]
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+hex.EncodeToString(t.Token), bytes.NewReader(push.payload))
	if err != nil {
		return Outcome{Result: Failed, Reason: "request"}
	}
	now := a.cfg.Now()
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("apns-push-type", push.pushType)
	req.Header.Set("apns-priority", push.priority)
	if push.collapse != "" {
		req.Header.Set("apns-collapse-id", push.collapse)
	}
	req.Header.Set("apns-topic", t.App)
	req.Header.Set("apns-expiration", strconv.FormatInt(now.Add(push.expires).Unix(), 10))
	req.Header.Set("content-type", "application/json")
	resp, err := a.cfg.HTTPClient.Do(req)
	if err != nil {
		return Outcome{Result: Retry, Reason: "network", Outage: true}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode == http.StatusOK {
		return Outcome{Result: Delivered}
	}
	var e struct {
		Reason    string `json:"reason"`
		Timestamp int64  `json:"timestamp"` // 410: milliseconds since the epoch
	}
	json.Unmarshal(body, &e)
	o := apnsOutcome(resp.StatusCode, e.Reason, parseRetryAfter(resp.Header))
	if o.Result == Gone && e.Timestamp > 0 {
		o.Since = time.UnixMilli(e.Timestamp)
	}
	return o
}

// apnsAppWide are the APNs 400 reasons that are about the request the gateway
// builds or the app's topic, never about the device token.
var apnsAppWide = map[string]bool{
	"BadCollapseId": true, "BadExpirationDate": true, "BadMessageId": true, "BadPriority": true,
	"BadTopic": true, "DuplicateHeaders": true, "InvalidPushType": true, "MissingTopic": true,
	"PayloadEmpty": true, "TopicDisallowed": true,
}

// apnsOutcome maps an APNs error to what the gateway does with it. See
// "Handling notification responses from APNs" in Apple's documentation.
func apnsOutcome(status int, reason string, retryAfter time.Duration) Outcome {
	o := Outcome{Reason: reason, RetryAfter: retryAfter}
	switch {
	case status == http.StatusGone: // Unregistered, ExpiredToken
		o.Result = Gone
	case status == http.StatusBadRequest && (reason == "BadDeviceToken" || reason == "DeviceTokenNotForTopic"):
		o.Result = Gone
	case status == http.StatusForbidden && reason == "ExpiredProviderToken":
		o.Result, o.Outage = Retry, true // even a fresh provider token was refused
	case status == http.StatusTooManyRequests && reason == "TooManyProviderTokenUpdates":
		o.Result, o.RetryAfter, o.Outage = Retry, max(retryAfter, time.Minute), true
	case status == http.StatusTooManyRequests:
		// Too many notifications to this device token in a row.
		o.Result, o.RetryAfter = Retry, max(retryAfter, 5*time.Minute)
	case status >= 500:
		o.Result, o.Outage = Retry, true // InternalServerError, ServiceUnavailable, Shutdown
	default:
		// InvalidProviderToken, BadCertificate, TopicDisallowed, BadTopic,
		// BadPriority, PayloadTooLarge and the like: the operator must fix
		// the key or the configuration, or the gateway has a bug.
		o.Result = Failed
		// These fail for every device of the app. Errors not listed may
		// depend on the token, which the sender of a signal chooses, so
		// they must not stop pushes for everyone.
		o.Outage = status == http.StatusForbidden || status == http.StatusNotFound ||
			status == http.StatusMethodNotAllowed || status == http.StatusRequestEntityTooLarge ||
			apnsAppWide[reason]
	}
	if o.Reason == "" {
		o.Reason = strconv.Itoa(status)
	}
	return o
}
