package pushgw

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/outgoing"
	"github.com/DearPost/protocol/go/dearpost"
)

// FCM endpoints and OAuth2 scope.
const (
	FCMEndpoint = "https://fcm.googleapis.com"
	fcmTokenURL = "https://oauth2.googleapis.com/token"
	fcmScope    = "https://www.googleapis.com/auth/firebase.messaging"
	// Access tokens live an hour. Replace one five minutes before it ends.
	fcmTokenMargin = 5 * time.Minute
	// After the token endpoint fails, wait this long before asking again,
	// so a failing endpoint does not get a request per signal.
	fcmTokenBackoff = 10 * time.Second
	// A device that is offline gets the last signal when it comes back,
	// for as long as letters wait for it at the post office.
	fcmTTL = 7 * 24 * time.Hour
)

// Android devices get data messages with normal priority (PROTOCOL.md,
// section 11.7). A data message wakes the app's messaging service without
// showing anything. Normal priority is delivered at once to an awake device
// and in the next maintenance window to a dozing one, which is soon enough:
// letters are shown only at the delivery hour. High priority is meant for
// messages that show a notification at once; Android lowers the priority of
// apps whose high-priority messages show nothing. The one exception is a
// warning about the person's address (dearpost.NoticeSecurity): the app
// shows it at once, so its message has high priority and wakes a dozing
// device. The message is the same, so nothing in it tells the two apart.
// Android delivers data messages to an app swiped away, so letters that
// waited a day need no text here: the app fetches and shows them itself.
// The collapse key keeps only the newest signal for a device that is
// offline.

// FCMConfig configures delivery to Android devices through the FCM HTTP v1
// API with a service account.
type FCMConfig struct {
	CredentialsJSON []byte   // the service account key file
	Apps            []string // Android package names allowed to register

	Endpoint   string       // default FCMEndpoint
	TokenURL   string       // default: token_uri from the credentials
	HTTPClient *http.Client // default: 15 s timeout
	Now        func() time.Time
}

type serviceAccount struct {
	Type         string `json:"type"`
	ProjectID    string `json:"project_id"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ClientEmail  string `json:"client_email"`
	TokenURI     string `json:"token_uri"`
}

// FCM sends data messages through Firebase Cloud Messaging.
type FCM struct {
	cfg FCMConfig
	sa  serviceAccount
	key *rsa.PrivateKey

	mu       sync.Mutex
	access   string
	expires  time.Time
	fetching chan struct{} // closed when the running token fetch ends
	failedAt time.Time
}

// NewFCM checks the configuration and parses the service account.
func NewFCM(cfg FCMConfig) (*FCM, error) {
	var sa serviceAccount
	if err := json.Unmarshal(cfg.CredentialsJSON, &sa); err != nil {
		return nil, errors.New("pushgw: FCM credentials are not a service account key")
	}
	if sa.Type != "service_account" || sa.ProjectID == "" || sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, errors.New("pushgw: FCM credentials are not a service account key")
	}
	if len(cfg.Apps) == 0 {
		return nil, errors.New("pushgw: FCM needs at least one app package name")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return nil, errors.New("pushgw: FCM private key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("pushgw: FCM private key must be RSA")
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = FCMEndpoint
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = sa.TokenURI
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = fcmTokenURL
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = outgoing.Client(15 * time.Second)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &FCM{cfg: cfg, sa: sa, key: rk}, nil
}

// Accepts reports whether the package is one of ours. FCM has no sandbox.
func (f *FCM) Accepts(app string, sandbox bool) bool {
	return !sandbox && contains(f.cfg.Apps, app)
}

var errTokenBackoff = errors.New("pushgw: FCM token endpoint failed recently")

// token returns a valid OAuth2 access token. One caller at a time fetches a
// new one with a signed service-account assertion (RFC 7523); the others
// wait for it or for their context.
func (f *FCM) token(ctx context.Context) (string, error) {
	for {
		f.mu.Lock()
		now := f.cfg.Now()
		if f.access != "" && now.Before(f.expires.Add(-fcmTokenMargin)) {
			tok := f.access
			f.mu.Unlock()
			return tok, nil
		}
		if wait := f.fetching; wait != nil {
			f.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		if !f.failedAt.IsZero() && now.Sub(f.failedAt) < fcmTokenBackoff && now.Sub(f.failedAt) >= 0 {
			f.mu.Unlock()
			return "", errTokenBackoff
		}
		done := make(chan struct{})
		f.fetching = done
		f.mu.Unlock()

		tok, ttl, err := f.fetchToken(ctx)

		f.mu.Lock()
		if err == nil {
			f.access, f.expires, f.failedAt = tok, now.Add(ttl), time.Time{}
		} else if ctx.Err() == nil {
			f.failedAt = now
		}
		f.fetching = nil
		close(done)
		f.mu.Unlock()
		return tok, err
	}
}

func (f *FCM) fetchToken(ctx context.Context) (string, time.Duration, error) {
	now := f.cfg.Now()
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": f.sa.PrivateKeyID})
	claims, _ := json.Marshal(map[string]any{
		"iss":   f.sa.ClientEmail,
		"scope": fcmScope,
		"aud":   f.cfg.TokenURL,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	signing := b64url(hdr) + "." + b64url(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", 0, err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {signing + "." + b64url(sig)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := f.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", 0, errors.New("pushgw: FCM token endpoint answered " + strconv.Itoa(resp.StatusCode))
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" || tr.ExpiresIn <= 0 || !strings.EqualFold(tr.TokenType, "Bearer") {
		return "", 0, errors.New("pushgw: bad answer from the FCM token endpoint")
	}
	return tr.AccessToken, time.Duration(tr.ExpiresIn) * time.Second, nil
}

// dropToken forgets an access token that FCM refused.
func (f *FCM) dropToken(old string) {
	f.mu.Lock()
	if f.access == old {
		f.access = ""
	}
	f.mu.Unlock()
}

type fcmMessage struct {
	Message fcmInner `json:"message"`
}

type fcmInner struct {
	Token   string            `json:"token"`
	Data    map[string]string `json:"data"`
	Android fcmAndroid        `json:"android"`
}

type fcmAndroid struct {
	Priority              string `json:"priority"`
	TTL                   string `json:"ttl"`
	CollapseKey           string `json:"collapse_key"`
	RestrictedPackageName string `json:"restricted_package_name"`
}

// fcmBody builds the message for a device. Its data is a constant: nothing
// in it says who wrote, or that anyone did.
func fcmBody(t Target) []byte {
	priority := "NORMAL"
	if t.Notice == dearpost.NoticeSecurity {
		priority = "HIGH"
	}
	b, _ := json.Marshal(fcmMessage{Message: fcmInner{
		Token: string(t.Token),
		Data:  map[string]string{"dearpost": "check"},
		Android: fcmAndroid{
			Priority:              priority,
			TTL:                   strconv.FormatInt(int64(fcmTTL/time.Second), 10) + "s",
			CollapseKey:           "dearpost",
			RestrictedPackageName: t.App,
		},
	}})
	return b
}

// Send delivers a data message.
func (f *FCM) Send(ctx context.Context, t Target) Outcome {
	out := f.send(ctx, t)
	if out.Reason == "UNAUTHENTICATED" {
		out = f.send(ctx, t) // the refused access token was dropped; one more try
	}
	return out
}

func (f *FCM) send(ctx context.Context, t Target) Outcome {
	tok, err := f.token(ctx)
	if err != nil {
		return Outcome{Result: Retry, RetryAfter: time.Minute, Reason: "oauth", Outage: true}
	}
	u := f.cfg.Endpoint + "/v1/projects/" + url.PathEscape(f.sa.ProjectID) + "/messages:send"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(fcmBody(t)))
	if err != nil {
		return Outcome{Result: Failed, Reason: "request"}
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.cfg.HTTPClient.Do(req)
	if err != nil {
		return Outcome{Result: Retry, Reason: "network", Outage: true}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode == http.StatusOK {
		return Outcome{Result: Delivered}
	}
	var e struct {
		Error struct {
			Status  string `json:"status"`
			Message string `json:"message"`
			Details []struct {
				Type      string `json:"@type"`
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	json.Unmarshal(body, &e)
	code := e.Error.Status
	for _, d := range e.Error.Details {
		if strings.HasSuffix(d.Type, "google.firebase.fcm.v1.FcmError") && d.ErrorCode != "" {
			code = d.ErrorCode
		}
	}
	if resp.StatusCode == http.StatusUnauthorized && code != "THIRD_PARTY_AUTH_ERROR" {
		f.dropToken(tok)
		code = "UNAUTHENTICATED"
	}
	return fcmOutcome(resp.StatusCode, code, e.Error.Message, parseRetryAfter(resp.Header))
}

// fcmOutcome maps an FCM error to what the gateway does with it. See
// "ErrorCode" in the FCM HTTP v1 reference and "Manage FCM registration
// tokens".
func fcmOutcome(status int, code, message string, retryAfter time.Duration) Outcome {
	o := Outcome{Reason: code, RetryAfter: retryAfter}
	switch code {
	case "UNREGISTERED", "SENDER_ID_MISMATCH":
		o.Result = Gone
	case "INVALID_ARGUMENT":
		// Firebase reports an invalid registration token this way, but also
		// a malformed message. Only the first is about the device; treating
		// a bug in the message as dead tokens would unregister everyone.
		if strings.Contains(strings.ToLower(message), "registration token") {
			o.Result = Gone
		} else {
			o.Result = Failed
		}
	case "QUOTA_EXCEEDED":
		o.Result, o.RetryAfter = Retry, max(retryAfter, time.Minute)
	case "UNAVAILABLE", "INTERNAL":
		o.Result, o.Outage = Retry, true
	case "UNAUTHENTICATED":
		// Even a fresh access token was refused.
		o.Result, o.RetryAfter, o.Outage = Retry, max(retryAfter, time.Minute), true
	case "THIRD_PARTY_AUTH_ERROR":
		// The APNs or web push credentials in Firebase. They matter only for
		// tokens of such devices, and whoever signals chooses the tokens, so
		// this never counts as an outage of the whole app.
		o.Result = Failed
	case "PERMISSION_DENIED":
		// The service account's rights: the same for every device.
		o.Result, o.Outage = Failed, true
	default:
		// A 404 without UNREGISTERED is a wrong project or URL, not a dead
		// token.
		switch {
		case status == http.StatusTooManyRequests:
			o.Result, o.RetryAfter = Retry, max(retryAfter, time.Minute)
		case status >= 500:
			o.Result, o.Outage = Retry, true
		default:
			o.Result = Failed
		}
	}
	if o.Reason == "" {
		o.Reason = strconv.Itoa(status)
	}
	return o
}
