// Package pushtest has fake Apple and Google push services for tests, and a
// post office directory. The push services check every request the way Apple
// and Google document it and record what arrived.
package pushtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/outgoing"
)

// SandboxPrefix is the path prefix under which the fake APNs plays the
// development environment.
const SandboxPrefix = "/sandbox"

// APNsPush is one notification the fake APNs accepted.
type APNsPush struct {
	Token   string // hex
	Sandbox bool
	Topic   string
	Notice  string // "letters" or "security" for an alert, "" for a background push
	Expires int64  // apns-expiration
	JWTIat  int64  // the "iat" of the provider token used
}

// APNs speaks HTTP/2 over TLS like api.push.apple.com and checks token
// authentication, headers and the payload, which is the background one or
// one of the two notices, to the letter.
type APNs struct {
	URL    string
	KeyPEM []byte // the provider key, PKCS#8 like a .p8 file
	KeyID  string
	TeamID string

	srv *httptest.Server
	pub *ecdsa.PublicKey

	mu     sync.Mutex
	pushes []APNsPush
	jwts   map[string]bool
	answer func(token string) (int, string)
}

// NewAPNs starts a fake APNs.
func NewAPNs(t testing.TB) *APNs {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	f := &APNs{
		KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		KeyID:  "ABC123DEFG",
		TeamID: "TEAM123456",
		pub:    &key.PublicKey,
		jwts:   map[string]bool{},
	}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.EnableHTTP2 = true
	f.srv.StartTLS()
	f.URL = f.srv.URL
	t.Cleanup(f.srv.Close)
	return f
}

// Certificate is the fake's TLS certificate.
func (f *APNs) Certificate() *x509.Certificate { return f.srv.Certificate() }

// Client returns an HTTP/2-only client that trusts the fake.
func (f *APNs) Client() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(f.Certificate())
	c := outgoing.Client(time.Minute)
	t := c.Transport.(*http.Transport)
	t.TLSClientConfig = &tls.Config{RootCAs: pool}
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP2(true)
	return c
}

// SetAnswer makes the fake answer with (status, JSON body) for a device
// token in hex; status 200 means accept. Nil accepts everything.
func (f *APNs) SetAnswer(a func(token string) (int, string)) {
	f.mu.Lock()
	f.answer = a
	f.mu.Unlock()
}

// Pushes returns the notifications accepted so far.
func (f *APNs) Pushes() []APNsPush {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]APNsPush(nil), f.pushes...)
}

// ProviderTokens returns how many distinct provider tokens were used.
func (f *APNs) ProviderTokens() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.jwts)
}

// APNsError builds an APNs error body.
func APNsError(reason string) string { return fmt.Sprintf(`{"reason":%q}`, reason) }

func apnsErr(w http.ResponseWriter, status int, reason string) {
	w.WriteHeader(status)
	io.WriteString(w, APNsError(reason))
}

// apnsPayloads are the only payloads Apple may ever see, with the notice
// each is: nothing about the letters, the address or the person.
var apnsPayloads = map[string]string{
	`{"aps":{"content-available":1}}`: "",
	`{"aps":{"alert":{"title-loc-key":"push.waiting.title","loc-key":"push.waiting.body"},"interruption-level":"passive","content-available":1}}`:                    "letters",
	`{"aps":{"alert":{"title-loc-key":"push.security.title","loc-key":"push.security.body"},"interruption-level":"active","sound":"default","content-available":1}}`: "security",
}

// apnsHeaders are apns-push-type, apns-priority and apns-collapse-id.
var apnsHeaders = map[string][3]string{
	"":         {"background", "5", ""},
	"letters":  {"alert", "5", "waiting"},
	"security": {"alert", "10", "security"},
}

func (f *APNs) serve(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 2 {
		apnsErr(w, http.StatusBadRequest, "HTTP2Required")
		return
	}
	path, sandbox := r.URL.Path, false
	if p, ok := strings.CutPrefix(path, SandboxPrefix); ok {
		path, sandbox = p, true
	}
	token, ok := strings.CutPrefix(path, "/3/device/")
	if r.Method != http.MethodPost || !ok {
		apnsErr(w, http.StatusNotFound, "BadPath")
		return
	}
	if _, err := hex.DecodeString(token); err != nil || token == "" {
		apnsErr(w, http.StatusBadRequest, "BadDeviceToken")
		return
	}
	iat, ok := f.checkJWT(r.Header.Get("authorization"))
	if !ok {
		apnsErr(w, http.StatusForbidden, "InvalidProviderToken")
		return
	}
	body, _ := io.ReadAll(r.Body)
	notice, ok := apnsPayloads[string(body)]
	if !ok {
		apnsErr(w, http.StatusBadRequest, "PayloadEmpty")
		return
	}
	if want := apnsHeaders[notice]; want != [3]string{r.Header.Get("apns-push-type"), r.Header.Get("apns-priority"), r.Header.Get("apns-collapse-id")} {
		apnsErr(w, http.StatusBadRequest, "BadPriority")
		return
	}
	topic := r.Header.Get("apns-topic")
	if topic == "" {
		apnsErr(w, http.StatusBadRequest, "MissingTopic")
		return
	}
	exp, err := strconv.ParseInt(r.Header.Get("apns-expiration"), 10, 64)
	if err != nil || exp == 0 {
		apnsErr(w, http.StatusBadRequest, "BadExpirationDate")
		return
	}
	f.mu.Lock()
	answer := f.answer
	f.mu.Unlock()
	if answer != nil {
		if status, b := answer(token); status != http.StatusOK {
			w.WriteHeader(status)
			io.WriteString(w, b)
			return
		}
	}
	f.mu.Lock()
	f.pushes = append(f.pushes, APNsPush{Token: token, Sandbox: sandbox, Topic: topic, Notice: notice, Expires: exp, JWTIat: iat})
	f.mu.Unlock()
	w.Header().Set("apns-id", "8f1b2c3d-0000-4000-8000-000000000000")
	w.WriteHeader(http.StatusOK)
}

func (f *APNs) checkJWT(auth string) (int64, bool) {
	jwt, ok := strings.CutPrefix(auth, "bearer ")
	if !ok {
		return 0, false
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return 0, false
	}
	var hdr struct{ Alg, Kid string }
	var claims struct {
		Iss string
		Iat int64
	}
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if json.Unmarshal(h, &hdr) != nil || json.Unmarshal(c, &claims) != nil || len(sig) != 64 {
		return 0, false
	}
	if hdr.Alg != "ES256" || hdr.Kid != f.KeyID || claims.Iss != f.TeamID || claims.Iat == 0 {
		return 0, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(f.pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return 0, false
	}
	f.mu.Lock()
	f.jwts[jwt] = true
	f.mu.Unlock()
	return claims.Iat, true
}

// FCMPush is one message the fake FCM accepted.
type FCMPush struct {
	Token string
	App   string
	High  bool // high priority: a security notice
}

// FCM is Google's OAuth2 token endpoint and the FCM HTTP v1 API. It checks
// the service-account assertion, the access token and the data message.
type FCM struct {
	URL         string
	Credentials []byte // a service account key file
	Project     string

	srv   *httptest.Server
	pub   *rsa.PublicKey
	email string

	mu          sync.Mutex
	pushes      []FCMPush
	tokens      map[string]bool
	fetches     int
	tokenStatus int
	answer      func(token string) (int, string)
}

// NewFCM starts a fake FCM.
func NewFCM(t testing.TB) *FCM {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	f := &FCM{Project: "dearpost-test", pub: &key.PublicKey, email: "push@dearpost-test.iam.gserviceaccount.com", tokens: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	f.URL = f.srv.URL
	t.Cleanup(f.srv.Close)
	f.Credentials, _ = json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     f.Project,
		"private_key_id": "k1",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   f.email,
		"token_uri":      f.srv.URL + "/token",
	})
	return f
}

// SetAnswer makes the fake answer with (status, JSON body) for a
// registration token; status 200 means accept. Nil accepts everything.
func (f *FCM) SetAnswer(a func(token string) (int, string)) {
	f.mu.Lock()
	f.answer = a
	f.mu.Unlock()
}

// SetTokenStatus makes the token endpoint fail with status (0: work).
func (f *FCM) SetTokenStatus(status int) {
	f.mu.Lock()
	f.tokenStatus = status
	f.mu.Unlock()
}

// Pushes returns the messages accepted so far.
func (f *FCM) Pushes() []FCMPush {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]FCMPush(nil), f.pushes...)
}

// TokenFetches returns how many times the token endpoint was called.
func (f *FCM) TokenFetches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetches
}

// RevokeAccessTokens makes every access token issued so far invalid.
func (f *FCM) RevokeAccessTokens() {
	f.mu.Lock()
	f.tokens = map[string]bool{}
	f.mu.Unlock()
}

// FCMError builds an FCM v1 error body with an FcmError detail.
func FCMError(status int, code, message string) string {
	return fmt.Sprintf(`{"error":{"code":%d,"message":%q,"status":"X","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":%q}]}}`, status, message, code)
}

func (f *FCM) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/token":
		f.serveToken(w, r)
	case "/v1/projects/" + f.Project + "/messages:send":
		f.serveSend(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *FCM) serveToken(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.fetches++
	status := f.tokenStatus
	f.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if r.ParseForm() != nil || r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
		return
	}
	parts := strings.Split(r.PostForm.Get("assertion"), ".")
	if len(parts) != 3 {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	var hdr struct{ Alg, Typ, Kid string }
	var claims struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if json.Unmarshal(h, &hdr) != nil || json.Unmarshal(c, &claims) != nil ||
		hdr.Alg != "RS256" || hdr.Kid != "k1" || claims.Iss != f.email || claims.Aud != f.srv.URL+"/token" ||
		claims.Scope != "https://www.googleapis.com/auth/firebase.messaging" || claims.Exp-claims.Iat != 3600 ||
		rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, digest[:], sig) != nil {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	tok := "ya29." + hex.EncodeToString(digest[:12])
	f.mu.Lock()
	f.tokens[tok] = true
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"access_token":%q,"expires_in":3599,"token_type":"Bearer"}`, tok)
}

func (f *FCM) serveSend(w http.ResponseWriter, r *http.Request) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	ok := f.tokens[tok]
	f.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":{"code":401,"message":"Request had invalid authentication credentials.","status":"UNAUTHENTICATED"}}`)
		return
	}
	var m struct {
		Message struct {
			Token        string            `json:"token"`
			Data         map[string]string `json:"data"`
			Notification any               `json:"notification"`
			Android      struct {
				Priority              string `json:"priority"`
				TTL                   string `json:"ttl"`
				CollapseKey           string `json:"collapse_key"`
				RestrictedPackageName string `json:"restricted_package_name"`
			} `json:"android"`
		} `json:"message"`
	}
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &m); err != nil || m.Message.Token == "" || m.Message.Notification != nil ||
		len(m.Message.Data) != 1 || m.Message.Data["dearpost"] != "check" ||
		m.Message.Android.Priority != "NORMAL" && m.Message.Android.Priority != "HIGH" || m.Message.Android.TTL != "604800s" ||
		m.Message.Android.CollapseKey != "dearpost" || m.Message.Android.RestrictedPackageName == "" {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, FCMError(http.StatusBadRequest, "INVALID_ARGUMENT", "Invalid JSON payload received."))
		return
	}
	f.mu.Lock()
	answer := f.answer
	f.mu.Unlock()
	if answer != nil {
		if status, b := answer(m.Message.Token); status != http.StatusOK {
			w.WriteHeader(status)
			io.WriteString(w, b)
			return
		}
	}
	f.mu.Lock()
	f.pushes = append(f.pushes, FCMPush{Token: m.Message.Token, App: m.Message.Android.RestrictedPackageName, High: m.Message.Android.Priority == "HIGH"})
	f.mu.Unlock()
	fmt.Fprintf(w, `{"name":"projects/%s/messages/0:1"}`, f.Project)
}
