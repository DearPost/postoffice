package attesttest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Play is a stand-in for Google's OAuth token endpoint and the Play
// Integrity API. Tests issue integrity tokens with chosen verdicts; the
// decode method returns them like Google does, with the device's current
// recall bits.
type Play struct {
	Server  *httptest.Server
	Package string
	Now     func() time.Time

	mu      sync.Mutex
	saKey   *rsa.PrivateKey
	access  map[string]bool
	tokens  map[string]PlayToken
	recall  map[string][3]bool
	written map[string][3]time.Time // per bit; zero for a false bit
	decodes int
	writes  int
	fail    int
}

// Decodes returns how many tokens were decoded.
func (p *Play) Decodes() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.decodes
}

// SetFail makes the API answer with an HTTP status instead of a verdict;
// 0 restores normal answers.
func (p *Play) SetFail(status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail = status
}

// PlayToken is the verdict a test integrity token decodes to.
type PlayToken struct {
	Device      string // stable device id, for device recall
	RequestHash string
	Package     string
	CertDigest  []byte
	Recognition string   // appRecognitionVerdict, default PLAY_RECOGNIZED
	Integrity   []string // deviceRecognitionVerdict, default MEETS_DEVICE_INTEGRITY
	Activity    string   // deviceActivityLevel, empty to leave it out
	Licensing   string   // appLicensingVerdict, default LICENSED
	Issued      time.Time
	NoRecall    bool // device recall is off for the app: no "deviceRecall" in the verdict
	// RecallUnevaluated: Play could not evaluate device recall for this
	// device ("values": {}, "writeDates": {}); writes with the token fail.
	RecallUnevaluated bool
}

// NewPlay starts the fake for package pkg.
func NewPlay(pkg string, now func() time.Time) *Play {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	p := &Play{Package: pkg, Now: now, saKey: k, access: map[string]bool{}, tokens: map[string]PlayToken{},
		recall: map[string][3]bool{}, written: map[string][3]time.Time{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", p.serveToken)
	mux.HandleFunc("POST /v1/", p.serveAPI)
	p.Server = httptest.NewServer(mux)
	return p
}

// Close stops the server.
func (p *Play) Close() { p.Server.Close() }

// ServiceAccountJSON returns a service account key file whose token
// endpoint is this fake.
func (p *Play) ServiceAccountJSON() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(p.saKey)
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(map[string]string{
		"type":           "service_account",
		"client_email":   "verifier@test.iam.gserviceaccount.com",
		"private_key_id": "test-key",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"token_uri":      p.Server.URL + "/token",
	})
	return b
}

// Issue returns an integrity token that decodes to t.
func (p *Play) Issue(t PlayToken) string {
	if t.Package == "" {
		t.Package = p.Package
	}
	if t.Issued.IsZero() {
		t.Issued = p.Now()
	}
	tok := base64.RawURLEncoding.EncodeToString(randomBytes(24))
	p.mu.Lock()
	p.tokens[tok] = t
	p.mu.Unlock()
	return tok
}

// Writes returns how many device recall writes succeeded.
func (p *Play) Writes() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.writes
}

// Recall returns the recall bits stored for a device.
func (p *Play) Recall(device string) [3]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.recall[device]
}

func (p *Play) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	parts := strings.Split(r.PostForm.Get("assertion"), ".")
	if len(parts) != 3 {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&p.saKey.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	var c struct {
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
	}
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(cb, &c) != nil || c.Scope != "https://www.googleapis.com/auth/playintegrity" || c.Aud != p.Server.URL+"/token" {
		http.Error(w, `{"error":"invalid_scope"}`, http.StatusBadRequest)
		return
	}
	access := base64.RawURLEncoding.EncodeToString(randomBytes(16))
	p.mu.Lock()
	p.access[access] = true
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"access_token": access, "expires_in": 3599, "token_type": "Bearer"})
}

func (p *Play) serveAPI(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if p.fail != 0 {
		http.Error(w, "failure", p.fail)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	switch r.URL.Path {
	case "/v1/" + p.Package + ":decodeIntegrityToken":
		var req struct {
			Token string `json:"integrity_token"`
		}
		json.Unmarshal(body, &req)
		t, ok := p.tokens[req.Token]
		if !ok {
			http.Error(w, `{"error":{"code":400,"status":"INVALID_ARGUMENT"}}`, http.StatusBadRequest)
			return
		}
		p.decodes++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p.verdict(t))
	case "/v1/" + p.Package + "/deviceRecall:write":
		var req struct {
			Token string          `json:"integrityToken"`
			New   map[string]bool `json:"newValues"`
		}
		json.Unmarshal(body, &req)
		t, ok := p.tokens[req.Token]
		if !ok || t.NoRecall || t.RecallUnevaluated {
			// Google refuses writes with tokens whose recall was not evaluated.
			http.Error(w, `{"error":{"code":400,"status":"INVALID_ARGUMENT"}}`, http.StatusBadRequest)
			return
		}
		// Unspecified bits stay; true updates the write date; false clears it.
		bits, dates := p.recall[t.Device], p.written[t.Device]
		for i, name := range []string{"bitFirst", "bitSecond", "bitThird"} {
			v, ok := req.New[name]
			if !ok {
				continue
			}
			bits[i], dates[i] = v, time.Time{}
			if v {
				dates[i] = p.Now()
			}
		}
		p.recall[t.Device], p.written[t.Device] = bits, dates
		p.writes++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("{}"))
	default:
		http.NotFound(w, r)
	}
}

// SetRecall sets a device's recall bits as if written at the given time.
func (p *Play) SetRecall(device string, bits [3]bool, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var dates [3]time.Time
	for i, b := range bits {
		if b {
			dates[i] = at
		}
	}
	p.recall[device], p.written[device] = bits, dates
}

func (p *Play) verdict(t PlayToken) map[string]any {
	recognition := t.Recognition
	if recognition == "" {
		recognition = "PLAY_RECOGNIZED"
	}
	integrity := t.Integrity
	if integrity == nil {
		integrity = []string{"MEETS_BASIC_INTEGRITY", "MEETS_DEVICE_INTEGRITY"}
	}
	licensing := t.Licensing
	if licensing == "" {
		licensing = "LICENSED"
	}
	digest := t.CertDigest
	device := map[string]any{"deviceRecognitionVerdict": integrity}
	if t.Activity != "" {
		device["recentDeviceActivity"] = map[string]string{"deviceActivityLevel": t.Activity}
	}
	switch {
	case t.NoRecall:
	case t.RecallUnevaluated:
		device["deviceRecall"] = map[string]any{"values": map[string]bool{}, "writeDates": map[string]int{}}
	default:
		bits, written := p.recall[t.Device], p.written[t.Device]
		dates := map[string]int{}
		for i, name := range []string{"yyyymmFirst", "yyyymmSecond", "yyyymmThird"} {
			if bits[i] && !written[i].IsZero() {
				dates[name] = written[i].Year()*100 + int(written[i].Month())
			}
		}
		device["deviceRecall"] = map[string]any{
			"values":     map[string]bool{"bitFirst": bits[0], "bitSecond": bits[1], "bitThird": bits[2]},
			"writeDates": dates,
		}
	}
	return map[string]any{"tokenPayloadExternal": map[string]any{
		"requestDetails": map[string]string{
			"requestPackageName": t.Package,
			"requestHash":        t.RequestHash,
			"timestampMillis":    strconv.FormatInt(t.Issued.UnixMilli(), 10),
		},
		"appIntegrity": map[string]any{
			"appRecognitionVerdict":   recognition,
			"packageName":             t.Package,
			"certificateSha256Digest": []string{base64.RawURLEncoding.EncodeToString(digest)},
			"versionCode":             "42",
		},
		"deviceIntegrity": device,
		"accountDetails":  map[string]string{"appLicensingVerdict": licensing},
	}}
}

// DeviceCheck is a stand-in for Apple's DeviceCheck server. It checks the
// provider token and keeps two bits per device token.
type DeviceCheck struct {
	Server *httptest.Server
	TeamID string
	KeyID  string
	Key    *ecdsa.PrivateKey
	Now    func() time.Time

	mu      sync.Mutex
	bits    map[string][2]bool
	written map[string]time.Time
	fail    int
}

// SetFail makes the server answer with an HTTP status; 0 restores it.
func (d *DeviceCheck) SetFail(status int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fail = status
}

// NewDeviceCheck starts the fake with a fresh provider key.
func NewDeviceCheck(teamID string, now func() time.Time) *DeviceCheck {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	d := &DeviceCheck{TeamID: teamID, KeyID: "DCKEY12345", Key: k, Now: now, bits: map[string][2]bool{}, written: map[string]time.Time{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/query_two_bits", d.serve)
	mux.HandleFunc("POST /v1/update_two_bits", d.serve)
	d.Server = httptest.NewServer(mux)
	return d
}

// Close stops the server.
func (d *DeviceCheck) Close() { d.Server.Close() }

// KeyPEM returns the provider key as a .p8 file.
func (d *DeviceCheck) KeyPEM() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(d.Key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// Bits returns the bits of a device token.
func (d *DeviceCheck) Bits(token []byte) [2]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.bits[string(token)]
}

// SetBits sets a device's bits as if written at the given time.
func (d *DeviceCheck) SetBits(token []byte, bits [2]bool, at time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bits[string(token)], d.written[string(token)] = bits, at
}

func (d *DeviceCheck) authorized(r *http.Request) bool {
	parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
	if len(parts) != 3 {
		return false
	}
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	var h struct{ Alg, Kid string }
	var c struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}
	if json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &c) != nil || len(sig) != 64 {
		return false
	}
	if h.Alg != "ES256" || h.Kid != d.KeyID || c.Iss != d.TeamID || d.Now().Sub(time.Unix(c.Iat, 0)) > time.Hour {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return ecdsa.Verify(&d.Key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func (d *DeviceCheck) serve(w http.ResponseWriter, r *http.Request) {
	if !d.authorized(r) {
		http.Error(w, "Unable to verify authorization token", http.StatusUnauthorized)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail != 0 {
		http.Error(w, "failure", d.fail)
		return
	}
	var req struct {
		DeviceToken string `json:"device_token"`
		Transaction string `json:"transaction_id"`
		Timestamp   int64  `json:"timestamp"`
		Bit0        bool   `json:"bit0"`
		Bit1        bool   `json:"bit1"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	if json.Unmarshal(body, &req) != nil || req.Transaction == "" || req.Timestamp == 0 {
		http.Error(w, "Missing or badly formatted request body", http.StatusBadRequest)
		return
	}
	tok, err := base64.StdEncoding.DecodeString(req.DeviceToken)
	if err != nil || len(tok) == 0 || strings.HasPrefix(string(tok), "bad") {
		http.Error(w, "Missing or incorrectly formatted device token payload", http.StatusBadRequest)
		return
	}
	key := string(tok)
	if strings.HasSuffix(r.URL.Path, "update_two_bits") {
		d.bits[key] = [2]bool{req.Bit0, req.Bit1}
		d.written[key] = d.Now()
		return
	}
	at, ok := d.written[key]
	if !ok {
		w.Write([]byte("Failed to find bit state"))
		return
	}
	b := d.bits[key]
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"bit0": b[0], "bit1": b[1], "last_update_time": at.UTC().Format("2006-01")})
}
