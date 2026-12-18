package attesttest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"
)

var b64 = base64.RawURLEncoding

// OIDC is a test identity provider: it signs ID tokens with RS256 and
// serves its key set at KeysURL.
type OIDC struct {
	Issuer string
	Server *httptest.Server

	mu      sync.Mutex
	keys    map[string]*rsa.PrivateKey
	kid     string
	fetches int
}

// Fetches returns how many times the key set was fetched.
func (o *OIDC) Fetches() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.fetches
}

// NewOIDC starts a provider with one signing key.
func NewOIDC(issuer string) *OIDC {
	o := &OIDC{Issuer: issuer, keys: map[string]*rsa.PrivateKey{}}
	o.Rotate()
	o.Server = httptest.NewServer(http.HandlerFunc(o.serveKeys))
	return o
}

// Close stops the key server.
func (o *OIDC) Close() { o.Server.Close() }

// KeysURL is the JWKS endpoint.
func (o *OIDC) KeysURL() string { return o.Server.URL + "/keys" }

// Rotate adds a new signing key and signs with it from now on. Old keys stay
// published.
func (o *OIDC) Rotate() string {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.kid = b64.EncodeToString(randomBytes(8))
	o.keys[o.kid] = k
	return o.kid
}

func (o *OIDC) serveKeys(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.fetches++
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	for kid, k := range o.keys {
		set.Keys = append(set.Keys, map[string]string{
			"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
			"n": b64.EncodeToString(k.N.Bytes()),
			"e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		})
	}
	o.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	json.NewEncoder(w).Encode(set)
}

// IDToken returns an ID token for sub, aud and nonce issued at now.
func (o *OIDC) IDToken(sub, aud, nonce string, now time.Time) []byte {
	return o.Sign(map[string]any{
		"iss": o.Issuer, "sub": sub, "aud": aud, "nonce": nonce,
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	})
}

// Sign signs arbitrary claims with the current key.
func (o *OIDC) Sign(claims map[string]any) []byte {
	o.mu.Lock()
	kid, key := o.kid, o.keys[o.kid]
	o.mu.Unlock()
	return SignRS256(key, kid, claims)
}

// SignRS256 builds a compact JWS of claims signed with RS256.
func SignRS256(key *rsa.PrivateKey, kid string, claims any) []byte {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	c, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return []byte(input + "." + b64.EncodeToString(sig))
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
