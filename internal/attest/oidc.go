package attest

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"slices"
	"time"
)

// Provider describes one OpenID Connect provider whose ID tokens a post
// office accepts at registration.
type Provider struct {
	Name      string   // "apple" or "google", as in the attestation's "sign_in"
	Issuers   []string // accepted "iss" values
	Audiences []string // our client ids; every "aud" of a token must be one of them
	Keys      *JWKS
}

// Well-known endpoints of the two providers DearPost apps use.
const (
	AppleIssuer   = "https://appleid.apple.com"
	AppleKeysURL  = "https://appleid.apple.com/auth/keys"
	GoogleKeysURL = "https://www.googleapis.com/oauth2/v3/certs"
)

// AppleProvider returns Sign in with Apple. audiences are the bundle ids
// (and services ids) the app signs in with.
func AppleProvider(audiences []string) *Provider {
	return &Provider{Name: "apple", Issuers: []string{AppleIssuer}, Audiences: audiences, Keys: &JWKS{URL: AppleKeysURL}}
}

// GoogleProvider returns Sign in with Google. audiences are the OAuth
// client ids the app requests ID tokens for.
func GoogleProvider(audiences []string) *Provider {
	return &Provider{Name: "google", Issuers: []string{"https://accounts.google.com", "accounts.google.com"}, Audiences: audiences, Keys: &JWKS{URL: GoogleKeysURL}}
}

// Identity is a verified account: the provider and its stable subject.
// The subject is personal data; callers keep only a keyed hash of it.
type Identity struct {
	Provider string
	Subject  string
}

// IDTokens verifies OpenID Connect ID tokens (OpenID Connect Core 1.0,
// section 3.1.3.7) signed with RS256 by one of the configured providers.
type IDTokens struct {
	Providers map[string]*Provider
	Now       func() time.Time
	Skew      time.Duration // allowed clock difference, default 2 minutes
	MaxAge    time.Duration // oldest accepted "iat", default 1 hour
}

// NewIDTokens builds a verifier for the given providers.
func NewIDTokens(providers ...*Provider) *IDTokens {
	v := &IDTokens{Providers: map[string]*Provider{}}
	for _, p := range providers {
		v.Providers[p.Name] = p
	}
	return v
}

type idClaims struct {
	Iss   string          `json:"iss"`
	Sub   string          `json:"sub"`
	Aud   json.RawMessage `json:"aud"`
	Exp   json.Number     `json:"exp"`
	Iat   json.Number     `json:"iat"`
	Nonce string          `json:"nonce"`
}

// Verify checks an ID token from provider: signature by a current key of
// the provider, issuer, audience, expiry, issue time and nonce. The nonce
// binds the token to one request and is compared in constant time.
func (v *IDTokens) Verify(ctx context.Context, provider string, token []byte, nonce string) (Identity, error) {
	p, ok := v.Providers[provider]
	if !ok {
		return Identity{}, invalid("sign-in provider not accepted")
	}
	now, skew, maxAge := time.Now, 2*time.Minute, time.Hour
	if v.Now != nil {
		now = v.Now
	}
	if v.Skew > 0 {
		skew = v.Skew
	}
	if v.MaxAge > 0 {
		maxAge = v.MaxAge
	}
	jws, err := parseJWS(string(token))
	if err != nil {
		return Identity{}, err
	}
	if jws.header.Alg != "RS256" {
		return Identity{}, invalid("ID token algorithm must be RS256")
	}
	if jws.header.Typ != "" && jws.header.Typ != "JWT" {
		return Identity{}, invalid("not a JWT")
	}
	if jws.header.Kid == "" {
		return Identity{}, invalid("ID token without key id")
	}
	key, err := p.Keys.Key(ctx, jws.header.Kid)
	if err != nil {
		return Identity{}, err
	}
	if err := verifyRS256(key, jws.signingInput, jws.sig); err != nil {
		return Identity{}, err
	}
	var c idClaims
	if err := strictJSON(jws.payload, &c); err != nil {
		return Identity{}, invalid("bad ID token claims")
	}
	if !slices.Contains(p.Issuers, c.Iss) {
		return Identity{}, invalid("ID token from another issuer")
	}
	if !audienceOK(c.Aud, p.Audiences) {
		return Identity{}, invalid("ID token for another audience")
	}
	exp, ok1 := numericDate(c.Exp)
	iat, ok2 := numericDate(c.Iat)
	if !ok1 || !ok2 {
		return Identity{}, invalid("ID token without valid exp and iat")
	}
	t := now()
	switch {
	case t.After(time.Unix(exp, 0).Add(skew)):
		return Identity{}, invalid("ID token expired")
	case time.Unix(iat, 0).After(t.Add(skew)):
		return Identity{}, invalid("ID token issued in the future")
	case t.Sub(time.Unix(iat, 0)) > maxAge:
		return Identity{}, invalid("ID token too old")
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return Identity{}, invalid("ID token nonce does not match the request")
	}
	if c.Sub == "" || len(c.Sub) > 255 {
		return Identity{}, invalid("ID token without a valid subject")
	}
	return Identity{Provider: p.Name, Subject: c.Sub}, nil
}

// audienceOK accepts "aud" as a string or an array of strings, and only if
// every audience is one of ours (OpenID Connect Core 1.0, 3.1.3.7 item 3).
func audienceOK(raw json.RawMessage, ours []string) bool {
	var list []string
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		list = []string{one}
	} else if err := json.Unmarshal(raw, &list); err != nil {
		return false
	}
	if len(list) == 0 || len(list) > 8 {
		return false
	}
	for _, a := range list {
		if a == "" || !slices.Contains(ours, a) {
			return false
		}
	}
	return true
}
