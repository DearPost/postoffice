// Package attest verifies what a registration presents: OpenID Connect ID
// tokens from Sign in with Apple and Google, App Attest attestations and
// assertions, Play Integrity verdicts, and the per-device counters of
// DeviceCheck and Play device recall. Every verifier talks to the real
// service; tests point them at local fakes and generated keys.
//
// Nothing here logs tokens, subjects or device data.
package attest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
)

// Errors shared by the verifiers. Callers map ErrInvalid to a refusal and
// ErrUnavailable to "try again later".
var (
	ErrInvalid     = errors.New("attest: invalid")
	ErrUnavailable = errors.New("attest: verification service unavailable")
)

func invalid(msg string) error { return &verifyError{msg: msg, kind: ErrInvalid} }
func unavailable(msg string, err error) error {
	if err != nil {
		msg += ": " + err.Error()
	}
	return &verifyError{msg: msg, kind: ErrUnavailable}
}

type verifyError struct {
	msg  string
	kind error
}

func (e *verifyError) Error() string { return "attest: " + e.msg }
func (e *verifyError) Unwrap() error { return e.kind }

var b64url = base64.RawURLEncoding

// maxJWTSize bounds the tokens we parse. Apple and Google ID tokens are
// about 1 KB.
const maxJWTSize = 16 << 10

type jwsHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid,omitempty"`
	Typ  string   `json:"typ,omitempty"`
	Crit []string `json:"crit,omitempty"`
}

// parsedJWS is a compact JWS (RFC 7515, section 7.1) split into its parts.
type parsedJWS struct {
	header       jwsHeader
	payload      []byte
	signingInput []byte
	sig          []byte
}

func parseJWS(token string) (*parsedJWS, error) {
	if len(token) > maxJWTSize {
		return nil, invalid("token too large")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid("not a compact JWS")
	}
	hb, err := b64url.DecodeString(parts[0])
	if err != nil {
		return nil, invalid("bad JWS header encoding")
	}
	var h jwsHeader
	if err := strictJSON(hb, &h); err != nil {
		return nil, invalid("bad JWS header")
	}
	if len(h.Crit) > 0 {
		// RFC 7515, section 4.1.11: we understand no critical extensions.
		return nil, invalid("JWS header has critical extensions")
	}
	payload, err := b64url.DecodeString(parts[1])
	if err != nil {
		return nil, invalid("bad JWS payload encoding")
	}
	sig, err := b64url.DecodeString(parts[2])
	if err != nil {
		return nil, invalid("bad JWS signature encoding")
	}
	return &parsedJWS{header: h, payload: payload, signingInput: []byte(parts[0] + "." + parts[1]), sig: sig}, nil
}

// strictJSON decodes one JSON value and rejects trailing data.
func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// verifyRS256 checks an RSASSA-PKCS1-v1_5 SHA-256 signature (RFC 7518,
// section 3.3). Keys shorter than 2048 bits are refused.
func verifyRS256(pub *rsa.PublicKey, signingInput, sig []byte) error {
	if pub.N.BitLen() < 2048 {
		return invalid("RSA key too short")
	}
	sum := sha256.Sum256(signingInput)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return invalid("bad signature")
	}
	return nil
}

// signJWT builds a compact JWS with the given header and claims, signed with
// ES256 (RFC 7518, section 3.4: the signature is R || S, 32 bytes each) or
// RS256.
func signJWT(key crypto.Signer, kid string, claims any) (string, error) {
	h := jwsHeader{Kid: kid, Typ: "JWT"}
	switch key.(type) {
	case *ecdsa.PrivateKey:
		h.Alg = "ES256"
	case *rsa.PrivateKey:
		h.Alg = "RS256"
	default:
		return "", errors.New("attest: unsupported signing key")
	}
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64url.EncodeToString(hb) + "." + b64url.EncodeToString(cb)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			return "", err
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case *rsa.PrivateKey:
		if sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:]); err != nil {
			return "", err
		}
	}
	return input + "." + b64url.EncodeToString(sig), nil
}

// numericDate reads a JSON number claim (RFC 7519, section 2) as Unix
// seconds. Fractions are truncated; negative and absurd values are refused.
func numericDate(n json.Number) (int64, bool) {
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsNaN(f) || f < 0 || f > 1<<40 {
		return 0, false
	}
	return int64(f), true
}
