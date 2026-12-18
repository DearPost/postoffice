package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// App Attest verification, following Apple's "Validating apps that connect
// to your server" (DeviceCheck documentation) and the WebAuthn
// authenticator data layout (W3C Web Authentication, section 6.1). The
// implementation is checked against the sample in Apple's "Attestation
// object validation guide".

// AppleAppAttestRootPEM is Apple's App Attestation Root CA, from
// https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem
// (SHA-256 fingerprint 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:
// 4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32).
const AppleAppAttestRootPEM = `-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----
`

// AppleAppAttestRoots returns a pool with Apple's App Attestation Root CA.
func AppleAppAttestRoots() *x509.CertPool {
	p := x509.NewCertPool()
	b, _ := pem.Decode([]byte(AppleAppAttestRootPEM))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		panic("attest: bad built-in App Attest root: " + err.Error())
	}
	p.AddCert(c)
	return p
}

// App Attest environments (authenticator data aaguid).
var (
	aaguidProduction  = []byte("appattest\x00\x00\x00\x00\x00\x00\x00")
	aaguidDevelopment = []byte("appattestdevelop")
)

// oidAppAttestNonce is the credential certificate extension that carries
// the nonce.
var oidAppAttestNonce = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}

// oidAppAttestKeyPolicy is the credential certificate extension that
// carries the access policy (aclBlob) of the attested key.
var oidAppAttestKeyPolicy = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 6}

// oidAppAttestOS is the credential certificate extension that describes
// the operating system. Apple does not document it; only its OS name
// (osNameTag) is read, as a second sign of a Mac.
var oidAppAttestOS = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 7}

const osNameTag = 1026

// MacKeyPolicy is the only aclBlob Apple says to trust on macOS
// ("Validating apps that connect to your server"): the policy of a key on
// a Mac with System Integrity Protection on and full security boot. Apple
// prints it in base64; it never changes across macOS versions.
const MacKeyPolicy = "MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB"

// iosKeyOperations are the operations of the key policy of iPhone keys,
// as in Apple's sample attestation (iOS 27): each one allowed without a
// condition. A Mac key's policy names other operations and puts a
// condition on signing.
var iosKeyOperations = []string{"oa", "ock", "odel", "okd", "osgn"}

// Validation categories (Apple "ValidationCategory").
const (
	CategoryTestFlight  = 2
	CategoryDevelopment = 3
	CategoryAppStore    = 4
)

// AppAttest verifies App Attest attestations and assertions for one app.
//
// A key is classified by what Apple signed into its credential
// certificate, never by the app id the client chose: the key policy and,
// as a second sign, the OS name. A Mac with System Integrity Protection
// and full security (MacKeyPolicy) passes under either app id. Under
// MacAppID nothing else passes. Under AppID a policy shaped like that of
// iPhone keys passes, and so does no policy at all (older systems), unless
// the OS name says macOS; any other policy is refused, so a Mac without
// SIP cannot pass as the iPhone or iPad app (an iPad app on a Mac, a
// Catalyst build, a decrypted copy). The rule must be checked against real
// attestations of iPhone, iPad, iPad apps on Mac, Mac and Catalyst before
// launch; AllowUnknownKeyPolicies switches it off, and the policies it
// does not recognise are counted (UnknownKeyPolicies).
type AppAttest struct {
	AppID string // team id "." bundle id
	// MacAppID is team id "." signing identifier of the Mac app (on macOS
	// the RP ID uses the signing identifier). It must differ from AppID.
	// Empty: no Mac app.
	MacAppID string
	// AllowUnknownKeyPolicies accepts, under AppID, keys whose policy is
	// neither the iPhone shape nor MacKeyPolicy, and keys without a policy
	// on macOS: the rule above is off. They are still counted.
	AllowUnknownKeyPolicies bool
	Development             bool // accept keys of the development environment instead of production
	Roots                   *x509.CertPool
	Now                     func() time.Time
	// Categories accepted when the authenticator data carries
	// "apple_validation_category_01". Default: App Store and TestFlight,
	// plus development builds in the development environment.
	Categories []uint32
	// MinBundleVersion, if set, refuses app versions below it when the
	// authenticator data carries "apple_bundle_version_01".
	MinBundleVersion string

	unknownPolicies atomic.Int64
	bareKeys        atomic.Int64
}

// UnknownKeyPolicies counts attestations whose key policy was neither the
// iPhone shape nor MacKeyPolicy, or that said macOS without MacKeyPolicy,
// accepted or not, since the verifier was created. Nothing else about them
// is kept.
func (v *AppAttest) UnknownKeyPolicies() int64 { return v.unknownPolicies.Load() }

// BareKeys counts attestations with neither a key policy nor an OS name,
// accepted or not, since the verifier was created. Under AppID they pass
// as keys of older systems; if a Mac without SIP turns out to make them
// too, this is where it shows.
func (v *AppAttest) BareKeys() int64 { return v.bareKeys.Load() }

// AttestedKey is what a post office keeps after a valid attestation: the
// key id, its P-256 public key in X9.62 uncompressed form, and the counter.
type AttestedKey struct {
	KeyID     []byte
	PublicKey []byte
	Counter   uint32
}

const (
	maxAttestationSize = 64 << 10
	maxAssertionSize   = 4 << 10
	flagAttested       = 0x40 // attested credential data included
	flagExtensions     = 0x80 // extension data included (App Attest may omit the flag)
)

var appAttestDec = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		MaxNestedLevels:  8,
		MaxArrayElements: 16,
		MaxMapPairs:      32,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

type attestationObject struct {
	Fmt     string `cbor:"fmt"`
	AttStmt struct {
		X5C     [][]byte `cbor:"x5c"`
		Receipt []byte   `cbor:"receipt"`
	} `cbor:"attStmt"`
	AuthData []byte `cbor:"authData"`
}

// authData is parsed authenticator data.
type authData struct {
	rpIDHash   []byte
	flags      byte
	counter    uint32
	aaguid     []byte
	credID     []byte
	extensions map[string]any
}

// parseAuthData reads authenticator data (WebAuthn, section 6.1): RP ID
// hash, flags, counter, then attested credential data if flagged (aaguid,
// credential id, COSE key), then an extensions map. App Attest appends the
// extensions map without setting the extension flag, as Apple's sample
// attestation shows, so any bytes after the fixed part and the credential
// data must form exactly one CBOR map.
func parseAuthData(b []byte) (*authData, error) {
	if len(b) < 37 {
		return nil, invalid("authenticator data too short")
	}
	a := &authData{rpIDHash: b[:32], flags: b[32], counter: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if a.flags&flagAttested != 0 {
		if len(rest) < 18 {
			return nil, invalid("attested credential data too short")
		}
		a.aaguid = rest[:16]
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > 64 || len(rest) < n {
			return nil, invalid("bad credential id")
		}
		a.credID, rest = rest[:n], rest[n:]
		var key map[int]any
		r, err := appAttestDec.UnmarshalFirst(rest, &key)
		if err != nil || len(key) == 0 {
			return nil, invalid("bad credential public key")
		}
		rest = r
	}
	if len(rest) > 0 {
		r, err := appAttestDec.UnmarshalFirst(rest, &a.extensions)
		if err != nil || len(r) != 0 {
			return nil, invalid("bad authenticator extensions")
		}
	} else if a.flags&flagExtensions != 0 {
		return nil, invalid("authenticator extensions flagged but missing")
	}
	return a, nil
}

func (v *AppAttest) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// app returns which of the configured apps an RP ID hash names: "ios"
// for AppID, "mac" for MacAppID, "" for neither.
func (v *AppAttest) app(rpIDHash []byte) string {
	if h := sha256.Sum256([]byte(v.AppID)); bytes.Equal(rpIDHash, h[:]) {
		return "ios"
	}
	if v.MacAppID != "" {
		if h := sha256.Sum256([]byte(v.MacAppID)); bytes.Equal(rpIDHash, h[:]) {
			return "mac"
		}
	}
	return ""
}

// checkExtensions verifies the app's validation category and bundle version
// when the authenticator data carries them. Older systems do not send them.
func (v *AppAttest) checkExtensions(ext map[string]any) error {
	if c, ok := ext["apple_validation_category_01"]; ok {
		n, ok := uint32Value(c)
		if !ok {
			return invalid("bad validation category")
		}
		allowed := v.Categories
		if len(allowed) == 0 {
			allowed = []uint32{CategoryAppStore, CategoryTestFlight}
			if v.Development {
				allowed = append(allowed, CategoryDevelopment)
			}
		}
		if !slices.Contains(allowed, n) {
			return invalid("app distribution not accepted")
		}
	}
	if b, ok := ext["apple_bundle_version_01"]; ok && v.MinBundleVersion != "" {
		s, ok := b.(string)
		if !ok || compareVersions(s, v.MinBundleVersion) < 0 {
			return invalid("app version too old")
		}
	}
	return nil
}

// VerifyAttestation checks an attestation object for keyID, created for
// clientDataHash, and returns the attested key. The steps follow Apple's
// list in "Verify the attestation".
func (v *AppAttest) VerifyAttestation(keyID, object, clientDataHash []byte) (AttestedKey, error) {
	if len(object) > maxAttestationSize {
		return AttestedKey{}, invalid("attestation too large")
	}
	if len(keyID) != sha256.Size {
		return AttestedKey{}, invalid("bad key id")
	}
	var att attestationObject
	if err := appAttestDec.Unmarshal(object, &att); err != nil {
		return AttestedKey{}, invalid("attestation is not valid CBOR")
	}
	if att.Fmt != "apple-appattest" {
		return AttestedKey{}, invalid("not an App Attest attestation")
	}
	x5c := att.AttStmt.X5C
	if len(x5c) < 2 || len(x5c) > 4 {
		return AttestedKey{}, invalid("bad certificate chain")
	}
	// 1. The chain leads from the credential certificate to Apple's root.
	certs := make([]*x509.Certificate, len(x5c))
	for i, der := range x5c {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return AttestedKey{}, invalid("bad certificate")
		}
		certs[i] = c
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	roots := v.Roots
	if roots == nil {
		roots = AppleAppAttestRoots()
	}
	cred := certs[0]
	if _, err := cred.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   v.now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return AttestedKey{}, invalid("certificate chain does not lead to the App Attest root")
	}
	// 2-4. The nonce is SHA-256(authData || clientDataHash) and equals the
	// octet string in the credential certificate extension.
	h := sha256.New()
	h.Write(att.AuthData)
	h.Write(clientDataHash)
	nonce := h.Sum(nil)
	certNonce, err := credCertNonce(cred)
	if err != nil {
		return AttestedKey{}, err
	}
	if !bytes.Equal(certNonce, nonce) {
		return AttestedKey{}, invalid("attestation nonce does not match the request")
	}
	// 5. The key id is SHA-256 of the public key in X9.62 uncompressed form.
	pub, ok := cred.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return AttestedKey{}, invalid("credential key is not P-256")
	}
	ek, err := pub.ECDH()
	if err != nil {
		return AttestedKey{}, invalid("bad credential key")
	}
	raw := ek.Bytes()
	if sum := sha256.Sum256(raw); !bytes.Equal(sum[:], keyID) {
		return AttestedKey{}, invalid("key id does not match the credential key")
	}
	ad, err := parseAuthData(att.AuthData)
	if err != nil {
		return AttestedKey{}, err
	}
	// 6-9. RP ID, counter, environment, credential id.
	app := v.app(ad.rpIDHash)
	if app == "" {
		return AttestedKey{}, invalid("attestation for another app")
	}
	if err := v.checkKeyPolicy(cred, app); err != nil {
		return AttestedKey{}, err
	}
	if ad.flags&flagAttested == 0 {
		return AttestedKey{}, invalid("attestation without credential data")
	}
	if ad.counter != 0 {
		return AttestedKey{}, invalid("attestation counter is not zero")
	}
	want := aaguidProduction
	if v.Development {
		want = aaguidDevelopment
	}
	if !bytes.Equal(ad.aaguid, want) {
		return AttestedKey{}, invalid("attestation from another App Attest environment")
	}
	if !bytes.Equal(ad.credID, keyID) {
		return AttestedKey{}, invalid("credential id does not match the key id")
	}
	// 10-11. Distribution channel and app version.
	if err := v.checkExtensions(ad.extensions); err != nil {
		return AttestedKey{}, err
	}
	return AttestedKey{KeyID: append([]byte(nil), keyID...), PublicKey: raw, Counter: 0}, nil
}

// credCertNonce extracts the nonce from the credential certificate: the
// extension value is SEQUENCE { [1] EXPLICIT OCTET STRING }.
func credCertNonce(c *x509.Certificate) ([]byte, error) {
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidAppAttestNonce) {
			continue
		}
		var v struct {
			Nonce []byte `asn1:"explicit,tag:1"`
		}
		rest, err := asn1.Unmarshal(ext.Value, &v)
		if err != nil || len(rest) != 0 || len(v.Nonce) != sha256.Size {
			return nil, invalid("bad nonce extension")
		}
		return v.Nonce, nil
	}
	return nil, invalid("credential certificate without nonce")
}

// checkKeyPolicy applies the key policy rule of AppAttest to a credential
// certificate attested for app ("ios" or "mac").
func (v *AppAttest) checkKeyPolicy(cred *x509.Certificate, app string) error {
	policy, present, err := keyPolicy(cred)
	if err != nil {
		return err
	}
	if present && macPolicyOK(policy) {
		return nil // a Mac with SIP and full security, under either app id
	}
	osn := osName(cred)
	onMac := isMacOS(osn)
	ios := present && iosShaped(policy)
	if (present && !ios) || onMac {
		v.unknownPolicies.Add(1)
	}
	if !present && osn == "" {
		v.bareKeys.Add(1)
	}
	switch {
	case app == "mac":
		return invalid("Mac without System Integrity Protection and full security")
	case v.AllowUnknownKeyPolicies:
		return nil
	case onMac:
		return invalid("Mac without System Integrity Protection and full security")
	case ios || !present:
		return nil
	}
	return invalid("key policy of neither an iPhone nor a Mac with System Integrity Protection")
}

// keyPolicy extracts the key policy from the credential certificate, if
// present. Like the nonce extension, the value is a DER
// sequence holding a single octet string, possibly under a context tag.
func keyPolicy(c *x509.Certificate) (policy []byte, present bool, err error) {
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidAppAttestKeyPolicy) {
			continue
		}
		if present {
			return nil, false, invalid("two key policy extensions")
		}
		if policy, err = singleOctetString(ext.Value); err != nil {
			return nil, false, invalid("bad key policy extension")
		}
		present = true
	}
	return policy, present, nil
}

// singleOctetString decodes SEQUENCE { OCTET STRING } or SEQUENCE { [n]
// EXPLICIT OCTET STRING }.
func singleOctetString(der []byte) ([]byte, error) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &seq); err != nil || len(rest) != 0 ||
		seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, errors.New("not a sequence")
	}
	var inner asn1.RawValue
	if rest, err := asn1.Unmarshal(seq.Bytes, &inner); err != nil || len(rest) != 0 {
		return nil, errors.New("not a single element")
	}
	if inner.Class == asn1.ClassContextSpecific && inner.IsCompound {
		var unwrapped asn1.RawValue
		if rest, err := asn1.Unmarshal(inner.Bytes, &unwrapped); err != nil || len(rest) != 0 {
			return nil, errors.New("not a single element")
		}
		inner = unwrapped
	}
	if inner.Class != asn1.ClassUniversal || inner.Tag != asn1.TagOctetString || inner.IsCompound {
		return nil, errors.New("not an octet string")
	}
	return inner.Bytes, nil
}

// iosShaped reports whether a key policy has the shape of the policy of
// iPhone keys: SEQUENCE { UTF8String version, SEQUENCE OF SEQUENCE {
// UTF8String operation, [1] EXPLICIT BOOLEAN TRUE } } with exactly the
// operations of iosKeyOperations, each allowed without a condition.
func iosShaped(policy []byte) bool {
	seq := func(r asn1.RawValue) bool {
		return r.Class == asn1.ClassUniversal && r.Tag == asn1.TagSequence && r.IsCompound
	}
	utf8 := func(r asn1.RawValue) bool {
		return r.Class == asn1.ClassUniversal && r.Tag == asn1.TagUTF8String && !r.IsCompound
	}
	var top, version, list asn1.RawValue
	if rest, err := asn1.Unmarshal(policy, &top); err != nil || len(rest) != 0 || !seq(top) {
		return false
	}
	rest, err := asn1.Unmarshal(top.Bytes, &version)
	if err != nil || !utf8(version) {
		return false
	}
	if rest, err = asn1.Unmarshal(rest, &list); err != nil || len(rest) != 0 || !seq(list) {
		return false
	}
	unconditional := []byte{0x01, 0x01, 0xff} // BOOLEAN TRUE
	var ops []string
	for b := list.Bytes; len(b) > 0; {
		var entry, name, cond asn1.RawValue
		if b, err = asn1.Unmarshal(b, &entry); err != nil || !seq(entry) {
			return false
		}
		r, err := asn1.Unmarshal(entry.Bytes, &name)
		if err != nil || !utf8(name) {
			return false
		}
		if r, err = asn1.Unmarshal(r, &cond); err != nil || len(r) != 0 ||
			cond.Class != asn1.ClassContextSpecific || cond.Tag != 1 || !cond.IsCompound || !bytes.Equal(cond.Bytes, unconditional) {
			return false
		}
		ops = append(ops, string(name.Bytes))
	}
	slices.Sort(ops)
	return slices.Equal(ops, iosKeyOperations)
}

// osName returns the OS name in the credential certificate, or "" if it
// carries none. The extension is a SEQUENCE of [n] EXPLICIT values; the
// name is an OCTET STRING or UTF8String under osNameTag ("iphoneos" in
// Apple's sample).
func osName(c *x509.Certificate) string {
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidAppAttestOS) {
			continue
		}
		var seq asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &seq); err != nil || len(rest) != 0 || seq.Tag != asn1.TagSequence || !seq.IsCompound {
			return ""
		}
		for b := seq.Bytes; len(b) > 0; {
			var field asn1.RawValue
			var err error
			if b, err = asn1.Unmarshal(b, &field); err != nil {
				return ""
			}
			if field.Class != asn1.ClassContextSpecific || field.Tag != osNameTag || !field.IsCompound {
				continue
			}
			var name asn1.RawValue
			if rest, err := asn1.Unmarshal(field.Bytes, &name); err != nil || len(rest) != 0 || name.IsCompound ||
				(name.Tag != asn1.TagOctetString && name.Tag != asn1.TagUTF8String) {
				return ""
			}
			return string(name.Bytes)
		}
	}
	return ""
}

// isMacOS reports whether an OS name is one of macOS (including Mac
// Catalyst).
func isMacOS(name string) bool {
	switch strings.ToLower(name) {
	case "macos", "macosx", "maccatalyst", "iosmac":
		return true
	}
	return false
}

// macPolicyOK compares a key policy with MacKeyPolicy. Apple prints the
// value in base64, so both the decoded bytes and the printed text count as
// that exact value.
func macPolicyOK(policy []byte) bool {
	want, _ := base64.StdEncoding.DecodeString(MacKeyPolicy)
	return bytes.Equal(policy, want) || string(policy) == MacKeyPolicy
}

type assertionObject struct {
	Signature         []byte `cbor:"signature"`
	AuthenticatorData []byte `cbor:"authenticatorData"`
}

// VerifyAssertion checks an assertion made with an attested key for
// clientDataHash and returns its counter, which the caller stores. counter
// is the last counter stored for the key; the new one must be greater. The
// steps follow Apple's list in "Verify the assertion".
func (v *AppAttest) VerifyAssertion(publicKey []byte, counter uint32, assertion, clientDataHash []byte) (uint32, error) {
	if len(assertion) > maxAssertionSize {
		return 0, invalid("assertion too large")
	}
	var as assertionObject
	if err := appAttestDec.Unmarshal(assertion, &as); err != nil {
		return 0, invalid("assertion is not valid CBOR")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), publicKey)
	if err != nil {
		return 0, invalid("bad stored key")
	}
	// 1-3. The signature covers nonce = SHA-256(authenticatorData ||
	// clientDataHash) with ECDSA P-256 and SHA-256.
	h := sha256.New()
	h.Write(as.AuthenticatorData)
	h.Write(clientDataHash)
	nonce := h.Sum(nil)
	digest := sha256.Sum256(nonce)
	if !ecdsa.VerifyASN1(pub, digest[:], as.Signature) {
		return 0, invalid("bad assertion signature")
	}
	ad, err := parseAuthData(as.AuthenticatorData)
	if err != nil {
		return 0, err
	}
	// 4-5. RP ID and a counter that only grows.
	if v.app(ad.rpIDHash) == "" {
		return 0, invalid("assertion for another app")
	}
	if ad.flags&flagAttested != 0 {
		return 0, invalid("assertion with credential data")
	}
	if ad.counter <= counter {
		return 0, invalid("assertion counter did not grow")
	}
	// 6 is the caller's binding of clientDataHash to the request; 7-8:
	if err := v.checkExtensions(ad.extensions); err != nil {
		return 0, err
	}
	return ad.counter, nil
}

// uint32Value reads a UInt32 extension value: a CBOR unsigned integer, or
// four bytes in little-endian order as in Apple's sample attestation.
func uint32Value(v any) (uint32, bool) {
	switch x := v.(type) {
	case uint64:
		return uint32(x), x <= 1<<32-1
	case []byte:
		if len(x) == 4 {
			return binary.LittleEndian.Uint32(x), true
		}
	}
	return 0, false
}

// compareVersions compares dotted numeric versions ("1.2.10" > "1.2.9").
// A part that is not a number compares as 0.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}
