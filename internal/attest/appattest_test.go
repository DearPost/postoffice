package attest

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/attest/attesttest"
	"github.com/fxamacker/cbor/v2"
)

// TestAppleSampleAttestation checks the verifier against the sample
// attestation in Apple's "Attestation object validation guide": a real
// object signed by Apple's App Attestation CA for team 1234567890, bundle
// com.example.myapp. The sample appends the raw challenge to the
// authenticator data instead of its hash, so clientDataHash is the
// challenge itself here.
func TestAppleSampleAttestation(t *testing.T) {
	raw, err := os.ReadFile("testdata/apple_attestation_guide.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		AppID      string `json:"app_id"`
		ClientData string `json:"client_data"`
		KeyID      string `json:"key_id"`
		Object     string `json:"attestation_object"`
		Nonce      string `json:"nonce"`
		VerifyAt   string `json:"verify_at"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	keyID, _ := base64.StdEncoding.DecodeString(vec.KeyID)
	obj, _ := base64.StdEncoding.DecodeString(vec.Object)
	at, _ := time.Parse(time.RFC3339, vec.VerifyAt)
	v := &AppAttest{AppID: vec.AppID, Now: func() time.Time { return at }, Categories: []uint32{1}}
	k, err := v.VerifyAttestation(keyID, obj, []byte(vec.ClientData))
	if err != nil {
		t.Fatalf("Apple's sample attestation: %v", err)
	}
	if sum := sha256.Sum256(k.PublicKey); !bytes.Equal(sum[:], keyID) || k.Counter != 0 {
		t.Fatal("attested key does not match the key id")
	}
	if v.UnknownKeyPolicies() != 0 {
		t.Fatal("Apple's iPhone key policy is not recognised")
	}
	// The sample (an iPhone app) carries the iPhone key policy and OS
	// name; configured as a Mac app, the same attestation is refused.
	mac := &AppAttest{AppID: "0000000000.other", MacAppID: vec.AppID, Now: v.Now, Categories: []uint32{1}}
	if _, err := mac.VerifyAttestation(keyID, obj, []byte(vec.ClientData)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("iPhone key policy accepted for a Mac app: %v", err)
	}
	cred, err := x509.ParseCertificate(func() []byte {
		var a attestationObject
		cbor.Unmarshal(obj, &a)
		return a.AttStmt.X5C[0]
	}())
	if err != nil {
		t.Fatal(err)
	}
	if policy, ok, err := keyPolicy(cred); !ok || err != nil || !iosShaped(policy) || !bytes.Equal(policy, attesttest.IOSKeyPolicy()) {
		t.Fatal("the sample's key policy is not the iPhone shape")
	}
	if osName(cred) != "iphoneos" {
		t.Fatalf("OS name %q", osName(cred))
	}
	// The nonce in the credential certificate is the one Apple lists.
	var att attestationObject
	if err := cbor.Unmarshal(obj, &att); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(append(append([]byte(nil), att.AuthData...), vec.ClientData...))
	if want, _ := base64.StdEncoding.DecodeString(vec.Nonce); !bytes.Equal(h[:], want) {
		t.Fatal("nonce differs from Apple's")
	}

	// The same object fails every check it should.
	cases := map[string]*AppAttest{
		"other app":         {AppID: "1234567890.com.example.other", Now: v.Now, Categories: []uint32{1}},
		"development env":   {AppID: vec.AppID, Now: v.Now, Development: true, Categories: []uint32{1}},
		"category refused":  {AppID: vec.AppID, Now: v.Now},
		"certificate later": {AppID: vec.AppID, Now: func() time.Time { return at.AddDate(0, 1, 0) }, Categories: []uint32{1}},
		"version too old":   {AppID: vec.AppID, Now: v.Now, Categories: []uint32{1}, MinBundleVersion: "2"},
	}
	for name, bad := range cases {
		if _, err := bad.VerifyAttestation(keyID, obj, []byte(vec.ClientData)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := v.VerifyAttestation(keyID, obj, []byte("another challenge")); !errors.Is(err, ErrInvalid) {
		t.Errorf("other challenge: %v", err)
	}
	other := sha256.Sum256([]byte("other key"))
	if _, err := v.VerifyAttestation(other[:], obj, []byte(vec.ClientData)); !errors.Is(err, ErrInvalid) {
		t.Errorf("other key id: %v", err)
	}
}

func TestAppAttestGenerated(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	ca := attesttest.NewAppAttestCA(clock)
	const app = "TEAMID1234.app.dearpost.ios"
	v := &AppAttest{AppID: app, Roots: ca.Roots(), Now: clock}
	dev := ca.NewDevice(app, false)
	cdh := sha256.Sum256([]byte("request"))

	k, err := v.VerifyAttestation(dev.KeyID(), dev.Attest(cdh[:]), cdh[:])
	if err != nil {
		t.Fatal(err)
	}
	c1, err := v.VerifyAssertion(k.PublicKey, k.Counter, dev.Assert(cdh[:]), cdh[:])
	if err != nil || c1 != 1 {
		t.Fatalf("assertion: %d %v", c1, err)
	}
	// Replayed and reordered assertions fail on the counter.
	old := dev.AssertWithCounter(cdh[:], 1)
	if _, err := v.VerifyAssertion(k.PublicKey, c1, old, cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("replayed assertion: %v", err)
	}
	if _, err := v.VerifyAssertion(k.PublicKey, c1, dev.Assert(cdh[:]), []byte("other")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("assertion for another request: %v", err)
	}
	other := ca.NewDevice(app, false)
	if _, err := v.VerifyAssertion(k.PublicKey, c1, other.Assert(cdh[:]), cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("assertion by another key: %v", err)
	}
	foreign := ca.NewDevice("TEAMID1234.app.other", false)
	if _, err := v.VerifyAttestation(foreign.KeyID(), foreign.Attest(cdh[:]), cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("other app: %v", err)
	}
	// A development key is refused in production and accepted with a
	// development build in development.
	devKey := ca.NewDevice(app, true)
	devKey.Category = CategoryDevelopment
	if _, err := v.VerifyAttestation(devKey.KeyID(), devKey.Attest(cdh[:]), cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("development key in production: %v", err)
	}
	vd := &AppAttest{AppID: app, Roots: ca.Roots(), Now: clock, Development: true}
	if _, err := vd.VerifyAttestation(devKey.KeyID(), devKey.Attest(cdh[:]), cdh[:]); err != nil {
		t.Fatalf("development key in development: %v", err)
	}
	// A development build of a production key is refused by default.
	dev.Category = CategoryDevelopment
	if _, err := v.VerifyAttestation(dev.KeyID(), dev.Attest(cdh[:]), cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("development build in production: %v", err)
	}
	dev.Category = 0 // older systems send no extensions
	if _, err := v.VerifyAttestation(dev.KeyID(), dev.Attest(cdh[:]), cdh[:]); err != nil {
		t.Fatalf("without extensions: %v", err)
	}
	// A chain from another CA.
	stranger := attesttest.NewAppAttestCA(clock).NewDevice(app, false)
	if _, err := v.VerifyAttestation(stranger.KeyID(), stranger.Attest(cdh[:]), cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("foreign CA: %v", err)
	}
	// A certificate whose nonce does not cover the authenticator data.
	bad := dev.AttestWithNonce(make([]byte, 37), cdh[:])
	if _, err := v.VerifyAttestation(dev.KeyID(), bad, cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong nonce: %v", err)
	}
	// Apple's real root does not accept the test chain.
	real := &AppAttest{AppID: app, Now: clock}
	if _, err := real.VerifyAttestation(dev.KeyID(), dev.Attest(cdh[:]), cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("test chain under Apple's root: %v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.0", "1", 0}, {"1.2.10", "1.2.9", 1}, {"2", "10", -1}, {"1.0.1", "1.0", 1}} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%s, %s) = %d", c.a, c.b, got)
		}
	}
}

func FuzzAttestationObject(f *testing.F) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ca := attesttest.NewAppAttestCA(func() time.Time { return now })
	dev := ca.NewDevice("T.app", false)
	cdh := sha256.Sum256([]byte("x"))
	f.Add(dev.Attest(cdh[:]))
	if raw, err := os.ReadFile("testdata/apple_attestation_guide.json"); err == nil {
		var vec struct {
			Object string `json:"attestation_object"`
		}
		if json.Unmarshal(raw, &vec) == nil {
			b, _ := base64.StdEncoding.DecodeString(vec.Object)
			f.Add(b)
		}
	}
	v := &AppAttest{AppID: "T.app", Roots: ca.Roots(), Now: func() time.Time { return now }}
	f.Fuzz(func(t *testing.T, obj []byte) {
		v.VerifyAttestation(dev.KeyID(), obj, cdh[:])
	})
}

func FuzzAuthData(f *testing.F) {
	f.Add(make([]byte, 37))
	f.Add(append(make([]byte, 32), 0x40, 0, 0, 0, 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := parseAuthData(b)
		if err == nil && len(a.rpIDHash) != 32 {
			t.Fatal("short RP ID hash accepted")
		}
	})
}

func FuzzAssertion(f *testing.F) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	ca := attesttest.NewAppAttestCA(func() time.Time { return now })
	dev := ca.NewDevice("T.app", false)
	cdh := sha256.Sum256([]byte("x"))
	v := &AppAttest{AppID: "T.app", Roots: ca.Roots(), Now: func() time.Time { return now }}
	k, err := v.VerifyAttestation(dev.KeyID(), dev.Attest(cdh[:]), cdh[:])
	if err != nil {
		f.Fatal(err)
	}
	f.Add(dev.Assert(cdh[:]))
	f.Fuzz(func(t *testing.T, as []byte) {
		v.VerifyAssertion(k.PublicKey, 0, as, cdh[:])
	})
}

func TestAppAttestKeyPolicy(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	ca := attesttest.NewAppAttestCA(clock)
	const ios, mac = "TEAMID1234.app.dearpost.ios", "TEAMID1234.app.dearpost.mac"
	cdh := sha256.Sum256([]byte("request"))
	p := attesttest.MacKeyPolicy()
	weakMac := append(p[:len(p)-1:len(p)-1], 0) // SIP off or reduced security
	reordered := []byte{0x30, 0x43, 0x0c, 0x02, '1', '1', 0x30, 0x3d}
	for _, op := range []string{"ock", "odel", "osgn", "oa", "okd"} {
		e := append([]byte{0x0c, byte(len(op))}, op...)
		e = append(e, 0xa1, 0x03, 0x01, 0x01, 0xff)
		reordered = append(append(reordered, 0x30, byte(len(e))), e...)
	}
	if !bytes.Equal(reordered[:2], []byte{0x30, 0x43}) || len(reordered) != len(attesttest.IOSKeyPolicy()) {
		t.Fatal("reordered policy is malformed")
	}
	cases := []struct {
		name    string
		appID   string
		policy  []byte
		os      string
		allow   bool // AllowUnknownKeyPolicies
		ok      bool
		unknown bool // counted as an unknown policy
		bare    bool // counted as a key with neither a policy nor an OS name
	}{
		{"Mac with SIP, Mac app", mac, p, "macosx", false, true, false, false},
		{"Mac with SIP, policy as printed", mac, []byte(MacKeyPolicy), "", false, true, false, false},
		{"Mac with SIP, iOS app", ios, p, "macosx", false, true, false, false},
		{"Mac without SIP, Mac app", mac, weakMac, "macosx", false, false, true, false},
		{"Mac without SIP, iOS app", ios, weakMac, "", false, false, true, false},
		{"Mac without SIP, iOS app, rule off", ios, weakMac, "", true, true, true, false},
		{"Mac without SIP, Mac app, rule off", mac, weakMac, "", true, false, true, false},
		{"Mac app without a policy", mac, nil, "", false, false, false, true},
		{"iPhone", ios, attesttest.IOSKeyPolicy(), "iphoneos", false, true, false, false},
		{"iPhone, operations in another order", ios, reordered, "iphoneos", false, true, false, false},
		{"iPhone without a policy (older iOS)", ios, nil, "", false, true, false, true},
		{"iPhone without a policy, with the OS name", ios, nil, "iphoneos", false, true, false, false},
		{"iPhone policy under the Mac app", mac, attesttest.IOSKeyPolicy(), "iphoneos", false, false, false, false},
		{"unknown policy, iOS app", ios, []byte("some policy"), "iphoneos", false, false, true, false},
		{"iPhone-shaped policy on macOS", ios, attesttest.IOSKeyPolicy(), "macosx", false, false, true, false},
		{"no policy on macOS", ios, nil, "macosx", false, false, true, false},
		{"no policy on Mac Catalyst", ios, nil, "maccatalyst", false, false, true, false},
	}
	for _, c := range cases {
		v := &AppAttest{AppID: ios, MacAppID: mac, Roots: ca.Roots(), Now: clock, AllowUnknownKeyPolicies: c.allow}
		d := ca.NewDevice(c.appID, false)
		d.KeyPolicy, d.OSName = c.policy, c.os
		k, err := v.VerifyAttestation(d.KeyID(), d.Attest(cdh[:]), cdh[:])
		if c.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if n := v.UnknownKeyPolicies(); n != map[bool]int64{true: 1}[c.unknown] {
			t.Errorf("%s: %d unknown policies counted", c.name, n)
		}
		if n := v.BareKeys(); n != map[bool]int64{true: 1}[c.bare] {
			t.Errorf("%s: %d keys without a policy or OS name counted", c.name, n)
		}
		if c.ok {
			if _, err := v.VerifyAssertion(k.PublicKey, 0, d.Assert(cdh[:]), cdh[:]); err != nil {
				t.Errorf("%s: assertion: %v", c.name, err)
			}
		}
	}
	// Without MacAppID a Mac signing identifier is another app.
	only := &AppAttest{AppID: ios, Roots: ca.Roots(), Now: clock}
	m := ca.NewDevice(mac, false)
	m.KeyPolicy = p
	if _, err := only.VerifyAttestation(m.KeyID(), m.Attest(cdh[:]), cdh[:]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Mac app not configured: %v", err)
	}
}

func TestIOSShaped(t *testing.T) {
	if !iosShaped(attesttest.IOSKeyPolicy()) {
		t.Fatal("Apple's iPhone policy")
	}
	ios := attesttest.IOSKeyPolicy()
	for name, p := range map[string][]byte{
		"Mac":       attesttest.MacKeyPolicy(),
		"empty":     nil,
		"text":      []byte("iphone"),
		"truncated": ios[:len(ios)-1],
		"trailing":  append(append([]byte(nil), ios...), 0),
		"condition": bytes.Replace(ios, []byte{0xa1, 0x03, 0x01, 0x01, 0xff}, []byte{0xa1, 0x03, 0x01, 0x01, 0x00}, 1),
	} {
		if iosShaped(p) {
			t.Errorf("%s policy taken for an iPhone", name)
		}
	}
}

func TestSingleOctetString(t *testing.T) {
	want := []byte("policy")
	plain, _ := asn1.Marshal(struct{ P []byte }{want})
	tagged, _ := asn1.Marshal(struct {
		P []byte `asn1:"explicit,tag:1"`
	}{want})
	for _, der := range [][]byte{plain, tagged} {
		got, err := singleOctetString(der)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%x: %q %v", der, got, err)
		}
	}
	two, _ := asn1.Marshal(struct{ A, B []byte }{want, want})
	notOctets, _ := asn1.Marshal(struct{ N int }{5})
	for _, der := range [][]byte{two, notOctets, want, append(plain, 0)} {
		if _, err := singleOctetString(der); err == nil {
			t.Fatalf("accepted %x", der)
		}
	}
}
