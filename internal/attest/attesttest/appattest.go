// Package attesttest builds the tokens and attestations that real devices
// and identity providers produce, signed by generated test keys, and runs
// local stand-ins for the provider services. Tests point the verifiers of
// package attest at them; nothing here is used in production.
package attesttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// AppAttestCA is a test stand-in for Apple's App Attestation CA: a root and
// an intermediate that issue credential certificates.
type AppAttestCA struct {
	Root      *x509.Certificate
	rootKey   *ecdsa.PrivateKey
	Inter     *x509.Certificate
	interKey  *ecdsa.PrivateKey
	Now       func() time.Time
	serialMu  sync.Mutex
	serialNum int64
}

// NewAppAttestCA creates a root and an intermediate valid for ten years
// around now.
func NewAppAttestCA(now func() time.Time) *AppAttestCA {
	ca := &AppAttestCA{Now: now}
	ca.rootKey = mustKey(elliptic.P384())
	ca.interKey = mustKey(elliptic.P384())
	t := now()
	root := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test App Attestation Root CA"},
		NotBefore:             t.Add(-24 * time.Hour),
		NotAfter:              t.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	ca.Root = mustCert(root, root, &ca.rootKey.PublicKey, ca.rootKey)
	inter := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test App Attestation CA 1"},
		NotBefore:             t.Add(-24 * time.Hour),
		NotAfter:              t.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	ca.Inter = mustCert(inter, ca.Root, &ca.interKey.PublicKey, ca.rootKey)
	ca.serialNum = 100
	return ca
}

// Roots returns a pool with the test root.
func (ca *AppAttestCA) Roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Root)
	return p
}

// MacKeyPolicy returns the key policy of a Mac with SIP and full security,
// as Apple prints it, decoded.
func MacKeyPolicy() []byte {
	b, err := base64.StdEncoding.DecodeString("MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB")
	if err != nil {
		panic(err)
	}
	return b
}

// IOSKeyPolicy returns the key policy of an iPhone key, as in Apple's
// sample attestation (iOS 27), decoded.
func IOSKeyPolicy() []byte {
	b, err := base64.StdEncoding.DecodeString("MEMMAjExMD0wCgwDb2tkoQMBAf8wCQwCb2GhAwEB/zALDARvc2duoQMBAf8wCwwEb2RlbKEDAQH/MAoMA29ja6EDAQH/")
	if err != nil {
		panic(err)
	}
	return b
}

// AppAttestDevice is one app install with one App Attest key.
type AppAttestDevice struct {
	CA            *AppAttestCA
	AppID         string
	Development   bool
	Category      uint32 // apple_validation_category_01; 0 leaves the extensions out
	BundleVersion string
	// KeyPolicy, if set, is the key policy (aclBlob) the credential
	// certificate carries: IOSKeyPolicy for an iPhone, MacKeyPolicy for a
	// Mac with SIP and full security.
	KeyPolicy []byte
	// OSName, if set, is the OS name the credential certificate carries
	// ("iphoneos" on an iPhone).
	OSName  string
	Key     *ecdsa.PrivateKey
	mu      sync.Mutex
	counter uint32
}

// NewDevice creates an install of the app with a fresh App Attest key.
// By default it claims App Store distribution.
func (ca *AppAttestCA) NewDevice(appID string, development bool) *AppAttestDevice {
	return &AppAttestDevice{CA: ca, AppID: appID, Development: development, Category: 4, BundleVersion: "1.0", Key: mustKey(elliptic.P256())}
}

func (d *AppAttestDevice) publicKey() []byte {
	k, err := d.Key.PublicKey.ECDH()
	if err != nil {
		panic(err)
	}
	return k.Bytes()
}

// KeyID is SHA-256 of the public key in X9.62 uncompressed form.
func (d *AppAttestDevice) KeyID() []byte {
	h := sha256.Sum256(d.publicKey())
	return h[:]
}

func (d *AppAttestDevice) extensions() []byte {
	if d.Category == 0 {
		return nil
	}
	cat := make([]byte, 4)
	binary.LittleEndian.PutUint32(cat, d.Category)
	b, err := cbor.Marshal(map[string]any{"apple_validation_category_01": cat, "apple_bundle_version_01": d.BundleVersion})
	if err != nil {
		panic(err)
	}
	return b
}

func (d *AppAttestDevice) rpIDHash() []byte {
	h := sha256.Sum256([]byte(d.AppID))
	return h[:]
}

// Attest returns an attestation object for clientDataHash, laid out like
// Apple's: authenticator data with the attested key and extensions, and a
// credential certificate that carries the nonce.
func (d *AppAttestDevice) Attest(clientDataHash []byte) []byte {
	keyID := d.KeyID()
	aaguid := []byte("appattest\x00\x00\x00\x00\x00\x00\x00")
	if d.Development {
		aaguid = []byte("appattestdevelop")
	}
	pub := d.publicKey()
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
	if err != nil {
		panic(err)
	}
	var ad []byte
	ad = append(ad, d.rpIDHash()...)
	ad = append(ad, 0x40)
	ad = append(ad, 0, 0, 0, 0)
	ad = append(ad, aaguid...)
	ad = append(ad, 0, byte(len(keyID)))
	ad = append(ad, keyID...)
	ad = append(ad, cose...)
	ad = append(ad, d.extensions()...)

	h := sha256.New()
	h.Write(ad)
	h.Write(clientDataHash)
	nonce := h.Sum(nil)
	return d.AttestWithNonce(ad, nonce)
}

// AttestWithNonce builds an attestation object from given authenticator
// data and certificate nonce, for tests of broken attestations.
func (d *AppAttestDevice) AttestWithNonce(authData, nonce []byte) []byte {
	ext, err := asn1.Marshal(struct {
		Nonce []byte `asn1:"explicit,tag:1"`
	}{nonce})
	if err != nil {
		panic(err)
	}
	exts := []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}, Value: ext}}
	if d.KeyPolicy != nil {
		// As in Apple's sample: SEQUENCE { [3] EXPLICIT OCTET STRING }.
		policy, err := asn1.Marshal(struct {
			Policy []byte `asn1:"explicit,tag:3"`
		}{d.KeyPolicy})
		if err != nil {
			panic(err)
		}
		exts = append(exts, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 6}, Value: policy})
	}
	if d.OSName != "" {
		// As in Apple's sample: SEQUENCE { ..., [1026] EXPLICIT OCTET STRING, ... }.
		os, err := asn1.Marshal(struct {
			Version []byte `asn1:"explicit,tag:1400"`
			OS      []byte `asn1:"explicit,tag:1026"`
		}{[]byte("27.0"), []byte(d.OSName)})
		if err != nil {
			panic(err)
		}
		exts = append(exts, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 7}, Value: os})
	}
	ca := d.CA
	ca.serialMu.Lock()
	ca.serialNum++
	serial := ca.serialNum
	ca.serialMu.Unlock()
	t := ca.Now()
	leaf := &x509.Certificate{
		SerialNumber:    big.NewInt(serial),
		Subject:         pkix.Name{CommonName: "test credential"},
		NotBefore:       t.Add(-time.Hour),
		NotAfter:        t.Add(72 * time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: exts,
	}
	cert := mustCert(leaf, ca.Inter, &d.Key.PublicKey, ca.interKey)
	obj, err := cbor.Marshal(map[string]any{
		"fmt":      "apple-appattest",
		"attStmt":  map[string]any{"x5c": [][]byte{cert.Raw, ca.Inter.Raw}, "receipt": []byte("test receipt")},
		"authData": authData,
	})
	if err != nil {
		panic(err)
	}
	return obj
}

// Assert returns an assertion for clientDataHash with the next counter.
func (d *AppAttestDevice) Assert(clientDataHash []byte) []byte {
	d.mu.Lock()
	d.counter++
	c := d.counter
	d.mu.Unlock()
	return d.AssertWithCounter(clientDataHash, c)
}

// AssertWithCounter returns an assertion with a given counter.
func (d *AppAttestDevice) AssertWithCounter(clientDataHash []byte, counter uint32) []byte {
	var ad []byte
	ad = append(ad, d.rpIDHash()...)
	ad = append(ad, 0)
	ad = binary.BigEndian.AppendUint32(ad, counter)
	ad = append(ad, d.extensions()...)
	h := sha256.New()
	h.Write(ad)
	h.Write(clientDataHash)
	nonce := h.Sum(nil)
	digest := sha256.Sum256(nonce)
	sig, err := ecdsa.SignASN1(rand.Reader, d.Key, digest[:])
	if err != nil {
		panic(err)
	}
	obj, err := cbor.Marshal(map[string]any{"signature": sig, "authenticatorData": ad})
	if err != nil {
		panic(err)
	}
	return obj
}

func mustKey(c elliptic.Curve) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func mustCert(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c
}
