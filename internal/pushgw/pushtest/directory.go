package pushtest

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Directory serves a post office directory signed with three keys of its
// own, with an ETag and conditional GETs like the real one.
type Directory struct {
	URL  string
	Keys []dearpost.HybridPublicKey

	t       *testing.T
	signers []*dearpost.SigningKey
	witness *dearpost.SigningKey

	mu     sync.Mutex
	doc    []byte
	status int // if set, answered in place of the document
	full   int // requests answered with the document
	same   int // requests answered with "not modified"
	failed int // requests answered with status
}

// Listed is an entry of the directory: the name and the domain key.
type Listed struct {
	Domain string
	Key    dearpost.HybridPublicKey
}

// NewDirectory starts a server that answers 404 until Publish or Serve.
func NewDirectory(t *testing.T) *Directory {
	t.Helper()
	key := func() *dearpost.SigningKey {
		k, err := dearpost.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	d := &Directory{t: t, witness: key(), status: http.StatusNotFound}
	for range 3 {
		k := key()
		d.signers, d.Keys = append(d.signers, k), append(d.Keys, k.Public())
	}
	srv := httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(srv.Close)
	d.URL = srv.URL + "/v0/directory"
	return d
}

func (d *Directory) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.status != 0 {
		d.failed++
		w.WriteHeader(d.status)
		return
	}
	tag := strconv.Quote(fmt.Sprintf("%x", sha256.Sum256(d.doc)))
	if r.Header.Get("If-None-Match") == tag {
		d.same++
		w.WriteHeader(http.StatusNotModified)
		return
	}
	d.full++
	w.Header().Set("ETag", tag)
	w.Write(d.doc)
}

// Sign returns a directory issued at a time that lists post offices, signed
// with the keys named by their index, as a post office answers it. Nobody
// has confirmed it: it counts as the newest for 30 days and is valid for
// 400.
func (d *Directory) Sign(issued time.Time, signers []int, offices ...Listed) []byte {
	d.t.Helper()
	doc := dearpost.Directory{V: dearpost.Version, Issued: uint64(issued.Unix()), ValidUntil: uint64(issued.Add(dearpost.MaxDirectoryValidity).Unix()),
		Witnesses:   []dearpost.DirectoryWitness{{Domain: "witness.example.com", Operator: "Witness", Key: d.witness.Public()}},
		ConfirmedBy: []string{"witness.example.com"}}
	for _, o := range offices {
		doc.Offices = append(doc.Offices, dearpost.DirectoryOffice{Domains: []string{o.Domain}, DomainKeyFingerprint: o.Key.Fingerprint(),
			Country: "SK", Operator: "Example", PrivacyPolicy: "https://example.org/privacy/", Limits: "https://example.org/limits/",
			AbuseContacts: []string{"abuse@" + o.Domain}, Witnesses: []string{"witness.example.com"}})
	}
	data, err := dearpost.BuildDirectory(doc)
	if err != nil {
		d.t.Fatal(err)
	}
	for _, i := range signers {
		if data, err = dearpost.SignDirectory(data, d.signers[i]); err != nil {
			d.t.Fatal(err)
		}
	}
	signed, err := dearpost.ParseDirectory(data)
	if err != nil {
		d.t.Fatal(err)
	}
	c, err := signed.WithConfirmations()
	if err != nil {
		d.t.Fatal(err)
	}
	return c.Answer()
}

// Publish serves a directory issued at a time that lists offices.
func (d *Directory) Publish(issued time.Time, offices ...Listed) {
	d.t.Helper()
	d.Serve(d.Sign(issued, []int{0, 1}, offices...), 0)
}

// Serve answers with a document or, if it is not 0, with an HTTP status.
func (d *Directory) Serve(doc []byte, status int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.doc, d.status = slices.Clone(doc), status
}

// Requests returns how many requests were answered with the document, with
// "not modified" and with a failure.
func (d *Directory) Requests() (full, same, failed int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.full, d.same, d.failed
}
