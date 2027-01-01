package office

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// TestKTDirectoryWitnesses runs two post offices of one operator that
// witness each other, as the directory lists them (sections 15.4 and
// 16.9), and a client that follows a directory signed by two of three
// throwaway directory keys. It accepts heads with the cosignature of the
// listed witness, and refuses a head without it, also when the head
// carries the cosignature of a witness the directory lists, but not for
// that office.
func TestKTDirectoryWitnesses(t *testing.T) {
	// strip, if set, drops cosignatures from a.test's answers to lookups
	// of alice@a.test.
	var strip atomic.Value // func(dearpost.Cosignature) bool
	wrap := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			drop, _ := strip.Load().(func(dearpost.Cosignature) bool)
			if drop == nil || r.URL.Path != "/v0/federation/address/alice@a.test" {
				h.ServeHTTP(rw, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			var lr dearpost.LookupResponse
			if rec.Code != http.StatusOK || dearpost.Unmarshal(rec.Body.Bytes(), &lr) != nil || lr.KTProof == nil {
				t.Errorf("lookup answer %d", rec.Code)
				rw.WriteHeader(http.StatusInternalServerError)
				return
			}
			var kept []dearpost.Cosignature
			for _, c := range lr.KTProof.Head.Cosigs {
				if !drop(c) {
					kept = append(kept, c)
				}
			}
			lr.KTProof.Head.Cosigs = kept
			rw.Header().Set("Content-Type", dearpost.ContentType)
			rw.WriteHeader(http.StatusOK)
			rw.Write(dearpost.MustMarshal(lr))
		})
	}
	// a.test also asks c.test to cosign, a witness of another operator
	// that the directory lists, but not for a.test.
	w := newKTWorld(t,
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"b.test", "c.test"}, witnessFor: []string{"b.test"}, wrap: wrap},
		ktSpec{name: "b.test", domain: "b.test", witnesses: []string{"a.test"}, witnessFor: []string{"a.test"}},
		ktSpec{name: "c.test", domain: "c.test", witnessFor: []string{"a.test"}},
	)
	ctx := context.Background()
	now := w.clk.Now()

	// The directory, signed by two of the three directory keys.
	var keys []*dearpost.SigningKey
	var shipped []dearpost.HybridPublicKey
	for range 3 {
		k, err := dearpost.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		keys, shipped = append(keys, k), append(shipped, k.Public())
	}
	office := func(domain, witness string) dearpost.DirectoryOffice {
		return dearpost.DirectoryOffice{
			Domains: []string{domain}, DomainKeyFingerprint: w.offices[domain].DomainKey().Fingerprint(),
			Country: "SK", Operator: "Example Mail",
			PrivacyPolicy: "https://" + domain + "/privacy/", Limits: "https://" + domain + "/limits/",
			AbuseContacts: []string{"abuse@" + domain}, Witnesses: []string{witness},
		}
	}
	data, err := dearpost.BuildDirectory(dearpost.Directory{
		V: dearpost.Version, Issued: uint64(now.Unix()), ValidUntil: uint64(now.Add(30 * 24 * time.Hour).Unix()),
		Offices: []dearpost.DirectoryOffice{office("a.test", "b.test"), office("b.test", "a.test")},
		Witnesses: []dearpost.DirectoryWitness{
			{Domain: "a.test", Operator: "Example Mail", Key: w.offices["a.test"].DomainKey()},
			{Domain: "b.test", Operator: "Example Mail", Key: w.offices["b.test"].DomainKey()},
			{Domain: "c.test", Operator: "Other Witness", Key: w.offices["c.test"].DomainKey()},
		},
		ConfirmedBy: []string{"a.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys[1:] {
		if data, err = dearpost.SignDirectory(data, k); err != nil {
			t.Fatal(err)
		}
	}
	signed, err := dearpost.ParseDirectory(data)
	if err != nil {
		t.Fatal(err)
	}
	c, err := signed.WithConfirmations()
	if err != nil {
		t.Fatal(err)
	}
	dir := &client.DirectoryKeeper{Keys: shipped, Now: w.clk.Now}
	if err := dir.Load(client.DirectoryState{}, c.Answer()); err != nil {
		t.Fatal(err)
	}
	d := dir.Current()
	for _, o := range d.Offices {
		if q := kt.Majority(len(o.Witnesses)); q != 1 {
			t.Fatalf("%s: quorum %d", o.Domains[0], q)
		}
	}

	w.userAt("a.test", "alice@a.test", nil)
	w.epoch() // the heads of epoch 0 have no cosignatures (section 16.9)
	for n, want := range map[string]int{"a.test": 2, "b.test": 1} {
		if got := w.head(n, 1).CosigCount(); got != want {
			t.Fatalf("%s: epoch 1 has %d cosignatures", n, got)
		}
	}
	dev, err := dearpost.NewDevice("carl@b.test", nil, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	carl := w.clientFor("b.test", dev, nil, false)
	carl.Directory = dir
	if _, err := carl.Register(ctx, 10); err != nil {
		t.Fatalf("register under the directory: %v", err)
	}
	if _, err := carl.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("lookup of a cosigned head: %v", err)
	}
	w.epoch()
	if _, err := carl.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if sh := carl.KT.SeenHeads("a.test"); len(sh) != 1 || sh[0].Epoch != 2 {
		t.Fatalf("heads seen: %+v", sh)
	}

	// Without b.test's cosignature the head does not count, though c.test
	// cosigned it: c.test is not a witness of a.test in the directory.
	for name, drop := range map[string]func(dearpost.Cosignature) bool{
		"only c.test":     func(c dearpost.Cosignature) bool { return c.Witness == "b.test" },
		"no cosignatures": func(dearpost.Cosignature) bool { return true },
	} {
		strip.Store(drop)
		if _, err := carl.Lookup(ctx, "alice@a.test"); !errors.Is(err, kt.ErrWitnesses) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	strip.Store((func(dearpost.Cosignature) bool)(nil))
	if _, err := carl.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}

	// A client without the directory holds a.test to nothing: it accepts
	// the head without cosignatures.
	strip.Store(func(dearpost.Cosignature) bool { return true })
	if _, err := w.userAt("b.test", "dora@b.test", nil).Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("without the directory: %v", err)
	}
}
