package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// histTamper answers devices' history requests as a hostile office does:
// with a status, or with the honest answer edited.
type histTamper struct {
	now    func() time.Time
	status atomic.Int64
	edit   atomic.Pointer[func(*dearpost.KTHistoryResponse)]
}

func (tp *histTamper) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v0/kt/history/") {
			h.ServeHTTP(rw, r)
			return
		}
		rw.Header().Set("Date", tp.now().UTC().Format(http.TimeFormat))
		if s := tp.status.Load(); s != 0 {
			rw.WriteHeader(int(s))
			return
		}
		ed := tp.edit.Load()
		if ed == nil {
			h.ServeHTTP(rw, r)
			return
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			rw.WriteHeader(rec.Code)
			rw.Write(rec.Body.Bytes())
			return
		}
		var resp dearpost.KTHistoryResponse
		if err := dearpost.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			panic(err)
		}
		(*ed)(&resp)
		rw.Header().Set("Content-Type", dearpost.ContentType)
		rw.Write(dearpost.MustMarshal(resp))
	})
}

func (tp *histTamper) set(f func(*dearpost.KTHistoryResponse)) { tp.edit.Store(&f) }
func (tp *histTamper) honest()                                 { tp.edit.Store(nil); tp.status.Store(0) }

func hasEventKind(ev []kt.Event, k kt.EventKind) bool {
	for _, e := range ev {
		if e.Kind == k {
			return true
		}
	}
	return false
}

// forgeRebind stores, as a compromised office would, a version of an
// address under another identity key.
func forgeRebind(t *testing.T, w *ktWorld, name, address string) {
	t.Helper()
	ctx := context.Background()
	raw, _, err := w.offices[name].store.Record(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	var cur dearpost.AddressRecord
	if err := dearpost.Unmarshal(raw, &cur); err != nil {
		t.Fatal(err)
	}
	evil, _ := dearpost.NewDevice(address, nil, w.clk.Now())
	forged, err := dearpost.NewRecord(evil.Identity, cur.Address, cur.Version+1, []dearpost.DeviceCertificate{evil.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.offices[name].store.UpdateRecord(ctx, forged.Address, cur.Version, forged.Version, dearpost.MustMarshal(forged), nil, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
}

// An office that rebinds an address and then refuses the owner's devices
// the history cannot keep it from them. A malformed answer still has its
// current record checked; a refusal (503, 429) shows nothing, but the
// log's witnesses show that the log kept publishing, so the overdue alarm
// comes on schedule. A real outage raises nothing (section 16.8).
func TestKTHistoryRefusalsStillAlarm(t *testing.T) {
	for _, mode := range []string{"bad-base", "from-before-since", "503", "429", "outage"} {
		t.Run(mode, func(t *testing.T) {
			tp := &histTamper{}
			var asked atomic.Int64
			w := newKTWorld(t,
				ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
					return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
						if strings.HasPrefix(r.URL.Path, "/v0/kt/witness/") {
							asked.Add(1)
						}
						h.ServeHTTP(rw, r)
					})
				}},
				ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: tp.wrap},
			)
			tp.now = w.clk.Now
			ctx := context.Background()
			pol := func(domain string) kt.Policy {
				if domain != "a.test" {
					return kt.Policy{}
				}
				return kt.Policy{Witnesses: kt.WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w.test": w.offices["w.test"].DomainKey()}, Quorum: 1}}
			}
			alice := w.userAt("a.test", "alice@a.test", nil)
			w.epoch()
			alice.KT.Policy = pol
			alice.Discover = func(_ context.Context, domain string) (string, error) {
				if o, ok := w.offices[domain]; ok {
					return o.base, nil
				}
				return "", fmt.Errorf("no office for %s", domain)
			}
			known := map[string]bool{string(alice.Device.ID): true}
			owner := kt.Owner{KnownDevice: func(id []byte) bool { return known[string(id)] }}
			w.epoch()
			if _, err := alice.Monitor(ctx, owner); err != nil {
				t.Fatal(err)
			}
			w.epoch()
			forgeRebind(t, w, "a.test", "alice@a.test")
			w.epoch()
			switch mode {
			case "bad-base":
				tp.set(func(r *dearpost.KTHistoryResponse) { r.Base = bytes.Repeat([]byte{7}, 32) })
			case "from-before-since":
				tp.set(func(r *dearpost.KTHistoryResponse) { r.From = 0 })
			case "503", "outage":
				tp.status.Store(http.StatusServiceUnavailable)
			case "429":
				tp.status.Store(http.StatusTooManyRequests)
			}
			failed := w.clk.Now()
			ev, err := alice.Monitor(ctx, owner)
			if err == nil {
				t.Fatalf("first check after the rebind passed: %+v", ev)
			}
			if malformed := mode == "bad-base" || mode == "from-before-since"; malformed != hasEventKind(ev, kt.AlarmIdentityChanged) {
				t.Fatalf("first check after the rebind: %v %+v", err, ev)
			}
			var alarm *kt.AlarmError
			raised := time.Duration(0)
			for h := 0; h < 72 && raised == 0; h++ {
				if mode == "outage" {
					w.epoch("w.test") // the office publishes nothing
				} else {
					w.epoch()
				}
				if h%6 == 5 {
					if _, err := alice.Monitor(ctx, owner); errors.As(err, &alarm) {
						raised = w.clk.Now().Sub(failed)
					}
				}
			}
			// 48 hours from the first failed check; the device checks
			// every 6 hours.
			due := kt.OwnCheckOverdue
			switch {
			case mode == "outage" && raised != 0:
				t.Fatalf("alarm after %s of an outage", raised)
			case mode != "outage" && (raised < due || raised > due+6*time.Hour):
				t.Fatalf("overdue alarm after %s, want after %s", raised, due)
			}
			// Witnesses are asked only while the alarm hinges on them, at
			// most once a day.
			if n := asked.Load(); (mode == "bad-base" || mode == "from-before-since") && n != 0 || n > 2 {
				t.Fatalf("witnesses asked %d times", n)
			}
			if mode == "503" || mode == "429" {
				if n := asked.Load(); n != 1 {
					t.Fatalf("witnesses asked %d times before the alarm", n)
				}
			}
		})
	}
}

// Heads the log signed reach the owner's device in letters from other
// people: they too show that the log kept publishing.
func TestKTLetterHeadsAlarm(t *testing.T) {
	tp := &histTamper{}
	w := newKTWorld(t,
		ktSpec{name: "a.test", domain: "a.test", wrap: tp.wrap},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	tp.now = w.clk.Now
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	w.epoch()
	if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	tp.status.Store(http.StatusServiceUnavailable)
	var alarm *kt.AlarmError
	for h := 0; h < 49; h++ {
		w.epoch()
		if _, err := alice.Monitor(ctx, kt.Owner{}); errors.As(err, &alarm) {
			t.Fatalf("alarm after %d hours without evidence", h+1)
		}
	}
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	seen := bob.KT.SeenHeads("a.test")
	if len(seen) != 1 {
		t.Fatalf("bob's letter carries %d heads", len(seen))
	}
	if err := alice.CheckSeenHeads(ctx, seen); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Monitor(ctx, kt.Owner{}); !errors.As(err, &alarm) {
		t.Fatalf("no alarm with a fresh head from a letter: %v", err)
	}
}

// A new generation drops the versions the old one published after the
// device's last check; the device is told, with the window it could not
// check (section 16.8).
func TestKTGenerationGapReported(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	owner := kt.Owner{KnownDevice: func(id []byte) bool { return bytes.Equal(id, alice.Device.ID) }}
	w.epoch()
	if _, err := alice.Monitor(ctx, owner); err != nil {
		t.Fatal(err)
	}
	checked := w.clk.Now()
	backup := w.backup("a.test")
	w.epoch()
	forgeRebind(t, w, "a.test", "alice@a.test") // version 2, published for hours
	w.epoch()
	w.epoch()
	if err := w.restart("a.test", backup, func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	start := w.clk.Now()
	w.epoch()
	ev, err := alice.Monitor(ctx, owner)
	if errors.Is(err, kt.ErrHistoryRestart) {
		ev, err = alice.Monitor(ctx, owner)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ev {
		if e.Kind == kt.EventGenerationGap {
			if e.Since != uint64(checked.Unix()) || e.Until < e.Since || e.Until > uint64(start.Add(kt.EpochLength).Unix()) {
				t.Fatalf("gap window %d..%d, checked at %d", e.Since, e.Until, checked.Unix())
			}
			return
		}
	}
	t.Fatalf("no generation gap: %+v", ev)
}

// An office that answers a device whose checkpoint is old with fewer
// versions than it keeps is caught; one that truly dropped them passes,
// with the heads to show how old the first version it keeps is.
func TestKTStaleCheckpoint(t *testing.T) {
	tp := &histTamper{}
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test", wrap: tp.wrap})
	tp.now = w.clk.Now
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	sib := w.clientFor("a.test", alice.Device, nil, false) // the same keys, its own state
	known := map[string]bool{string(alice.Device.ID): true}
	owner := kt.Owner{KnownDevice: func(id []byte) bool { return known[string(id)] }}
	if _, err := alice.Monitor(ctx, owner); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(29*24*time.Hour + time.Hour)
	w.epoch()
	x := addDevice(t, sib, w.clk.Now()) // version 2: a device nobody knows
	w.epoch()
	w.epoch()
	tp.set(func(r *dearpost.KTHistoryResponse) {
		leaf, _ := kt.LeafFromWire(r.Lookup.KTProof.Leaf)
		h := leaf.History()
		r.From, r.Base, r.Versions = leaf.Version, h[:], []dearpost.KTVersion{}
	})
	// The first check after 29 days off fails: that starts a run of
	// failures, and is no overdue alarm by itself (section 16.8).
	_, err := alice.Monitor(ctx, owner)
	var alarm *kt.AlarmError
	if !errors.Is(err, kt.ErrHistorySkipped) || errors.As(err, &alarm) {
		t.Fatalf("answer without the versions: %v", err)
	}
	tp.honest()
	ev, err := alice.Monitor(ctx, owner)
	if err != nil || !hasEventKind(ev, kt.EventDeviceUnconfirmed) {
		t.Fatalf("honest answer: %v %+v", err, ev)
	}
	for _, e := range ev {
		if e.Kind == kt.EventDeviceUnconfirmed && !bytes.Equal(e.DeviceID, x.ID) {
			t.Fatalf("unconfirmed %x", e.DeviceID)
		}
	}

	// Versions 2 and 3 a day after the check, version 4 31 days later:
	// version 2 is pruned, and the answer starts after it.
	w2 := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	bea := w2.userAt("a.test", "bea@a.test", nil)
	w2.epoch()
	sib2 := w2.clientFor("a.test", bea.Device, nil, false)
	known2 := map[string]bool{string(bea.Device.ID): true}
	owner2 := kt.Owner{KnownDevice: func(id []byte) bool { return known2[string(id)] }}
	if _, err := bea.Monitor(ctx, owner2); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		d := addDevice(t, sib2, w2.clk.Now())
		known2[string(d.ID)] = true
		w2.epoch()
	}
	w2.clk.Advance(31 * 24 * time.Hour)
	w2.epoch()
	d := addDevice(t, sib2, w2.clk.Now())
	known2[string(d.ID)] = true
	w2.epoch()
	if err := w2.offices["a.test"].store.PruneHistory(ctx, w2.clk.Now().Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	ev, err = bea.Monitor(ctx, owner2)
	if err != nil || !hasEventKind(ev, kt.EventUncheckedBefore) {
		t.Fatalf("late answer after pruning: %v %+v", err, ev)
	}
	// The newest device's first check starts after the pruned version
	// too, and sees the version that added it.
	ev, err = w2.clientFor("a.test", d, nil, false).Monitor(ctx, owner2)
	if err != nil || hasEventKind(ev, kt.EventUncheckedBefore) {
		t.Fatalf("first check after pruning: %v %+v", err, ev)
	}
}

// A device that checks for the first time after versions it did not see
// is told so (section 16.8).
func TestKTFirstCheckLate(t *testing.T) {
	tp := &histTamper{}
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test", wrap: tp.wrap})
	tp.now = w.clk.Now
	ctx := context.Background()
	phone := w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	laptopDev := addDevice(t, phone, w.clk.Now()) // version 2
	w.epoch()
	x := addDevice(t, phone, w.clk.Now()) // version 3
	w.epoch()
	cur, err := phone.Lookup(ctx, "alice@a.test")
	if err != nil {
		t.Fatal(err)
	}
	var keep []dearpost.DeviceCertificate
	for _, d := range cur.Devices {
		if !bytes.Equal(d.DeviceID, x.ID) {
			keep = append(keep, d)
		}
	}
	next, _ := dearpost.NewRecord(phone.Device.Identity, cur.Address, cur.Version+1, keep, [][]byte{x.ID}) // version 4
	if err := phone.UpdateRecord(ctx, next); err != nil {
		t.Fatal(err)
	}
	w.epoch()
	laptop := w.clientFor("a.test", laptopDev, nil, false)
	known := map[string]bool{string(phone.Device.ID): true, string(laptopDev.ID): true}
	owner := kt.Owner{KnownDevice: func(id []byte) bool { return known[string(id)] }}
	tp.set(func(r *dearpost.KTHistoryResponse) {
		var h kt.Hash
		copy(h[:], r.Base)
		var vs []dearpost.KTVersion
		for _, kv := range r.Versions {
			if kv.Record.Version <= 3 {
				h = kt.HistoryHash(kv.Record.Version, kv.Epoch, kt.RecordHash(kv.Record), h)
				continue
			}
			vs = append(vs, kv)
		}
		r.From, r.Base, r.Versions = 3, h[:], vs
	})
	ev, err := laptop.Monitor(ctx, owner)
	if err == nil && !hasEventKind(ev, kt.EventUncheckedBefore) {
		t.Fatalf("a first check from version 3 passed silently: %+v", ev)
	}
}

// A restore a device was told about ends when the owner signs a later
// version, and a device that kept an old restore cannot undo the owner's
// later changes with it.
func TestKTRestoreEndsWithOwnerVersion(t *testing.T) {
	for _, monitorFirst := range []bool{true, false} {
		w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
		ctx := context.Background()
		phone := w.userAt("a.test", "alice@a.test", nil)
		w.epoch()
		laptopDev := addDevice(t, phone, w.clk.Now()) // version 2
		w.epoch()
		laptop := w.clientFor("a.test", laptopDev, nil, false)
		known := map[string]bool{string(phone.Device.ID): true, string(laptopDev.ID): true}
		owner := kt.Owner{KnownDevice: func(id []byte) bool { return known[string(id)] }}
		for _, c := range []*client.Client{phone, laptop} {
			if _, err := c.Monitor(ctx, owner); err != nil {
				t.Fatal(err)
			}
		}
		backup := w.backup("a.test")
		tablet := addDevice(t, phone, w.clk.Now()) // version 3
		known[string(tablet.ID)] = true
		w.epoch()
		w.epoch()
		for _, c := range []*client.Client{phone, laptop} {
			if _, err := c.Monitor(ctx, owner); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.restart("a.test", backup, func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
			t.Fatal(err)
		}
		w.epoch()
		for _, c := range []*client.Client{phone, laptop} {
			_, err := c.Monitor(ctx, owner)
			if errors.Is(err, kt.ErrHistoryRestart) {
				_, err = c.Monitor(ctx, owner)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := c.KT.Restored("alice@a.test"); !ok {
				t.Fatal("restore not reported")
			}
		}
		if err := phone.RestoreRecord(ctx); err != nil { // version 3 again
			t.Fatal(err)
		}
		w.epoch()
		// The tablet is lost: the phone revokes it.
		cur, err := phone.Lookup(ctx, "alice@a.test")
		if err != nil {
			t.Fatal(err)
		}
		next, _ := dearpost.NewRecord(phone.Device.Identity, cur.Address, cur.Version+1, cur.Devices, append(cur.Revoked, tablet.ID))
		if err := phone.UpdateRecord(ctx, next); err != nil {
			t.Fatal(err)
		}
		w.epoch()
		if monitorFirst {
			if _, err := laptop.Monitor(ctx, owner); err != nil {
				t.Fatal(err)
			}
			if _, ok := laptop.KT.Restored("alice@a.test"); ok {
				t.Fatal("restore kept after the owner's later versions")
			}
			if err := laptop.RestoreRecord(ctx); !errors.Is(err, client.ErrNotRestored) {
				t.Fatalf("restore after it ended: %v", err)
			}
		} else if err := laptop.RestoreRecord(ctx); !errors.Is(err, client.ErrRestoreStale) {
			t.Fatalf("stale restore: %v", err)
		}
		r, err := laptop.Lookup(ctx, "alice@a.test")
		if err != nil || !r.IsRevoked(tablet.ID) || r.Version != next.Version {
			t.Fatalf("after the laptop: version %d, tablet revoked %v, %v", r.Version, r.IsRevoked(tablet.ID), err)
		}
	}
}

// An office that lost its database but kept its keys does not start its
// log over in a generation it already published: it says which one to
// start, and starts it when told (section 16.12).
func TestKTLostDatabase(t *testing.T) {
	for _, withMark := range []bool{true, false} {
		w := newKTWorld(t,
			ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
			ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
			ktSpec{name: "b.test", domain: "b.test"},
		)
		ctx := context.Background()
		w.userAt("a.test", "alice@a.test", nil)
		bob := w.userAt("b.test", "bob@b.test", nil)
		for i := 0; i < 3; i++ {
			w.epoch()
		}
		if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
			t.Fatal(err)
		}
		dir := w.dirs["a.test"]
		if !withMark {
			// The mark is gone too; a new database is not bound to the
			// keys.
			if err := os.Remove(filepath.Join(dir, ktMarkFile)); err != nil {
				t.Fatal(err)
			}
		}
		empty := filepath.Join(t.TempDir(), "empty.db")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(time.Minute)
		err := w.restart("a.test", empty, nil)
		if err == nil || !strings.Contains(err.Error(), "-kt-new-generation") || withMark && !strings.Contains(err.Error(), "-kt-new-generation=1") {
			t.Fatalf("restart on an empty database: %v", err)
		}
		if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
			t.Fatal(err)
		}
		if m := w.meta("a.test"); m.Generation != 1 {
			t.Fatalf("generation %d", m.Generation)
		}
		w.userAt("a.test", "alice2@a.test", nil)
		for i := 0; i < 3; i++ {
			w.epoch()
			if _, err := bob.Lookup(ctx, "alice2@a.test"); err != nil {
				var a *kt.AlarmError
				if errors.As(err, &a) {
					t.Fatalf("alarm after the new generation: %v", err)
				}
			}
		}
		w.offices["w.test"].kt.witness.wait()
		rep, err := w.offices["w.test"].kt.witness.report(ctx, "a.test")
		if err != nil || len(rep.Evidence) != 0 || rep.Head == nil || rep.Head.Head.Gen != 1 {
			t.Fatalf("witness after the new generation: %v %+v", err, rep)
		}
	}
}

// Witness reports are signed by the witness, carry the heads around a
// stall as the log signed them, and are made at most once a minute.
func TestKTWitnessReportSigned(t *testing.T) {
	var down atomic.Bool
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if down.Load() && strings.HasPrefix(r.URL.Path, "/v0/federation/kt/cosign/") {
					rw.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				h.ServeHTTP(rw, r)
			})
		}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	ctx := context.Background()
	wit := w.offices["w.test"]
	logKey := w.offices["a.test"].DomainKey()
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	down.Store(true)
	for i := 0; i < 3; i++ {
		w.epoch()
	}
	w.prune("a.test", 4, 0, ktKeepSigs)
	down.Store(false)
	w.epoch()
	wit.kt.witness.wait()
	w.clk.Advance(2 * time.Minute)
	w.offices["a.test"].kt.retryCosigs(ctx)
	wit.kt.witness.wait()
	get := func() dearpost.KTWitnessReport {
		r := httptest.NewRequest(http.MethodGet, "/v0/kt/witness/a.test", nil)
		r.RemoteAddr = "192.0.2.1:1"
		rw := httptest.NewRecorder()
		wit.Handler().ServeHTTP(rw, r)
		if rw.Code != http.StatusOK {
			t.Fatalf("report: %d", rw.Code)
		}
		var rep dearpost.KTWitnessReport
		if err := dearpost.Unmarshal(rw.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	stallOK := func(s dearpost.KTStall) {
		t.Helper()
		if s.Last == nil || s.Ahead == nil || s.Last.Verify(logKey) != nil || s.Ahead.Verify(logKey) != nil ||
			s.Last.Head.Epoch >= s.Epoch || s.Ahead.Head.Epoch <= s.Epoch {
			t.Fatalf("stall heads %+v", s)
		}
	}
	rep := get()
	if rep.Witness != "w.test" || rep.Verify(wit.DomainKey()) != nil || rep.Stalled == nil {
		t.Fatalf("report %+v", rep)
	}
	stallOK(*rep.Stalled)
	// Within a minute the same report is served.
	if again := get(); again.Time != rep.Time || !bytes.Equal(dearpost.MustMarshal(again), dearpost.MustMarshal(rep)) {
		t.Fatal("report made again within a minute")
	}
	w.clk.Advance(time.Minute)
	if again := get(); again.Time == rep.Time || again.Verify(wit.DomainKey()) != nil {
		t.Fatal("report not made again after a minute")
	}
	// The heads stay with the restart.
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	w.epoch("a.test")
	wit.kt.witness.wait()
	w.clk.Advance(time.Minute)
	rep = get()
	if len(rep.Restarts) != 1 || rep.Verify(wit.DomainKey()) != nil {
		t.Fatalf("report after the restart %+v", rep)
	}
	stallOK(rep.Restarts[0].Stall)
	// A forged report does not verify.
	rep.Restarts[0].Gen++
	if rep.Verify(wit.DomainKey()) == nil {
		t.Fatal("changed report verifies")
	}
}

// A witness holds at most a few cosign bodies in memory, per log, per
// network source and in all, and refuses more before reading them.
func TestKTCosignInflight(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	wit := w.offices["w.test"].kt.witness
	send := func() *httptest.ResponseRecorder {
		body := []byte{0xa0}
		r := httptest.NewRequest(http.MethodPost, "/v0/federation/kt/cosign/w.test", bytes.NewReader(body))
		if err := dearpost.SignRequest(r, body, dearpost.HeaderOffice, "a.test", w.offices["a.test"].key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		rw := httptest.NewRecorder()
		w.offices["w.test"].Handler().ServeHTTP(rw, r)
		return rw
	}
	for i := 0; i < ktCosignPerLog; i++ {
		if !wit.admit("a.test", fmt.Sprintf("s%d", i)) {
			t.Fatal("refused under the cap")
		}
	}
	if rw := send(); rw.Code != http.StatusServiceUnavailable || rw.Header().Get("Retry-After") == "" {
		t.Fatalf("over the cap per log: %d", rw.Code)
	}
	wit.release("a.test", "s0")
	if rw := send(); rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("under the cap: %d", rw.Code)
	}
	wit.release("a.test", "s1")
	// Per network source: the requests above come from 192.0.2.1.
	src, _ := networkKeys(netip.MustParseAddr("192.0.2.1"), false)
	for i := 0; i < ktCosignPerSource; i++ {
		if !wit.admit(fmt.Sprintf("o%d.test", i), src) {
			t.Fatal("refused under the cap per source")
		}
	}
	if rw := send(); rw.Code != http.StatusServiceUnavailable {
		t.Fatalf("over the cap per source: %d", rw.Code)
	}
	for i := 0; i < ktCosignPerSource; i++ {
		wit.release(fmt.Sprintf("o%d.test", i), src)
	}
	for i := 0; i < ktCosignInflight; i++ {
		if !wit.admit(fmt.Sprintf("l%d.test", i), fmt.Sprintf("s%d", i)) {
			t.Fatal("refused under the global cap")
		}
	}
	if wit.admit("a.test", "s") {
		t.Fatal("admitted over the global cap")
	}
	if rw := send(); rw.Code != http.StatusServiceUnavailable {
		t.Fatalf("over the global cap: %d", rw.Code)
	}
	for i := 0; i < ktCosignInflight; i++ {
		wit.release(fmt.Sprintf("l%d.test", i), fmt.Sprintf("s%d", i))
	}
	if len(wit.inflight) != 0 || len(wit.inflightSrc) != 0 || wit.inflightAll != 0 {
		t.Fatalf("left in flight: %v %v %d", wit.inflight, wit.inflightSrc, wit.inflightAll)
	}
}

// Registration and witness reports are limited per /64 and per /48, so
// that one site cannot spread its requests over its /64s.
func TestNetworkLimits(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	site := func(i int) netip.Addr {
		return netip.MustParseAddr(fmt.Sprintf("2001:db8:1:%x::1", i))
	}
	o := &Office{registerLimit: newNetLimiter(30, 10, 120, 30, 100_000)}
	for i := 0; i < 10; i++ {
		if ok, _ := o.registerLimit.allow(site(0), now); !ok {
			t.Fatalf("registration %d from one /64 refused", i)
		}
	}
	if ok, _ := o.registerLimit.allow(site(0), now); ok {
		t.Fatal("registrations from one /64 not limited")
	}
	n := 0
	for i := 1; i < 100; i++ {
		if ok, _ := o.registerLimit.allow(site(i), now); ok {
			n++
		}
	}
	if n >= 30 {
		t.Fatalf("%d registrations from other /64s of one /48", n)
	}
	e := &ktEngine{reportLimit: newNetLimiter(60, 20, 600, 100, ktHistoryNetworks)}
	n = 0
	for i := 0; i < 1000; i++ {
		if ok, _ := e.reportLimit.allow(site(i), now); ok {
			n++
		}
	}
	if n > 100 {
		t.Fatalf("%d reports from one /48", n)
	}
}

// Restarts of stalled logs are dropped after a year, also for logs that
// never restart again.
func TestKTWitnessRestartsPruned(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}})
	ctx := context.Background()
	o := w.offices["w.test"]
	now := w.clk.Now()
	old := now.Add(-366 * 24 * time.Hour).Unix()
	for log, started := range map[string]int64{"a.test": old, "c.test": now.Unix()} {
		anew := &store.KTWitnessAnew{Restart: &store.KTWitnessRestart{Gen: 1, StalledEpoch: 2, StalledSince: started, Started: started}, KeepFor: 2 * ktWitnessKeepRestarts}
		if err := o.store.KTWitnessAccept(ctx, log, 0, uint64(started), []byte{1}, []byte{1}, []byte{1}, nil, ktWitnessKeepChains, started, anew); err != nil {
			t.Fatal(err)
		}
	}
	o.kt.sweep(ctx)
	if n, err := o.store.KTWitnessRestartCount(ctx); err != nil || n != 1 {
		t.Fatalf("restarts after the sweep: %d %v", n, err)
	}
}
