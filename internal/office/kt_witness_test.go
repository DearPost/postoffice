package office

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// A report gives the heads of a stall only if they lie around it: heads
// kept from another stall are left out (section 16.9).
func TestKTStallOfBrackets(t *testing.T) {
	head := func(log string, gen, epoch uint64) []byte {
		return dearpost.MustMarshal(dearpost.SignedHead{Head: dearpost.TreeHead{Log: log, Gen: gen, Epoch: epoch}, Cosigs: []dearpost.Cosignature{}})
	}
	for _, tc := range []struct {
		name        string
		last, ahead []byte
		want        bool
	}{
		{"around the stall", head("a.test", 0, 9), head("a.test", 0, 12), true},
		{"last at the stall", head("a.test", 0, 10), head("a.test", 0, 12), false},
		{"ahead at the stall", head("a.test", 0, 9), head("a.test", 0, 10), false},
		{"both before", head("a.test", 0, 3), head("a.test", 0, 5), false},
		{"another generation", head("a.test", 0, 9), head("a.test", 1, 12), false},
		{"another log", head("a.test", 0, 9), head("b.test", 0, 12), false},
		{"no ahead", head("a.test", 0, 9), nil, false},
		{"damaged", []byte{0xff}, head("a.test", 0, 12), false},
	} {
		st := stallOf(10, 100, tc.last, tc.ahead)
		if got := st.Last != nil && st.Ahead != nil; got != tc.want || (st.Last == nil) != (st.Ahead == nil) {
			t.Fatalf("%s: %+v", tc.name, st)
		}
		if st.Epoch != 10 || st.Since != 100 {
			t.Fatalf("%s: %+v", tc.name, st)
		}
	}
}

// logRoutes answers some requests to a log's post office in its place.
type logRoutes struct {
	route atomic.Pointer[http.HandlerFunc]
}

func (l *logRoutes) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if f := l.route.Load(); f != nil && strings.HasPrefix(r.URL.Path, "/v0/federation/kt/") {
			(*f)(rw, r)
			return
		}
		h.ServeHTTP(rw, r)
	})
}

// closeUncosigned closes epochs of a.test that its witness does not hear of.
func closeUncosigned(w *ktWorld, n int) {
	w.t.Helper()
	a := w.offices["a.test"]
	a.cfg.KTWitnesses = nil
	for range n {
		w.epoch("a.test")
	}
	a.cfg.KTWitnesses = []string{"w.test"}
}

// askWitness sends the latest head of a.test to w.test as the log does.
func askWitness(w *ktWorld) (dearpost.Cosignature, error) {
	w.t.Helper()
	e := w.offices["a.test"].kt
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	m, sh, err := e.latestHead(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	var u dearpost.KTUpdate
	if err := e.o.store.KTRead(ctx, func(r store.KTReader) error {
		data, err := r.Update(ctx, m.Published)
		if err != nil {
			return err
		}
		return dearpost.Unmarshal(data, &u)
	}); err != nil {
		w.t.Fatal(err)
	}
	return e.askWitness(ctx, "w.test", dearpost.MustMarshal(u), sh.Head.Checkpoint())
}

// While a witness catches up, it answers further requests of the log that
// it is behind, at once: they neither wait for the catch-up, which may take
// minutes, nor hold a place for a body (section 16.9).
func TestKTCosignDuringCatchUp(t *testing.T) {
	routes := &logRoutes{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: routes.wrap},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	closeUncosigned(w, 2)
	asked, release := make(chan struct{}, 8), make(chan struct{})
	honest := w.offices["a.test"].Handler()
	slow := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		<-release
		honest.ServeHTTP(rw, r)
	})
	routes.route.Store(&slow)
	wit := w.offices["w.test"].kt.witness
	defer wit.wait()
	done := sync.OnceFunc(func() { close(release) })
	defer done()
	behind := func(when string) {
		t.Helper()
		start := time.Now()
		if _, err := askWitness(w); err == nil || !strings.Contains(err.Error(), dearpost.ErrCodeKTBehind) {
			t.Fatalf("%s: %v", when, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("%s: answered after %v", when, d)
		}
	}
	behind("two epochs behind")
	<-asked // the catch-up holds the log
	for range ktCosignPerLog + 1 {
		behind("during the catch-up")
	}
	// Also a request that was let in before the catch-up began.
	var u dearpost.KTUpdate
	_, sh, err := w.offices["a.test"].kt.latestHead(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u.Head = sh
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := wit.handle(ctx, "a.test", u); !errors.Is(err, errKTBehind) {
		t.Fatalf("a request let in before: %v", err)
	}
	done()
	wit.wait()
	if _, err := askWitness(w); err != nil {
		t.Fatalf("after the catch-up: %v", err)
	}
}

// A witness that caught up over one epoch and then meets another history of
// it keeps the evidence: both heads are signed (section 16.11).
func TestKTWitnessForkAfterCatchUp(t *testing.T) {
	routes := &logRoutes{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: routes.wrap},
		ktSpec{name: "a.test/twin", domain: "a.test", keysFrom: "a.test", skipStartCheck: true},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.userAt("a.test/twin", "alice@a.test", nil)
	w.epoch()
	a := w.offices["a.test"]
	a.cfg.KTWitnesses = nil
	for range 3 {
		w.epoch("a.test", "a.test/twin")
	}
	a.cfg.KTWitnesses = []string{"w.test"}
	honest, twin := a.Handler(), w.offices["a.test/twin"].Handler()
	forked := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/update/2"):
			honest.ServeHTTP(rw, r)
		case strings.HasSuffix(r.URL.Path, "/heads"):
			twin.ServeHTTP(rw, r)
		default:
			writeErr(rw, http.StatusNotFound, dearpost.ErrCodeKTUnavailable, "")
		}
	})
	routes.route.Store(&forked)
	if _, err := askWitness(w); err == nil {
		t.Fatal("cosigned three epochs ahead")
	}
	wit := w.offices["w.test"]
	wit.kt.witness.wait()
	st, err := wit.kt.witness.state(context.Background(), "a.test")
	if err != nil || st.signed.Head.Epoch != 2 {
		t.Fatalf("the witness is at epoch %d: %v", st.signed.Head.Epoch, err)
	}
	evs, err := wit.store.KTWitnessEvidenceOf(context.Background(), "a.test", 100)
	if err != nil || len(evs) != 1 {
		t.Fatalf("evidence: %v %d", err, len(evs))
	}
	var ev dearpost.KTEvidence
	if err := dearpost.Unmarshal(evs[0], &ev); err != nil || ev.Kind != dearpost.EvidenceSplitView {
		t.Fatalf("%v %s", err, ev.Kind)
	}
	w.verifyEvidence(ev)
}

// A witness forgets the generation before only together with accepting the
// first head of the new one: one that fails in between still holds the log
// to what it cosigned.
func TestKTWitnessNewGenerationAtOnce(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	w.epoch()
	wit := w.offices["w.test"]
	db := w.db("w.test")
	execSQL(t, db, `CREATE TRIGGER full BEFORE INSERT ON kt_witness_chains BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	w.epoch("a.test")
	st, err := wit.kt.witness.state(context.Background(), "a.test")
	if err != nil || !st.ok || st.head.Head.Gen != 0 || st.head.Head.Epoch != 2 {
		t.Fatalf("after a failed start of generation 1 the witness knows %+v: %v", st.head.Head, err)
	}
	if h, err := wit.store.KTWitnessChain(context.Background(), "a.test", 2); err != nil || !h.Audited {
		t.Fatalf("the head it cosigned: %+v %v", h, err)
	}
	execSQL(t, db, `DROP TRIGGER full`)
	if _, err := askWitness(w); err != nil {
		t.Fatalf("the new generation, asked again: %v", err)
	}
	if st, err = wit.kt.witness.state(context.Background(), "a.test"); err != nil || st.head.Head.Gen != 1 {
		t.Fatalf("%+v %v", st.head.Head, err)
	}
	if _, err := wit.store.KTWitnessChain(context.Background(), "a.test", 2); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a head of the generation before: %v", err)
	}
}

// Requests for a report that arrive together share one: the witness signs
// it once.
func TestKTReportsShareOneSignature(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	wit := w.offices["w.test"].kt.witness
	reports := make([]dearpost.KTWitnessReport, 32)
	var wg sync.WaitGroup
	for i := range reports {
		wg.Go(func() {
			var err error
			if reports[i], err = wit.report(context.Background(), "a.test"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, r := range reports {
		if &r.Sig.Ed25519[0] != &reports[0].Sig.Ed25519[0] {
			t.Fatal("reports of one moment were signed one by one")
		}
	}
	// A minute later it makes another.
	w.clk.Advance(ktReportFor)
	if rep, err := wit.report(context.Background(), "a.test"); err != nil || rep.Time != uint64(w.clk.Now().Unix()) {
		t.Fatalf("%v, made at %d", err, rep.Time)
	}
}

// The first head of a new generation, which has no update, is cosigned too,
// within the first rounds after the start: people whose apps ask for a
// quorum on this log do not wait for the epoch after it (section 16.12).
func TestKTFirstHeadOfGenerationCosigned(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", func(domain string) kt.Policy {
		if domain != "a.test" {
			return kt.Policy{}
		}
		return kt.Policy{Witnesses: kt.WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w.test": w.offices["w.test"].DomainKey()}, Quorum: 1}}
	})
	w.epoch()
	w.epoch()
	w.clk.Advance(time.Minute)
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	e := w.offices["a.test"].kt
	for range 12 { // a minute of rounds
		e.sweep(ctx)
		w.clk.Advance(ktCosignBackoff[0])
	}
	if m := w.meta("a.test"); m.Generation != 1 || m.Published != 0 {
		t.Fatalf("meta %+v", m)
	}
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("on the first head of the generation: %v", err)
	}
	// The witness audits the next epoch from it.
	w.epoch("a.test")
	st, err := w.offices["w.test"].kt.witness.state(ctx, "a.test")
	if err != nil || st.head.Head.Gen != 1 || st.head.Head.Epoch != 1 {
		t.Fatalf("%+v %v", st.head.Head, err)
	}
	if h, err := w.offices["w.test"].store.KTWitnessChain(ctx, "a.test", 0); err != nil || !h.Audited {
		t.Fatalf("epoch 0 at the witness: %+v %v", h, err)
	}
}
