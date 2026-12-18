package office

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// witnessed makes the client check the witnesses of a.test, named by the
// office names given, and find their offices in the world.
func witnessed(w *ktWorld, c *client.Client, witnesses ...string) {
	keys := map[string]dearpost.HybridPublicKey{}
	for _, n := range witnesses {
		keys[n] = w.offices[n].DomainKey()
	}
	c.KT.Policy = func(domain string) kt.Policy {
		if domain != "a.test" {
			return kt.Policy{}
		}
		return kt.Policy{Witnesses: kt.WitnessPolicy{Keys: keys, Quorum: 1}}
	}
	c.Discover = func(_ context.Context, domain string) (string, error) {
		if o, ok := w.offices[domain]; ok {
			return o.base, nil
		}
		return "", fmt.Errorf("no office for %s", domain)
	}
}

// countWitnessAsks wraps a witness's handler to count report requests.
func countWitnessAsks(n *atomic.Int64) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/v0/kt/witness/") {
				n.Add(1)
			}
			h.ServeHTTP(rw, r)
		})
	}
}

// overdueWithin checks every 6 hours, for at most limit, and returns how
// long after start the overdue alarm came, or 0. Each check must end on
// its own, whatever the post office does.
func overdueWithin(t *testing.T, w *ktWorld, c *client.Client, start time.Time, limit time.Duration, publish ...string) time.Duration {
	t.Helper()
	for h := 1; w.clk.Now().Sub(start) < limit; h++ {
		w.epoch(publish...)
		if h%6 != 0 {
			continue
		}
		// Hours pass between checks: no connection is kept from the last.
		c.HTTP.CloseIdleConnections()
		began := time.Now()
		_, err := c.Monitor(context.Background(), kt.Owner{})
		if d := time.Since(began); d > 10*time.Second {
			t.Fatalf("a check took %s", d)
		}
		var alarm *kt.AlarmError
		if errors.As(err, &alarm) {
			if !strings.Contains(alarm.Error(), "every check of its history has failed since") {
				t.Fatalf("alarm %v", alarm)
			}
			return w.clk.Now().Sub(start)
		}
	}
	return 0
}

// A post office that holds the history request open, never answering,
// fails the check like one that refuses, and its witnesses are still
// asked: each request has its own timeout, and the check returns even
// without a deadline of the caller (section 16.8).
func TestKTHistoryTarpit(t *testing.T) {
	var hang atomic.Bool
	var asked atomic.Int64
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: countWitnessAsks(&asked)},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if hang.Load() && strings.HasPrefix(r.URL.Path, "/v0/kt/history/") {
					<-r.Context().Done()
					return
				}
				h.ServeHTTP(rw, r)
			})
		}},
	)
	alice := w.userAt("a.test", "alice@a.test", nil)
	alice.Timeout = 300 * time.Millisecond
	witnessed(w, alice, "w.test")
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	hang.Store(true)
	start := w.clk.Now()
	due := kt.OwnCheckOverdue
	raised := overdueWithin(t, w, alice, start, due+12*time.Hour)
	// The first failed check is 6 hours in; the witness answers at the
	// first check after the due time.
	if raised == 0 || raised > 6*time.Hour+due {
		t.Fatalf("overdue alarm after %s; witness asked %d times", raised, asked.Load())
	}
	if n := asked.Load(); n != 1 {
		t.Fatalf("witness asked %d times", n)
	}
}

// A device that was switched off is not alarmed by its first failed check
// when it comes back, and asks no witness: its run of failures starts then
// (section 16.8). If the post office keeps refusing, the alarm comes 48
// hours into that run.
func TestKTOfflineDeviceOneFailure(t *testing.T) {
	tp := &histTamper{}
	var asked atomic.Int64
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: countWitnessAsks(&asked)},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: tp.wrap},
	)
	tp.now = w.clk.Now
	alice := w.userAt("a.test", "alice@a.test", nil)
	witnessed(w, alice, "w.test")
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	for h := 0; h < 72; h++ { // switched off
		w.epoch()
	}
	tp.status.Store(http.StatusServiceUnavailable)
	_, err := alice.Monitor(context.Background(), kt.Owner{})
	var alarm *kt.AlarmError
	if err == nil || errors.As(err, &alarm) {
		t.Fatalf("first failed check after 72 hours off: %v", err)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("witness asked %d times", n)
	}
	// One more failure the next day, then the office answers again: the
	// run ends, and the next run starts from zero.
	w.clk.Advance(20 * time.Hour)
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err == nil || errors.As(err, &alarm) {
		t.Fatalf("second failed check: %v", err)
	}
	tp.honest()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("witness asked %d times", n)
	}
	tp.status.Store(http.StatusServiceUnavailable)
	start := w.clk.Now()
	due := kt.OwnCheckOverdue
	raised := overdueWithin(t, w, alice, start, due+12*time.Hour)
	if raised < due || raised > due+6*time.Hour {
		t.Fatalf("overdue alarm after %s of failures, want about %s", raised, due)
	}
}

// When the post office cuts one of two witnesses off, a report from that
// witness verifies but shows only old heads; the device goes on to the
// other witness, so the alarm comes on time whichever it asks first.
func TestKTStaleWitnessFirst(t *testing.T) {
	for run := 0; run < 8; run++ {
		tp := &histTamper{}
		cut := func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/v0/federation/kt/cosign/") {
					rw.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				h.ServeHTTP(rw, r)
			})
		}
		w := newKTWorld(t,
			ktSpec{name: "w1.test", domain: "w1.test", witnessFor: []string{"a.test"}},
			ktSpec{name: "w2.test", domain: "w2.test", witnessFor: []string{"a.test"}},
			ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w1.test", "w2.test"}, wrap: tp.wrap},
		)
		tp.now = w.clk.Now
		alice := w.userAt("a.test", "alice@a.test", nil)
		witnessed(w, alice, "w1.test", "w2.test")
		w.epoch()
		if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
			t.Fatal(err)
		}
		w.serve(ktSpec{name: "w1.test", wrap: cut}, w.offices["w1.test"].Office) // w1 gets nothing more
		tp.status.Store(http.StatusServiceUnavailable)
		w.epoch()
		start := w.clk.Now()
		if _, err := alice.Monitor(context.Background(), kt.Owner{}); err == nil {
			t.Fatal("refused check passed")
		}
		due := kt.OwnCheckOverdue
		if raised := overdueWithin(t, w, alice, start, due+48*time.Hour); raised < due || raised > due+6*time.Hour {
			t.Fatalf("run %d: overdue alarm after %s, want within 6 hours of %s", run, raised, due)
		}
	}
}
