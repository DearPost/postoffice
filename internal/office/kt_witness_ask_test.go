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

// How a device asks the witnesses while its post office refuses it, and
// how its checks end (PROTOCOL.md, section 16.8).

// busyWitness answers reports with a status while it is set.
func busyWitness(status *atomic.Int64, asked *atomic.Int64) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/v0/kt/witness/") {
				asked.Add(1)
				if s := status.Load(); s != 0 {
					rw.WriteHeader(int(s))
					return
				}
			}
			h.ServeHTTP(rw, r)
		})
	}
}

// A witness that answers 429 or 503 gave no answer: it is asked again at
// the next failed check 5 hours or more later. One that answers 404 did:
// it is asked again a day later at the earliest (section 16.8).
func TestKTWitnessBusyOrNotFound(t *testing.T) {
	for _, tc := range []struct {
		status int
		asks   int64 // in 2 days of checks every 6 hours once the run reached 48 hours
	}{
		{http.StatusTooManyRequests, 8},
		{http.StatusServiceUnavailable, 8},
		{http.StatusNotFound, 2},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			var status, asked atomic.Int64
			tp := &histTamper{}
			w := newKTWorld(t,
				ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: busyWitness(&status, &asked)},
				ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: tp.wrap},
			)
			tp.now = w.clk.Now
			alice := w.userAt("a.test", "alice@a.test", nil)
			witnessed(w, alice, "w.test")
			w.epoch()
			if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
				t.Fatal(err)
			}
			rw := &runWorld{w, w.clk.Now()}
			tp.status.Store(http.StatusServiceUnavailable)
			status.Store(int64(tc.status))
			start := w.clk.Now()
			var before int64
			for k := 1; k <= 16; k++ {
				if k == 9 {
					before = asked.Load()
				}
				if alarm, err := checkAt(t, rw, alice, context.Background(), start.Add(time.Duration(k)*6*time.Hour)); err == nil || alarm {
					t.Fatalf("check %d: %v", k, err)
				}
			}
			if n := asked.Load() - before; n != tc.asks {
				t.Fatalf("a witness answering %d was asked %d times in 2 days of checks every 6 hours, want %d", tc.status, n, tc.asks)
			}
		})
	}
}

// Monitor refuses an HTTP transport that cannot close its idle
// connections, as it could not tell what a check reached, and records
// nothing.
func TestKTMonitorNeedsClosingTransport(t *testing.T) {
	w, alice, _, _ := refusingWorld(t)
	alice.HTTP = &http.Client{Transport: keepsConnections{http.DefaultTransport}}
	before, err := alice.KT.Export()
	if err != nil {
		t.Fatal(err)
	}
	runUntil(t, w, w.clk.Now().Add(6*time.Hour))
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); !errors.Is(err, client.ErrKeepsConnections) {
		t.Fatalf("Monitor with a transport that keeps its connections: %v", err)
	}
	after, err := alice.KT.Export()
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("a refused check changed the state")
	}
}

// keepsConnections is a RoundTripper that wraps another without passing
// CloseIdleConnections on.
type keepsConnections struct{ next http.RoundTripper }

func (k keepsConnections) RoundTrip(r *http.Request) (*http.Response, error) {
	return k.next.RoundTrip(r)
}

// A check whose context has no deadline gets one of twice the request
// timeout: against an office that never answers and witnesses that never
// answer either, it ends on its own in that time, however many witnesses
// there are, and counts, as its own timeout ended it.
func TestKTMonitorDefaultDeadline(t *testing.T) {
	var hang, silent atomic.Bool
	var asked atomic.Int64
	names := []string{"w1.test", "w2.test", "w3.test", "w4.test"}
	specs := []ktSpec{}
	for _, n := range names {
		specs = append(specs, ktSpec{name: n, domain: n, witnessFor: []string{"a.test"}, wrap: hangingWitness(&silent, &asked)})
	}
	specs = append(specs, ktSpec{name: "a.test", domain: "a.test", witnesses: names, wrap: tarpit(&hang)})
	w := newKTWorld(t, specs...)
	alice := w.userAt("a.test", "alice@a.test", nil)
	const timeout = 400 * time.Millisecond
	alice.Timeout = timeout
	witnessed(w, alice, names...)
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	hang.Store(true)
	silent.Store(true)
	rw := &runWorld{w, w.clk.Now()}
	start := w.clk.Now()
	// Two days of checks, each with a deadline, bring the run to 48
	// hours: from then on every witness is asked.
	for k := 1; k <= 9; k++ {
		runUntil(t, rw, start.Add(time.Duration(k)*6*time.Hour))
		ctx, cancel := context.WithTimeout(context.Background(), 2*timeout)
		_, err := alice.Monitor(ctx, kt.Owner{})
		cancel()
		if err == nil {
			t.Fatal("check against an office that never answers passed")
		}
	}
	runUntil(t, rw, start.Add(10*6*time.Hour))
	before := asked.Load()
	began := time.Now()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err == nil {
		t.Fatal("check against an office that never answers passed")
	}
	if d := time.Since(began); d > 2*timeout+timeout/2 {
		t.Fatalf("a check without a deadline took %v, asking %d witnesses", d, asked.Load()-before)
	}
	var st kt.State
	data, err := alice.KT.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := dearpost.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	if o := st.Own[alice.Device.Address]; o.Tried != uint64(w.clk.Now().Unix()) {
		t.Fatalf("the check without a deadline did not count: %+v", o)
	}
}

// A device whose checks never ran is told too: Unchecked watches the
// address from its first call. The app's state here holds nothing of the
// address, as after the app's data was restored without it.
func TestKTUncheckedNeverChecked(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	alice := w.userAt("a.test", "alice@a.test", nil)
	c := w.clientFor("a.test", alice.Device, nil, false)
	if d, err := c.Unchecked(); err != nil || d != 0 {
		t.Fatalf("notice %v (%v) at once", d, err)
	}
	w.clk.Advance(kt.UncheckedNotice)
	if d, err := c.Unchecked(); err != nil || d != kt.UncheckedNotice {
		t.Fatalf("notice %v (%v) a week after the first call, no check run", d, err)
	}
}
