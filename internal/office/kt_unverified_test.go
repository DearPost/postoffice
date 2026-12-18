package office

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/kt"
)

// The unverified alarm, end to end (PROTOCOL.md, section 16.8): checks of
// an own address that fail for three weeks while the device reaches its
// post office raise it, whatever the witnesses answer.

// unverifiedWorld makes a.test, witnessed by w.test, which answers every
// report request with 404, and alice checked once while a.test answers.
// From then on a.test answers her history requests as hist says.
func unverifiedWorld(t *testing.T, hist http.HandlerFunc) (*ktWorld, func(context.Context) error) {
	t.Helper()
	var refuse atomic.Bool
	var now atomic.Pointer[func() time.Time]
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/v0/kt/witness/") {
					http.NotFound(rw, r)
					return
				}
				h.ServeHTTP(rw, r)
			})
		}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/v0/kt/history/") && refuse.Load() {
					rw.Header().Set("Date", (*now.Load())().UTC().Format(http.TimeFormat))
					hist(rw, r)
					return
				}
				h.ServeHTTP(rw, r)
			})
		}},
	)
	clk := w.clk.Now
	now.Store(&clk)
	alice := w.userAt("a.test", "alice@a.test", nil)
	witnessed(w, alice, "w.test")
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	refuse.Store(true)
	return w, func(ctx context.Context) error {
		_, err := alice.Monitor(ctx, kt.Owner{})
		return err
	}
}

// unverifiedAfter checks every 6 hours with ctx from at most timeout and
// returns when the unverified alarm came, failing on an overdue alarm.
func unverifiedAfter(t *testing.T, w *ktWorld, check func(context.Context) error, timeout time.Duration) time.Duration {
	t.Helper()
	start := w.clk.Now()
	for k := 1; k <= 4*25; k++ {
		w.clk.Advance(start.Add(time.Duration(k) * 6 * time.Hour).Sub(w.clk.Now()))
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		err := check(ctx)
		cancel()
		if err == nil {
			t.Fatal("a refused check passed")
		}
		var a *kt.AlarmError
		if errors.As(err, &a) {
			t.Fatalf("overdue alarm with no head that shows the log published: %v", err)
		}
		var u *kt.UnverifiedError
		if errors.As(err, &u) {
			return w.clk.Now().Sub(start)
		}
	}
	return 0
}

// An office that answers the device's history with 503, while its witness
// answers 404 to every report request, gets no overdue alarm, but the
// unverified alarm after three weeks of failed checks.
func TestKTUnverifiedRefused(t *testing.T) {
	w, check := unverifiedWorld(t, func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusServiceUnavailable)
	})
	got := unverifiedAfter(t, w, check, 10*time.Second)
	if got < kt.OwnUnverified || got > kt.OwnUnverified+6*time.Hour {
		t.Fatalf("the unverified alarm came after %v (0: never)", got)
	}
}

// An office that holds the device's history requests until the check's
// deadline cuts them, so that no check counts toward the overdue alarm,
// still gets the unverified alarm after three weeks: the device reached
// it every time.
func TestKTUnverifiedStalled(t *testing.T) {
	w, check := unverifiedWorld(t, func(rw http.ResponseWriter, r *http.Request) {
		rw.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	got := unverifiedAfter(t, w, check, 300*time.Millisecond)
	if got < kt.OwnUnverified || got > kt.OwnUnverified+6*time.Hour {
		t.Fatalf("the unverified alarm came after %v (0: never)", got)
	}
}
