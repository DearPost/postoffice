package office

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// How a witness serves its reports (PROTOCOL.md, section 16.9): per
// network source, never per wider network and not in all.

// trustLoopback restarts the witness w.test behind a reverse proxy on
// loopback, so that requests can name the network address they come
// from in X-Forwarded-For.
func trustLoopback(t *testing.T, w *runWorld) {
	t.Helper()
	if err := w.restart("w.test", "", func(c *Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	}); err != nil {
		t.Fatal(err)
	}
}

// reportFrom asks w.test for its report on a.test as the network address
// from, and returns the status of the answer.
func reportFrom(t *testing.T, w *runWorld, from string) int {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, w.offices["w.test"].base+"/v0/kt/witness/a.test", nil)
	r.Header.Set("X-Forwarded-For", from)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// Another host on the device's network (its /24) that asks the witness
// for reports as fast as it can does not use up the device's budget: the
// alarm comes when it would without it.
func TestKTReportDrainNearby(t *testing.T) {
	alarmAt := func(drain bool) (time.Duration, int) {
		w, alice, tp, _ := refusingWorld(t)
		trustLoopback(t, w)
		start := w.clk.Now()
		denied := 0
		for k := 1; k <= 40; k++ {
			at := start.Add(time.Duration(k) * 6 * time.Hour)
			runUntil(t, w, at)
			if drain {
				for range 150 {
					if reportFrom(t, w, "127.0.0.77") == http.StatusTooManyRequests {
						denied++
					}
				}
			}
			if alarm, _ := check(t, alice, context.Background()); alarm {
				tp.honest()
				return at.Sub(start), denied
			}
		}
		t.Fatal("no alarm in 10 days")
		return 0, 0
	}
	quiet, _ := alarmAt(false)
	drained, denied := alarmAt(true)
	if drained != quiet {
		t.Fatalf("alarm after %v with a neighbour draining reports, %v without", drained, quiet)
	}
	if denied == 0 {
		t.Fatal("the neighbour was never limited")
	}
}

// Networks together are not limited: many networks asking at once are
// all answered, so that none can make the witness refuse another.
func TestKTReportNoCap(t *testing.T) {
	w, _, _, _ := refusingWorld(t)
	trustLoopback(t, w)
	codes := map[int]int{}
	for i := range 2000 {
		codes[reportFrom(t, w, fmt.Sprintf("10.%d.%d.1", i/256, i%256))]++
	}
	if codes[http.StatusOK] != 2000 {
		t.Fatalf("2000 networks asking at once: %v", codes)
	}
}
