package watch

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
)

// What an hour of watching costs: two watchers, two post offices, a letter
// each way every ten minutes. Run it with DEARPOST_WATCH_LOAD=1; the figures are in
// docs/watch.md.
func TestLoad(t *testing.T) {
	if os.Getenv("DEARPOST_WATCH_LOAD") == "" {
		t.Skip("set DEARPOST_WATCH_LOAD=1")
	}
	x := newTwo(t)
	x.minutes(5)
	cpu := func() time.Duration {
		var r syscall.Rusage
		syscall.Getrusage(syscall.RUSAGE_SELF, &r)
		return time.Duration(r.Utime.Nano() + r.Stime.Nano())
	}
	measure := func(what string, ws ...*watched) {
		b, c, at := x.bytes.Load(), cpu(), time.Now()
		x.mu.Lock()
		before := maps.Clone(x.asked)
		x.mu.Unlock()
		for range 60 {
			x.pass(time.Minute)
			for _, w := range ws {
				x.http.CloseIdleConnections() // a minute lies between two rounds
				w.Round(context.Background())
			}
		}
		used, took := cpu()-c, time.Since(at).Round(time.Second)
		x.mu.Lock()
		defer x.mu.Unlock()
		n, per := 0, ""
		for _, h := range slices.Sorted(maps.Keys(x.asked)) {
			n += x.asked[h] - before[h]
			per += fmt.Sprintf(" %s %d", h, x.asked[h]-before[h])
		}
		t.Logf("%s: %d requests (%s ), %d KB, %s of CPU in %s", what, n, per, (x.bytes.Load()-b)>>10, used, took)
	}
	measure("an hour without watchers")
	measure("an hour of the watcher that writes", x.one)
	measure("an hour of the other one", x.two)
	measure("an hour of both", x.two, x.one)
}
