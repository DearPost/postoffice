//go:build unix

package office

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	rtmetrics "runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The load benchmark runs the post office in a child process (this test
// binary, started again with loadServerEnv set), so that the memory it
// reports is the office's alone, not the load generator's.
const loadServerEnv = "DEARPOST_LOAD_SERVER"

func TestMain(m *testing.M) {
	if os.Getenv(loadServerEnv) != "" {
		if err := runLoadServer(); err != nil {
			fmt.Fprintln(os.Stderr, "load server:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	dns, err := noNames()
	if err != nil {
		fmt.Fprintln(os.Stderr, "DNS for the tests:", err)
		os.Exit(1)
	}
	net.DefaultResolver = dns
	os.Exit(m.Run())
}

// runLoadServer serves one office on loopback until SIGTERM, then prints
// its peak memory.
func runLoadServer() error {
	cacheBytes, _ := strconv.ParseInt(os.Getenv("DEARPOST_LOAD_CACHE"), 10, 64)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	base := "http://" + ln.Addr().String()
	o, err := New(Config{
		Domains:      []string{"a.test"},
		APIBase:      base,
		DataDir:      os.Getenv("DEARPOST_LOAD_DATA"),
		CacheBytes:   cacheBytes,
		Registration: RegistrationOpen,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		noFullFsync:  true, // measures the cache, not the drive's flush
	})
	if err != nil {
		return err
	}
	defer trackOffice("a.test", o)()
	// The load comes from one IP and measures the cache, not the limits.
	o.registerLimit = newNetLimiter(1e9, 1e6, 1e9, 1e6, 1e6)
	o.challengeLimit = newNarrowLimiter(1e9, 1e6, 1e6)
	o.sendLimit = newLimiter(1e9, 1e6)
	debug.SetMemoryLimit(SoftMemoryLimit(o.cfg.MemoryBytes)) // as cmd/postoffice does

	var peakHeap, peakTotal, peakLive atomic.Uint64
	stopSampling := make(chan struct{})
	go func() {
		samples := []rtmetrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/total:bytes"}, {Name: "/gc/heap/live:bytes"}}
		t := time.NewTicker(5 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stopSampling:
				return
			case <-t.C:
			}
			rtmetrics.Read(samples)
			if v := samples[0].Value.Uint64(); v > peakHeap.Load() {
				peakHeap.Store(v)
			}
			if v := samples[1].Value.Uint64(); v > peakTotal.Load() {
				peakTotal.Store(v)
			}
			if v := samples[2].Value.Uint64(); v > peakLive.Load() {
				peakLive.Store(v)
			}
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	bg, stopBG := context.WithCancel(context.Background())
	go o.Run(bg)
	srv := &http.Server{Handler: o.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	fmt.Printf("ADDR %s\n", base)
	<-ctx.Done()
	o.Drain()
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(sctx)
	o.Shutdown(sctx)
	stopBG()
	close(stopSampling)
	st, _ := o.store.Stats(context.Background())
	if err := o.Close(); err != nil {
		return err
	}
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	maxRSS := int64(ru.Maxrss) // bytes on macOS, KiB on Linux
	if maxRSS < 1<<24 {
		maxRSS <<= 10
	}
	fmt.Printf("STATS heap=%d live=%d total=%d rss=%d used=%d freeRuns=%d\n", peakHeap.Load(), peakLive.Load(), peakTotal.Load(), maxRSS, st.Used, st.FreeRuns)
	return nil
}

// startLoadServer starts an office in a child process on the data
// directory dir and returns its base URL and the rest of its output.
func startLoadServer(tb testing.TB, dir string, cacheBytes int) (*exec.Cmd, string, *bufio.Scanner) {
	tb.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), loadServerEnv+"=1",
		"DEARPOST_LOAD_DATA="+dir, "DEARPOST_LOAD_CACHE="+strconv.Itoa(cacheBytes))
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		tb.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		tb.Fatal(err)
	}
	lines := bufio.NewScanner(out)
	if !lines.Scan() || !strings.HasPrefix(lines.Text(), "ADDR ") {
		cmd.Process.Kill()
		tb.Fatalf("load server did not start: %q", lines.Text())
	}
	return cmd, strings.TrimPrefix(lines.Text(), "ADDR "), lines
}

// loadUser registers a new address with one device at the office at base.
func loadUser(tb testing.TB, base, addr string) *client.Client {
	tb.Helper()
	d, err := dearpost.NewDevice(addr, nil, time.Now())
	if err != nil {
		tb.Fatal(err)
	}
	c := client.New(base, d)
	if _, err := c.Register(context.Background(), 2); err != nil {
		tb.Fatalf("register %s: %v", addr, err)
	}
	return c
}

// TestKillDuringUploads kills a post office process (SIGKILL) at a random
// moment while envelopes of up to 6 MiB are being uploaded and picked up,
// then opens its data again, three times over on the same data. Every
// envelope that was answered 202 and not picked up must be there and
// readable, and the free space and the charged space must add up to the
// whole cache: nothing half-written survives, nothing leaks.
func TestKillDuringUploads(t *testing.T) {
	if testing.Short() {
		t.Skip("starts post office processes")
	}
	const cacheBytes = 256 << 20
	dir := t.TempDir()
	r := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 3))
	var keeperID []byte
	for round := range 3 {
		cmd, base, _ := startLoadServer(t, dir, cacheBytes)
		var senders []*client.Client
		for i := range 8 {
			senders = append(senders, loadUser(t, base, fmt.Sprintf("sender%d.%d@a.test", round, i)))
		}
		keeper := loadUser(t, base, fmt.Sprintf("keeper%d@a.test", round)) // never picks up
		picker := loadUser(t, base, fmt.Sprintf("picker%d@a.test", round))
		keeperID = keeper.Device.ID

		ctx, stop := context.WithCancel(context.Background())
		var mu sync.Mutex
		accepted := map[string]bool{} // envelope ids answered 202, for keeper
		var wg sync.WaitGroup
		for i, c := range senders {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := rand.New(rand.NewPCG(uint64(round), uint64(i)))
				for ctx.Err() == nil {
					to := picker.Device
					if r.IntN(5) == 0 { // the cache must not be full at the kill
						to = keeper.Device
					}
					env := fakeEnvelope(to.Address, 1+r.IntN(6<<20))
					// The office of another process is not tracked
					// (fakeKeyDevice), and refuses an unknown device.
					env.Keys[0].DeviceID = to.ID
					if c.Post(ctx, env) == nil && to == keeper.Device {
						mu.Lock()
						accepted[string(env.EnvelopeID)] = true
						mu.Unlock()
					}
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if items, _, err := picker.InboxPage(ctx); err == nil && len(items) > 0 {
					picker.Ack(ctx, items...)
				}
			}
		}()
		// Without a letter for the keeper a round shows nothing. The first
		// one always has room; later ones may find the share of the domain
		// used up, since a letter counts for a week.
		some := func() bool { mu.Lock(); defer mu.Unlock(); return len(accepted) > 0 }
		for end := time.Now().Add(30 * time.Second); round == 0 && !some() && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		if round == 0 && !some() {
			t.Error("no letter was accepted for the keeper")
		}
		time.Sleep(time.Duration(300+r.IntN(900)) * time.Millisecond)
		cmd.Process.Signal(syscall.SIGKILL)
		cmd.Wait()
		stop()
		wg.Wait()

		o, err := New(Config{
			Domains:     []string{"a.test"},
			APIBase:     "https://post.a.test",
			DataDir:     dir,
			CacheBytes:  cacheBytes,
			Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
			noFullFsync: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		bg := context.Background()
		var items []store.Item
		for after := int64(0); ; {
			page, err := o.store.PendingPage(bg, keeperID, after, 100, 64<<20)
			if err != nil {
				t.Fatal(err)
			}
			if len(page) == 0 {
				break
			}
			for _, it := range page {
				if err := o.store.LoadBody(bg, &it); err != nil {
					t.Fatalf("round %d: body of %x: %v", round, it.ID, err)
				}
				it.Data = nil
				items = append(items, it)
			}
			after = page[len(page)-1].Seq
		}
		present := map[string]bool{}
		for _, it := range items {
			present[string(it.ID)] = true
		}
		for id := range accepted {
			if !present[id] {
				t.Errorf("round %d: envelope %x was accepted but is gone after the crash", round, id)
			}
		}
		st, err := o.store.Stats(bg)
		if err != nil {
			t.Fatal(err)
		}
		if st.Used+st.FreeBytes != st.Capacity || st.Writing != 0 {
			t.Fatalf("round %d: %d charged + %d free != %d capacity (%d being written)", round, st.Used, st.FreeBytes, st.Capacity, st.Writing)
		}
		t.Logf("round %d: %d envelopes accepted for the keeper, %d in the cache (%d committed as the process died), %d of %d bytes charged",
			round, len(accepted), len(items), len(items)-len(accepted), st.Used, st.Capacity)
		// Empty the keeper's mailbox so the next round writes again.
		for _, it := range items {
			if err := o.store.Ack(bg, it.Kind, it.ID, keeperID); err != nil {
				t.Fatal(err)
			}
		}
		if err := o.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// BenchmarkCacheLoad sends b.N envelopes from many senders to recipients
// of whom half never pick up, so the cache stays full and most of the
// traffic is refused with 503, while the other half pick up as fast as
// they can. It reports the office's peak memory and the largest size of
// its files on disk, which must stay bounded however much is offered.
//
//	go test ./internal/office -run '^$' -bench CacheLoad -benchtime 1500x
func BenchmarkCacheLoad(b *testing.B) {
	const (
		cacheBytes = 256 << 20
		senders    = 200
		recipients = 20
		workers    = 24
	)
	dir := b.TempDir()
	cmd, base, lines := startLoadServer(b, dir, cacheBytes)
	defer cmd.Process.Kill()

	ctx := context.Background()
	user := func(addr string) *client.Client { return loadUser(b, base, addr) }
	var from []*client.Client
	for i := range senders {
		from = append(from, user(fmt.Sprintf("sender%d@a.test", i)))
	}
	var to []string
	var pickers []*client.Client
	for i := range recipients {
		addr := fmt.Sprintf("rcpt%d@a.test", i)
		c := user(addr)
		to = append(to, addr)
		if i%2 == 0 {
			pickers = append(pickers, c)
		}
	}
	noise := dearpost.RandomBytes(dearpost.MaxEnvelopeSize - 1<<20)
	size := func(r *rand.Rand) int {
		switch p := r.IntN(100); {
		case p < 60:
			return 2<<10 + r.IntN(62<<10) // a letter
		case p < 90:
			return 256<<10 + r.IntN(2<<20) // with a photo or two
		default:
			return 8<<20 + r.IntN(22<<20) // many photos
		}
	}

	// Watch the files on disk.
	var maxArea, maxDB atomic.Int64
	stopWatch := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for {
			var db int64
			for _, f := range []string{"postoffice.db", "postoffice.db-wal", "postoffice.db-shm"} {
				if fi, err := os.Stat(filepath.Join(dir, f)); err == nil {
					db += fi.Size()
				}
			}
			if db > maxDB.Load() {
				maxDB.Store(db)
			}
			if fi, err := os.Stat(filepath.Join(dir, "cache.area")); err == nil && fi.Size() > maxArea.Load() {
				maxArea.Store(fi.Size())
			}
			select {
			case <-stopWatch:
				return
			case <-t.C:
			}
		}
	}()

	var accepted, refused, offeredBytes, acceptedBytes, picked atomic.Int64
	var failures []error
	var fmu sync.Mutex
	fail := func(err error) {
		fmu.Lock()
		if len(failures) < 5 {
			failures = append(failures, err)
		}
		fmu.Unlock()
	}
	pickCtx, stopPicking := context.WithCancel(ctx)
	var pwg sync.WaitGroup
	for _, c := range pickers {
		pwg.Add(1)
		go func() {
			defer pwg.Done()
			for pickCtx.Err() == nil {
				items, _, err := c.InboxPage(pickCtx)
				if err != nil {
					if pickCtx.Err() == nil && !isBusy(err) {
						fail(fmt.Errorf("inbox: %w", err))
					}
					time.Sleep(50 * time.Millisecond)
					continue
				}
				if len(items) == 0 {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				if err := c.Ack(pickCtx, items...); err != nil && pickCtx.Err() == nil {
					fail(fmt.Errorf("ack: %w", err))
				}
				picked.Add(int64(len(items)))
			}
		}()
	}

	var next atomic.Int64
	var wg sync.WaitGroup
	b.ResetTimer()
	start := time.Now()
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(w), 7))
			for next.Add(1) <= int64(b.N) {
				n := size(r)
				env := fakeEnvelope(to[r.IntN(len(to))], 0)
				env.Ciphertext = noise[:n]
				offeredBytes.Add(int64(n))
				err := from[r.IntN(len(from))].Post(ctx, env)
				switch {
				case err == nil:
					accepted.Add(1)
					acceptedBytes.Add(int64(n))
				case isBusy(err):
					refused.Add(1)
				default:
					fail(fmt.Errorf("post %d bytes: %w", n, err))
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	b.StopTimer()
	stopPicking()
	pwg.Wait()
	close(stopWatch)
	<-watched

	cmd.Process.Signal(syscall.SIGTERM)
	var stats map[string]int64
	for lines.Scan() {
		if rest, ok := strings.CutPrefix(lines.Text(), "STATS "); ok {
			stats = map[string]int64{}
			for _, kv := range strings.Fields(rest) {
				k, v, _ := strings.Cut(kv, "=")
				stats[k], _ = strconv.ParseInt(v, 10, 64)
			}
		}
	}
	if err := cmd.Wait(); err != nil {
		b.Fatalf("load server: %v", err)
	}
	for _, err := range failures {
		b.Error(err)
	}
	if stats == nil {
		b.Fatal("no stats from the load server")
	}
	if maxArea.Load() != cacheBytes {
		b.Errorf("area file reached %d bytes, configured %d", maxArea.Load(), cacheBytes)
	}
	const mib = 1 << 20
	b.ReportMetric(float64(offeredBytes.Load())/mib, "offered-MiB")
	b.ReportMetric(float64(acceptedBytes.Load())/mib/elapsed.Seconds(), "accepted-MiB/s")
	b.ReportMetric(float64(accepted.Load())/elapsed.Seconds(), "accepted/s")
	b.ReportMetric(100*float64(refused.Load())/float64(b.N), "refused-%")
	b.ReportMetric(float64(picked.Load()), "picked")
	b.ReportMetric(float64(stats["heap"])/mib, "peak-heap-MiB")
	b.ReportMetric(float64(stats["live"])/mib, "peak-live-MiB")
	b.ReportMetric(float64(stats["total"])/mib, "peak-go-MiB")
	b.ReportMetric(float64(stats["rss"])/mib, "max-rss-MiB")
	b.ReportMetric(float64(maxArea.Load())/mib, "area-MiB")
	b.ReportMetric(float64(maxDB.Load())/mib, "db-max-MiB")
}

func isBusy(err error) bool {
	var e *client.APIError
	return errors.As(err, &e) && e.Status == http.StatusServiceUnavailable
}
