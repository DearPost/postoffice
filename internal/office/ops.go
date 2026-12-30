package office

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/postoffice/internal/store"
)

// ----- memory budget -----

// budget bounds the bytes of envelope bodies held in memory at once by one
// kind of work. Requests that wait are served in arrival order, so a large
// request is not passed over by a stream of small ones. Senders and
// devices picking up their envelopes have budgets of their own
// (memoryPlan): nothing a sender is told depends on what a pickup holds or
// waits for.
type budget struct {
	mu    sync.Mutex
	total int64
	free  int64
	queue []*memWaiter
	small inflight // small bodies in flight per party (smallCap)
}

type memWaiter struct {
	n       int64
	ready   chan struct{} // closed when granted
	granted bool
}

func newBudget(total int64) *budget {
	return &budget{total: total, free: total}
}

// errBusy means the memory budget stayed exhausted for the whole wait.
var errBusy = errors.New("office: memory budget exhausted")

// memWait is how long a request waits for memory before it is told to
// retry later. A variable for tests.
var memWait = 5 * time.Second

// clamp cuts a request larger than the budget down to it, so it runs
// alone instead of never.
func (b *budget) clamp(n int64) int64 { return min(n, b.total) }

// acquire takes n bytes, waiting at most wait behind earlier requests. On
// error nothing is held.
func (b *budget) acquire(ctx context.Context, n int64, wait time.Duration) error {
	n = b.clamp(n)
	b.mu.Lock()
	if len(b.queue) == 0 && b.free >= n {
		b.free -= n
		b.mu.Unlock()
		return nil
	}
	w := &memWaiter{n: n, ready: make(chan struct{})}
	b.queue = append(b.queue, w)
	b.mu.Unlock()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var err error
	select {
	case <-w.ready:
		return nil
	case <-timer.C:
		err = errBusy
	case <-ctx.Done():
		err = ctx.Err()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if w.granted {
		b.free += n // granted as the wait ended: give it back
	} else {
		for i, x := range b.queue {
			if x == w {
				b.queue = append(b.queue[:i:i], b.queue[i+1:]...)
				break
			}
		}
	}
	b.grantLocked() // the queue head may have changed
	return err
}

// tryAcquire takes n bytes only if that needs no wait.
func (b *budget) tryAcquire(n int64) bool {
	n = b.clamp(n)
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.queue) == 0 && b.free >= n {
		b.free -= n
		return true
	}
	return false
}

// release returns n bytes taken by acquire.
func (b *budget) release(n int64) {
	n = b.clamp(n)
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.free += n
	b.grantLocked()
	b.mu.Unlock()
}

// grantLocked serves waiting requests in order.
func (b *budget) grantLocked() {
	q := b.queue
	for len(q) > 0 && b.free >= q[0].n {
		b.free -= q[0].n
		q[0].granted = true
		close(q[0].ready)
		q = q[1:]
	}
	b.queue = q
}

// memHold is memory taken from a budget, released in parts or at once.
type memHold struct {
	b *budget
	n int64
}

// hold is acquire returning a handle; nil error means memory is held.
func (b *budget) hold(ctx context.Context, n int64, wait time.Duration) (*memHold, error) {
	if err := b.acquire(ctx, n, wait); err != nil {
		return nil, err
	}
	return &memHold{b: b, n: b.clamp(n)}, nil
}

// tryHold is tryAcquire returning a handle, or nil.
func (b *budget) tryHold(n int64) *memHold {
	if !b.tryAcquire(n) {
		return nil
	}
	return &memHold{b: b, n: b.clamp(n)}
}

// shrink keeps at most n bytes and returns the rest.
func (h *memHold) shrink(n int64) {
	if h == nil || n >= h.n {
		return
	}
	n = max(n, 0)
	h.b.release(h.n - n)
	h.n = n
}

func (h *memHold) release() { h.shrink(0) }

// grow takes n more bytes for the hold, waiting at most wait.
func (h *memHold) grow(ctx context.Context, n int64, wait time.Duration) error {
	if err := h.b.acquire(ctx, n, wait); err != nil {
		return err
	}
	h.n += h.b.clamp(n)
	return nil
}

func (b *budget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total - b.free
}

// ----- metrics -----

// metrics are aggregate counters only: no addresses, no IP addresses, no
// per-user figures.
type metrics struct {
	cached, forwarded, repeats  atomic.Int64
	refusedTotal, refusedSender atomic.Int64
	refusedDomain, refusedBusy  atomic.Int64
	refusedRemote               atomic.Int64
	refusedPhysical             atomic.Int64
	refusedMemory               atomic.Int64
	refusedNetwork              atomic.Int64
	refusedOutbound             atomic.Int64
	streamsReplaced             atomic.Int64
	uploadsStarted              atomic.Int64
	acked, expired, lost        atomic.Int64
	returnsLocal, returnsRemote atomic.Int64
	returnsDropped              atomic.Int64
	returnsGivenUp              atomic.Int64
	returnsQueued, returnsAge   atomic.Int64 // gauges from the last housekeeping
	skippedKinds                atomic.Int64
	unnamedHost                 atomic.Int64
	streams                     atomic.Int64

	mu       sync.Mutex
	requests map[string]int64 // "route\x00class" -> count
	limits   map[string]int64 // refusals by the limit that was hit
}

// hitLimit counts a refusal by a limit that honest people should never
// meet. name is short, fixed and says what ran out, never for whom. The
// watcher tells the operator when a limit refuses again and again: then it
// is too small, or somebody tries to use the office up.
func (m *metrics) hitLimit(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.limits == nil {
		m.limits = map[string]int64{}
	}
	m.limits[name]++
}

// limitLines returns the refusals by limit in the order of their names.
func (m *metrics) limitLines() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.limits))
	for _, name := range slices.Sorted(maps.Keys(m.limits)) {
		out = append(out, fmt.Sprintf("dearpost_limit_refused_total{limit=%q} %d", name, m.limits[name]))
	}
	return out
}

func (m *metrics) refused(scope string) {
	switch scope {
	case store.ScopeSender:
		m.refusedSender.Add(1)
	case store.ScopeDomain:
		m.refusedDomain.Add(1)
	case store.ScopeRemote:
		m.refusedRemote.Add(1)
	case store.ScopePhysical:
		m.refusedPhysical.Add(1)
	case store.ScopeBusy:
		m.refusedBusy.Add(1)
	default:
		m.refusedTotal.Add(1)
	}
}

func (m *metrics) request(route string, status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.requests == nil {
		m.requests = map[string]int64{}
	}
	m.requests[route+"\x00"+fmt.Sprintf("%dxx", status/100)]++
}

type statusWriter struct {
	http.ResponseWriter
	status int
	// overDecodeLimit is set by decode for a body over a limit of the decoder.
	overDecodeLimit bool
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// countRequests counts requests by route pattern and status class.
func (o *Office) countRequests(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		mux.ServeHTTP(sw, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		status := sw.status
		if status == 0 {
			status = http.StatusSwitchingProtocols // hijacked stream
		}
		o.metrics.request(route, status)
		if sw.overDecodeLimit {
			o.metrics.hitLimit("decode")
		}
	})
}

// MetricsHandler serves the metrics in the Prometheus text format. Serve
// it on a private address: the figures are aggregate, but they show the
// office's traffic.
func (o *Office) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st, err := o.store.Stats(r.Context())
		if err != nil {
			http.Error(w, "stats unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m := o.metrics
		p := func(name, help, typ string, lines ...string) {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
			for _, l := range lines {
				fmt.Fprintln(w, l)
			}
		}
		v := func(name string, x int64) string { return fmt.Sprintf("%s %d", name, x) }
		p("dearpost_envelopes_received_total", "Envelopes stored for local addresses.", "counter",
			v("dearpost_envelopes_received_total", m.cached.Load()))
		p("dearpost_envelopes_forwarded_total", "Envelopes of local senders taken by other post offices.", "counter",
			v("dearpost_envelopes_forwarded_total", m.forwarded.Load()))
		p("dearpost_envelopes_repeated_total", "Retries of envelopes accepted or passed on before, answered at once without storing them again.", "counter",
			v("dearpost_envelopes_repeated_total", m.repeats.Load()))
		p("dearpost_uploads_started_total", "Resumable uploads begun.", "counter", v("dearpost_uploads_started_total", m.uploadsStarted.Load()))
		p("dearpost_cache_refused_total", "Items refused with 503, by the limit that was hit: a sender's or a domain's share, all other post offices together (remote), the whole cache (total), free blocks of the area (physical), uploads in progress (busy), memory.", "counter",
			fmt.Sprintf(`dearpost_cache_refused_total{limit="sender"} %d`, m.refusedSender.Load()),
			fmt.Sprintf(`dearpost_cache_refused_total{limit="domain"} %d`, m.refusedDomain.Load()),
			fmt.Sprintf(`dearpost_cache_refused_total{limit="remote"} %d`, m.refusedRemote.Load()),
			fmt.Sprintf(`dearpost_cache_refused_total{limit="total"} %d`, m.refusedTotal.Load()),
			fmt.Sprintf(`dearpost_cache_refused_total{limit="physical"} %d`, m.refusedPhysical.Load()),
			fmt.Sprintf(`dearpost_cache_refused_total{limit="busy"} %d`, m.refusedBusy.Load()),
			fmt.Sprintf(`dearpost_cache_refused_total{limit="memory"} %d`, m.refusedMemory.Load()))
		p("dearpost_requests_refused_network_total", "Requests refused because their sender or network had too much in flight.", "counter",
			v("dearpost_requests_refused_network_total", m.refusedNetwork.Load()))
		p("dearpost_limit_refused_total", "Refusals by a limit that honest people should not meet, by the limit. A limit appears with its first refusal.", "counter", m.limitLines()...)
		p("dearpost_outbound_refused_total", "Calls to other post offices not made because too many were in flight, or refused for an oversized answer.", "counter",
			v("dearpost_outbound_refused_total", m.refusedOutbound.Load()))
		p("dearpost_streams_replaced_total", "Streams closed because their device opened newer ones.", "counter",
			v("dearpost_streams_replaced_total", m.streamsReplaced.Load()))
		p("dearpost_items_acked_total", "Acknowledgements of cached items by devices.", "counter", v("dearpost_items_acked_total", m.acked.Load()))
		p("dearpost_ack_batches_total", "Transactions that wrote acknowledgements: devices' acknowledgements are written in batches.", "counter", v("dearpost_ack_batches_total", o.acks.batches.Load()))
		p("dearpost_envelopes_unpicked_total", "Envelopes that left the cache without any device taking them, by reason.", "counter",
			fmt.Sprintf(`dearpost_envelopes_unpicked_total{reason="expired"} %d`, m.expired.Load()),
			fmt.Sprintf(`dearpost_envelopes_unpicked_total{reason="lost"} %d`, m.lost.Load()))
		p("dearpost_returns_sent_total", "Return notices delivered, by destination.", "counter",
			fmt.Sprintf(`dearpost_returns_sent_total{to="local"} %d`, m.returnsLocal.Load()),
			fmt.Sprintf(`dearpost_returns_sent_total{to="remote"} %d`, m.returnsRemote.Load()))
		p("dearpost_returns_dropped_total", "Returns dropped: the sender's address, its devices or its post office are gone, or the return was refused.", "counter",
			v("dearpost_returns_dropped_total", m.returnsDropped.Load()))
		p("dearpost_returns_given_up_total", "Returns that could not be delivered for the whole keep (7 days) and were deleted. Any is worth an alert.", "counter",
			v("dearpost_returns_given_up_total", m.returnsGivenUp.Load()))
		p("dearpost_returns_queued", "Returns waiting in the outbox.", "gauge", v("dearpost_returns_queued", m.returnsQueued.Load()))
		p("dearpost_returns_oldest_pending_seconds", "How long the oldest waiting return has waited since it became due. Alert well before 7 days (604800).", "gauge",
			v("dearpost_returns_oldest_pending_seconds", m.returnsAge.Load()))
		p("dearpost_items_skipped_total", "Times an item of a kind this build does not hand out was skipped; such items expire.", "counter",
			v("dearpost_items_skipped_total", m.skippedKinds.Load()))
		p("dearpost_requests_unnamed_host_total", "Signed requests accepted that do not name the post office they are made for, as the test versions of the apps make them. Once it stands still, -require-signed-host refuses them.", "counter",
			v("dearpost_requests_unnamed_host_total", m.unnamedHost.Load()))
		p("dearpost_streams_open", "Open device streams.", "gauge", v("dearpost_streams_open", m.streams.Load()))
		p999, _ := o.store.WriterLatency(0.999)
		p("dearpost_writer_p999_seconds", "The 99.9th percentile of the time a database transaction held the writer over the last hour.", "gauge",
			fmt.Sprintf("dearpost_writer_p999_seconds %g", p999.Seconds()))
		p("dearpost_writer_busy_seconds_total", "Time the database writer was busy. All writing goes through it: a second in each second is all it can do.", "counter",
			fmt.Sprintf("dearpost_writer_busy_seconds_total %g", o.store.WriterBusy().Seconds()))
		p("dearpost_answer_step_seconds", "The step on which requests that may take the database writer are answered: the configured step, or twice the writer's 99.9th percentile if larger, changed at most once an hour.", "gauge",
			fmt.Sprintf("dearpost_answer_step_seconds %g", o.steps.current().Seconds()))
		p("dearpost_cache_area_bytes", "Size of the cache area file on disk.", "gauge", v("dearpost_cache_area_bytes", st.AreaBytes))
		p("dearpost_cache_capacity_bytes", "Bytes items may occupy.", "gauge", v("dearpost_cache_capacity_bytes", st.Capacity))
		p("dearpost_cache_used_bytes", "Bytes the cache holds now: envelopes waiting and uploads in progress.", "gauge", v("dearpost_cache_used_bytes", st.Used))
		p("dearpost_cache_charged_bytes", "Bytes of envelopes accepted whose 7 days have not passed, picked up or not: what the shares of senders and domains count.", "gauge",
			v("dearpost_cache_charged_bytes", st.Charged))
		p("dearpost_cache_held_bytes", "Bytes that left the cache since the top of the hour: the cache-wide limits count them until then.", "gauge",
			v("dearpost_cache_held_bytes", st.Held))
		var tags []string
		for _, class := range []string{"local", "remote", "notices"} {
			tags = append(tags, fmt.Sprintf(`dearpost_cache_repeat_tags{class=%q} %d`, class, st.RepeatsBy[class]))
		}
		p("dearpost_cache_repeat_tags", "Envelopes and return notices remembered so that their retries are answered at once (those accepted or passed on whose 7 days have not passed), by class: of this office's senders, of other post offices, and return notices of other post offices.", "gauge", tags...)
		p("dearpost_cache_repeat_tags_evicted_total", "Remembered envelopes forgotten early because a party or a class reached its bound. Any means a flood of tiny envelopes or a cache too small for the traffic.", "counter",
			v("dearpost_cache_repeat_tags_evicted_total", st.Evicted))
		p("dearpost_cache_items", "Items in the cache.", "gauge", v("dearpost_cache_items", st.Items))
		p("dearpost_cache_free_bytes", "Bytes in the free index.", "gauge", v("dearpost_cache_free_bytes", st.FreeBytes))
		p("dearpost_cache_free_runs", "Runs in the free index (fragmentation).", "gauge", v("dearpost_cache_free_runs", st.FreeRuns))
		p("dearpost_cache_largest_free_bytes", "Largest free run.", "gauge", v("dearpost_cache_largest_free_bytes", st.LargestFree))
		p("dearpost_cache_limbo_bytes", "Freed bytes waiting for readers to finish.", "gauge", v("dearpost_cache_limbo_bytes", st.LimboBytes))
		p("dearpost_cache_writing", "Bodies being written.", "gauge", v("dearpost_cache_writing", st.Writing))
		p("dearpost_inline_bytes", "Bytes charged to return notices and other small items kept in the database.", "gauge", v("dearpost_inline_bytes", st.InlineBytes))
		p("dearpost_inline_items", "Return notices and other small items kept in the database.", "gauge", v("dearpost_inline_items", st.InlineItems))
		p("dearpost_store_repaired_total", "Item rows written around the store that it repaired or removed.", "counter", v("dearpost_store_repaired_total", st.Repaired))
		pools := []struct {
			name string
			b    *budget
		}{{"senders", o.sendMem}, {"pickups", o.pickMem}, {"returns", o.retMem}, {"unauthenticated", o.unauthMem}}
		var total, inUse []string
		for _, pl := range pools {
			total = append(total, fmt.Sprintf(`dearpost_memory_budget_bytes{pool=%q} %d`, pl.name, pl.b.total))
			inUse = append(inUse, fmt.Sprintf(`dearpost_memory_in_use_bytes{pool=%q} %d`, pl.name, pl.b.inUse()))
		}
		p("dearpost_memory_budget_bytes", "Memory budgets for request bodies: senders (envelopes, uploads, deliveries and other post offices' requests), pickups (devices fetching and acknowledging, and managing their address), and bodies not yet authenticated.", "gauge", total...)
		p("dearpost_memory_in_use_bytes", "Memory budgets in use.", "gauge", inUse...)
		m.mu.Lock()
		keys := make([]string, 0, len(m.requests))
		for k := range m.requests {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var lines []string
		for _, k := range keys {
			route, class, _ := strings.Cut(k, "\x00")
			lines = append(lines, fmt.Sprintf(`dearpost_http_requests_total{route=%q,status=%q} %d`, route, class, m.requests[k]))
		}
		m.mu.Unlock()
		p("dearpost_http_requests_total", "HTTP requests by route and status class.", "counter", lines...)
		// Key transparency (docs/key-transparency.md, "Metrics").
		ktm := o.kt.snapshot(r.Context())
		names := make([]string, 0, len(ktm))
		for k := range ktm {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Fprintf(w, "dearpost_kt_%s %d\n", k, ktm[k])
		}
	})
}

// ----- health and shutdown -----

func (o *Office) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	io.WriteString(w, "ok\n")
}

// handleReady answers 200 while the office accepts work, 503 while it
// drains or when the cache can no longer store safely.
func (o *Office) handleReady(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	switch {
	case o.draining.Load():
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, "draining\n")
	case o.store.Healthy() != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, "cache unavailable\n")
	default:
		io.WriteString(w, "ready\n")
	}
}

// Drain makes the office refuse new streams and report not ready, and
// asks open streams to close; devices reconnect later.
func (o *Office) Drain() {
	o.draining.Store(true)
	o.hub.closeAll()
}

// Shutdown drains the office and waits until every stream has ended or
// ctx is done. Requests in flight are the HTTP server's to wait for
// (http.Server.Shutdown); call Close after both.
func (o *Office) Shutdown(ctx context.Context) error {
	o.Drain()
	done := make(chan struct{})
	go func() {
		o.hub.wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("office: streams still open: %w", ctx.Err())
	}
}

// ----- files -----

// prepareDataDir creates the data directory or makes it private.
func prepareDataDir(dir string, log *slog.Logger) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("office: data directory %s: %w", dir, err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("office: data directory %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("office: data directory %s is not a directory", dir)
	}
	if uid, ok := fileOwner(fi); ok && uid != os.Getuid() {
		return fmt.Errorf("office: data directory %s belongs to user %d, not to this process (user %d)", dir, uid, os.Getuid())
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("office: data directory %s is readable by others and cannot be made private: %w", dir, err)
		}
		log.Warn("data directory was readable by others; made it private", "mode", fi.Mode().Perm().String())
	}
	return nil
}

// writeFileAtomic writes a file so that a crash leaves either the old file
// or the complete new one.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
