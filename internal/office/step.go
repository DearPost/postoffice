package office

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Answers on a step (PROTOCOL.md, section 8.2).
//
// The database writer is one for the whole office, and the recipients'
// devices take it as senders do: an acknowledgement, a block, new
// prekeys. A request that waits for the writer would show, in when it is
// answered, whether a recipient's device is online. So:
//
//   - Nothing a request does before its body has been read waits for the
//     writer: uploads are reserved in memory (store.BeginUpload), a key of
//     another post office is pinned in memory first, and a request writes
//     only after its body has been read.
//   - Every request that may take the writer, from a device or another
//     post office, is answered on a step counted from its anchor: the end
//     of the last phase whose length the requester could choose. The
//     clock starts once guardConn has checked the headers (which may
//     fetch the descriptor of the requester's post office), every read of
//     the body moves the anchor, and the handlers move it past the other
//     such phases (anchor): checking an office's signature against a
//     descriptor fetched from it, the answer of another post office that
//     a request is passed on to, the wait for a copy of the same envelope,
//     and work in proportion to what the requester sent (syncing an
//     envelope to disk, checking a resumable upload as a whole, checking
//     signatures). After the anchor comes only work whose length nothing
//     the requester chose decides, and the answer waits for the end of the
//     first whole step after it is done. A requester ends its phases where
//     it likes but cannot end them where the step falls: the work that
//     follows takes less than a step however long the writer was held, so
//     the answer comes one step after the anchor, online recipient or not.
//   - A copy of an envelope that waited for another and is answered as its
//     retry is answered with it (answerNow, twins.go), and the other is let
//     go only when its answer is out (afterAnswer), at its step.
//   - The step stays above what the writer takes: the store measures each
//     writer transaction from its call, the wait for the writer included,
//     to its commit, and the office raises the step to twice the 99.9th
//     percentile of the last hour, and lowers it to what the busiest hour
//     of the last day needed (adjustStep).
//     The step is the same for every request of the office, so it shows
//     only the load of the whole office, never one recipient.
//   - Devices' acknowledgements are written in batches (acks.go), so an
//     online device does not take the writer once per letter.
//   - The one answer off the step is guardConn's refusal of a request over
//     its requester's caps of requests in flight, which count only that
//     requester's own requests.

// defaultAnswerStep is the configured step. Storing takes a few
// milliseconds (one synced write), so a step of 100 ms hides a writer
// waiting for many other writes.
const defaultAnswerStep = 100 * time.Millisecond

// Adjusting the step to the writer.
const (
	stepGrain      = 10 * time.Millisecond // the step is a multiple of it
	stepEvery      = time.Hour             // the step changes at most this often
	stepFallAfter  = 24 * time.Hour        // it falls to the most the writer wanted in this long
	minStepSamples = 1000                  // writer times of the last hour needed to raise it
	maxStep        = 5 * time.Second       // answers wait no longer; a slower disk is reported
)

// steppedRoutes are the routes whose requests may take the writer.
var steppedRoutes = map[string]bool{
	"POST /v0/register":                             true,
	"POST /v0/address/{address}/prekeys":            true,
	"POST /v0/envelopes":                            true,
	"POST /v0/uploads":                              true,
	"PUT /v0/uploads/{upload}/{offset}":             true,
	"DELETE /v0/uploads/{upload}":                   true,
	"POST /v0/inbox/ack":                            true,
	"PUT /v0/address-record":                        true,
	"POST /v0/prekeys":                              true,
	"POST /v0/prekeys/replace":                      true,
	"POST /v0/blocks":                               true,
	"POST /v0/blocks/remove":                        true,
	"POST /v0/push":                                 true,
	"POST /v0/push/remove":                          true,
	"POST /v0/rebind":                               true,
	"POST /v0/rebind/commit":                        true,
	"POST /v0/rebind/cancel":                        true,
	"POST /v0/domains":                              true,
	"POST /v0/domains/{domain}/verify":              true,
	"POST /v0/domains/{domain}/grants":              true,
	"POST /v0/domains/{domain}/hand-over":           true,
	"POST /v0/domains/{domain}/remove":              true,
	"POST /v0/move":                                 true,
	"POST " + dearpost.PathAddressChange:            true,
	"POST " + dearpost.PathAddressDelete:            true,
	"POST " + dearpost.PathDeletionCancel:           true,
	"POST /v0/federation/address/{address}/prekeys": true,
	"POST /v0/federation/envelopes":                 true,
	"POST /v0/federation/returns":                   true,
	"PUT /v0/settings":                              true,
	"POST /v0/reports":                              true,
	"POST /v0/federation/reports":                   true,
	"POST /v0/federation/kt/cosign/{witness}":       true,
}

// ----- the anchor of a request's step -----

// bodyClock keeps the anchor of a request's step: the end of the last
// phase whose length the requester could choose. It starts when the
// headers have been checked, moves with every read of the body, and the
// handlers move it past the other such phases (anchor). After it, only
// work whose length nothing the requester chose decides may run.
type bodyClock struct {
	start time.Time
	last  atomic.Int64 // the anchor, since start

	mu    sync.Mutex
	after []func() // to run once the answer is out (afterAnswer)
	ran   bool
	now   bool // answer without waiting for the step (answerNow)
}

type bodyClockKey struct{}

// withBodyClock starts the clock of a request whose headers were just
// checked, and has every read of its body move the anchor.
func withBodyClock(r *http.Request) *http.Request {
	c := &bodyClock{start: time.Now()}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &clockedBody{ReadCloser: r.Body, c: c}
	}
	return r.WithContext(context.WithValue(r.Context(), bodyClockKey{}, c))
}

func clockOf(r *http.Request) *bodyClock {
	c, _ := r.Context().Value(bodyClockKey{}).(*bodyClock)
	return c
}

// end returns the anchor.
func (c *bodyClock) end() time.Time { return c.start.Add(time.Duration(c.last.Load())) }

// mark moves the anchor to now; it never moves back.
func (c *bodyClock) mark() {
	d := int64(time.Since(c.start))
	for {
		old := c.last.Load()
		if d <= old || c.last.CompareAndSwap(old, d) {
			return
		}
	}
}

// anchor moves the anchor of r's step to now, at the end of a phase whose
// length the requester could choose: a fetch from its post office, the
// answer of another post office it may run, a wait for its own other
// request, work in proportion to the size it chose.
func anchor(r *http.Request) { anchorOf(r.Context()) }

// anchorOf is anchor with the context of the request.
func anchorOf(ctx context.Context) {
	if c, _ := ctx.Value(bodyClockKey{}).(*bodyClock); c != nil {
		c.mark()
	}
}

// answerNow has r answered without waiting for its step: for an answer
// whose time another request's step already set (a copy of an envelope
// answered with the copy it waited for).
func answerNow(r *http.Request) {
	if c := clockOf(r); c != nil {
		c.mu.Lock()
		c.now = true
		c.mu.Unlock()
	}
}

// afterAnswer has fn run when r's answer is out: on a stepped route at its
// step, whether or not the client is still there, else when the handler
// returns. It reports false if r has no clock; the caller then runs fn
// itself when it is done.
func afterAnswer(r *http.Request, fn func()) bool {
	c := clockOf(r)
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ran {
		return false
	}
	c.after = append(c.after, fn)
	return true
}

// runAfter runs what waits for the answer, once.
func (c *bodyClock) runAfter() {
	c.mu.Lock()
	fns := c.after
	c.after, c.ran = nil, true
	c.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

func (c *bodyClock) answeredNow() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

type clockedBody struct {
	io.ReadCloser
	c *bodyClock
}

func (b *clockedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 || errors.Is(err, io.EOF) {
		b.c.mark()
	}
	return n, err
}

// ----- answers held to the step -----

// maxSteppedAnswer bounds an answer held for its step. The answers of the
// stepped routes are small: an error, a status, the prekeys of an
// address's devices.
const maxSteppedAnswer = 1 << 20

var errAnswerTooLarge = errors.New("office: answer too large to hold for its step")

// stepWriter holds an answer until its step.
type stepWriter struct {
	http.ResponseWriter
	status int
	buf    []byte
}

func (s *stepWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 {
		s.ResponseWriter.WriteHeader(code)
		return
	}
	if s.status == 0 {
		s.status = code
	}
}

func (s *stepWriter) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	if len(s.buf)+len(p) > maxSteppedAnswer {
		return 0, errAnswerTooLarge
	}
	s.buf = append(s.buf, p...)
	return len(p), nil
}

// Flush and FlushError hold the answer: it is written whole at its step.
func (s *stepWriter) Flush()            {}
func (s *stepWriter) FlushError() error { return nil }

// Unwrap lets the handler set read and write deadlines.
func (s *stepWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// send writes the answer held.
func (s *stepWriter) send() {
	if s.status == 0 {
		return // nothing written: net/http answers 200 with no body
	}
	h := s.ResponseWriter.Header()
	h.Del("Transfer-Encoding")
	if s.status != http.StatusNoContent && s.status != http.StatusNotModified {
		h.Set("Content-Length", strconv.Itoa(len(s.buf)))
	}
	s.ResponseWriter.WriteHeader(s.status)
	if len(s.buf) > 0 {
		writeFlow(s.ResponseWriter, s.buf)
	}
}

// stepAnswers answers the requests of the stepped routes on the step. It
// wraps what releases a request's memory, so nothing is held while an
// answer waits.
func (o *Office) stepAnswers(h http.Handler, mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := clockOf(r)
		if c == nil {
			h.ServeHTTP(w, r)
			return
		}
		if _, pattern := mux.Handler(r); !steppedRoutes[pattern] || o.steps.current() <= 0 {
			defer c.runAfter()
			h.ServeHTTP(w, r)
			return
		}
		sw := &stepWriter{ResponseWriter: w}
		ran := false
		defer func() {
			if !ran { // the handler panicked
				c.runAfter()
			}
		}()
		h.ServeHTTP(sw, r)
		ran = true
		if c.answeredNow() {
			sw.send()
			c.runAfter()
			return
		}
		at := o.stepAfter(c.end())
		t := time.NewTimer(time.Until(at))
		select {
		case <-t.C:
			sw.send()
			c.runAfter()
		case <-r.Context().Done():
			// The client is gone, but what waits for the answer still
			// waits for its step: a copy of an envelope answered with
			// this one is answered at the same time either way.
			t.Stop()
			time.AfterFunc(time.Until(at), c.runAfter)
		}
	})
}

// stepAfter returns the end of the first whole step after from that is
// not past yet.
func (o *Office) stepAfter(from time.Time) time.Time {
	step := o.steps.current()
	if step <= 0 {
		return time.Now()
	}
	steps := max(1, (time.Since(from)+step-1)/step)
	return from.Add(steps * step)
}

// ----- the step -----

// answerSteps is the step of the office: the configured one, raised to
// what the writer takes.
type answerSteps struct {
	configured time.Duration // 0: answers at once (tests)
	cur        atomic.Int64
	// latency is the store's WriterLatency; tests replace it.
	latency func(q float64) (time.Duration, int64)

	mu      sync.Mutex
	changed time.Time  // when cur last changed; zero if never
	wants   []stepWant // what the writer wanted in the last stepFallAfter, without those a later one reached
	warned  time.Time  // when a disk too slow was last reported
}

// stepWant is the step the writer wanted at a time.
type stepWant struct {
	at   time.Time
	want time.Duration
}

func (s *answerSteps) current() time.Duration { return time.Duration(s.cur.Load()) }

// initSteps sets the step from the configuration and from the one chosen
// before a restart.
func (o *Office) initSteps(ctx context.Context, configured time.Duration) error {
	s := &o.steps
	s.configured, s.latency = configured, o.store.WriterLatency
	s.cur.Store(int64(configured))
	if configured <= 0 {
		return nil
	}
	step, since, ok, err := o.store.AnswerStep(ctx)
	if err != nil || !ok {
		return err
	}
	s.cur.Store(int64(max(configured, min(step, maxStep))))
	s.changed = since
	return nil
}

// adjustStep keeps the step above what the writer takes: twice the 99.9th
// percentile of the writer's times over the last hour, rounded up to
// stepGrain, never below the configured step. The step rises to that only
// from an hour with at least minStepSamples times. It falls to the most the
// writer wanted in the last stepFallAfter: the quiet hours of a day do not
// leave the step below what its busy hour needs, and one hard minute does
// not slow the answers for longer than about a day. An hour with fewer
// times counts towards that day with its slowest write, so that a quiet
// office does not keep a raised step for good. The step changes at most
// once every stepEvery.
func (o *Office) adjustStep(ctx context.Context, now time.Time) {
	s := &o.steps
	if s.configured <= 0 {
		return
	}
	p, n := s.latency(0.999)
	want := max(s.configured, (2*p+stepGrain-1)/stepGrain*stepGrain)
	s.mu.Lock()
	defer s.mu.Unlock()
	if want > maxStep && n >= minStepSamples {
		// Answers cannot wait that long; the step stops hiding a writer
		// this slow, and the operator is told, once an hour.
		if s.warned.IsZero() || now.Sub(s.warned) >= stepEvery {
			o.log.Warn("the disk is too slow for the answer step to hide the writer", "writer_p999", p, "step", maxStep)
			s.warned = now
		}
	}
	want = min(want, maxStep)
	cur := s.current()
	if s.wants == nil {
		// What the writer wanted before a restart is not known, only the
		// step it led to.
		s.wants = []stepWant{{now, cur}}
	}
	for len(s.wants) > 0 && s.wants[len(s.wants)-1].want <= want {
		s.wants = s.wants[:len(s.wants)-1]
	}
	s.wants = append(s.wants, stepWant{now, want})
	for now.Sub(s.wants[0].at) >= stepFallAfter {
		s.wants = s.wants[1:]
	}
	if want <= cur || n < minStepSamples {
		if want = s.wants[0].want; want >= cur {
			return
		}
	}
	if !s.changed.IsZero() && now.Sub(s.changed) < stepEvery {
		return
	}
	if err := o.store.SetAnswerStep(ctx, want, now); err != nil {
		if ctx.Err() == nil {
			o.log.Warn("record answer step", "err", err)
		}
		return
	}
	s.cur.Store(int64(want))
	s.changed = now
	o.log.Info("answer step changed", "from", cur, "to", want, "writer_p999", p, "writer_samples", n)
}
