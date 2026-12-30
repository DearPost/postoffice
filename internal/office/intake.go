package office

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Request intake (PROTOCOL.md, sections 9.2 and 13.3). Memory is held only
// for bytes that have arrived, and what a request may hold depends on what
// is known about it:
//
//   - An envelope (POST /v0/envelopes, an upload, a delivery from another
//     post office) must be signed with DearPost-Body-SHA256 when it is
//     over 1 MiB, so it is authenticated from its headers, rate limited
//     and checked against the caps of its sender and its network before a
//     byte of it is read. It then streams into a reservation in the cache
//     (upload.go) with one chunk of memory, never whole.
//   - Small bodies (records, prekeys, acknowledgements) of authenticated
//     requests are read into memory as they arrive, within a cap per
//     sender.
//   - The few small bodies that cannot be authenticated before they are
//     read (a registration, a device adding itself, a request signed
//     without the body hash) are read into a small pool of their own,
//     within caps per network.
//
// Every body must keep arriving: each read within readIdle, and after
// that at least at a minimum average rate, low enough for a poor mobile
// link. Nothing about a client's network is stored or logged; the counts
// live only while requests run.

// Read floors. Variables for tests.
var (
	readIdle            = 30 * time.Second
	minDeviceRate int64 = 1 << 10  // 8 kbit/s: far below a 64 kbit/s link
	minOfficeRate int64 = 16 << 10 // 128 kbit/s: servers
)

// memoryPlan splits the memory for request bodies into budgets that never
// lend to each other:
//
//   - unauth: small bodies not yet authenticated, 1/16, at least 16 MiB;
//   - ret: the return workers' calls to other post offices, returnMem;
//   - strangerMem, for descriptors fetched for requests of strangers
//     (strangers.go), which their number bounds;
//   - pick: devices picking up their envelopes (inbox pages, streams, item
//     downloads, acknowledgements) and managing their address, 1/4 of the
//     rest, at least 4 MiB;
//   - send: senders (envelopes, uploads, deliveries and other requests of
//     other post offices) and the calls this office makes for them, the
//     rest.
//
// A sender's answer depends on what senders hold, never on what a device
// picking up holds or waits for, nor on returns going out, so it cannot
// tell when a recipient is online (PROTOCOL.md, section 8.2).
func memoryPlan(total int64) (send, pick, ret, unauth int64) {
	unauth = max(total/16, 16*maxSmallBody)
	main := total - unauth - returnMem - strangerMem
	pick = max(main/4, 4*maxSmallBody)
	return main - pick, pick, returnMem, unauth
}

// returnMem is the memory of the return workers: each holds at most an
// office descriptor or an answer of another post office at a time, and
// so never waits for memory.
const returnMem = returnWorkers * (max(maxDescriptor, maxErrorAnswer) + 1)

func newMemory(total int64) (send, pick, ret, unauth *budget) {
	s, p, r, u := memoryPlan(total)
	return newBudget(s), newBudget(p), newBudget(r), newBudget(u)
}

// minMemoryBytes leaves room for every pool and a hundred uploads.
const minMemoryBytes = 48 << 20

// Caps on unauthenticated bytes per network (narrow /32 or /64, wide /24
// or /48), with no exception, so it takes many networks to fill the pool;
// and it only delays registrations and devices adding themselves.
func (o *Office) networkCaps() (narrow, wide int64) {
	return max(o.unauthMem.total/16, maxSmallBody), max(o.unauthMem.total/8, 2*maxSmallBody)
}

// openSmall is the size of a body that every registration, rebind and
// device adding itself stays below: a registration takes about 70 KB and
// its attestation at most 64 KiB, a record of ten devices about 100 KB.
// Larger ones together get a quarter of the unauthenticated pool, so they
// never keep these out.
const openSmall = 256 << 10

// openCaps are the caps of an unauthenticated body of n bytes. The small
// ones of a network count apart from its large ones, and get half as much:
// it takes 12 networks (/24 or /48) at their cap to fill the rest of the
// pool.
func (o *Office) openCaps(r *http.Request, n int64) []capKey {
	narrow, wide := networkKeys(o.clientAddr(r), false)
	nc, wc := o.networkCaps()
	if n <= openSmall {
		return []capKey{{&o.inNetwork, narrow, nc / 2}, {&o.inNetwork, "w:" + wide, wc / 2}}
	}
	return []capKey{{&o.inNetwork, "l:" + narrow, nc}, {&o.inNetwork, "lw:" + wide, wc}, {&o.inNetwork, "large", o.unauthMem.total / 4}}
}

// pressedRate is the floor of unauthenticated bodies while more than half
// of their pool is taken: 32 kbit/s, half of a 64 kbit/s link. A body of
// openSmall then holds its memory for a minute and a half at most, not
// five. A variable for tests.
var pressedRate int64 = 4 << 10

// smallCap bounds the small-body memory of a budget that one party (an
// address, or another post office) holds at once.
func smallCap(b *budget) int64 {
	return max(2*maxSmallBody, b.total/16)
}

// inflight counts amounts in flight per key. Keys live only while they
// hold something, so the map is bounded by the requests in flight.
type inflight struct {
	mu sync.Mutex
	m  map[string]int64
}

// take adds n to key if the key then stays within limit.
func (f *inflight) take(key string, n, limit int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]int64{}
	}
	cur := f.m[key]
	if cur+n > limit {
		return false
	}
	f.m[key] = cur + n
	return true
}

func (f *inflight) give(key string, n int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m[key] -= n; f.m[key] <= 0 {
		delete(f.m, key)
	}
}

func (f *inflight) get(key string) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m[key]
}

func (f *inflight) size() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.m)
}

// takeAll takes n from every key within its limit, or nothing.
func takeAll(n int64, caps ...capKey) bool {
	for i, c := range caps {
		if !c.f.take(c.key, n, c.limit) {
			for _, d := range caps[:i] {
				d.f.give(d.key, n)
			}
			return false
		}
	}
	return true
}

func giveAll(n int64, caps ...capKey) {
	for _, c := range caps {
		c.f.give(c.key, n)
	}
}

type capKey struct {
	f     *inflight
	key   string
	limit int64
}

// ----- holding memory for the life of a request -----

// requestMem releases what a request took when the request ends.
type requestMem struct {
	mu   sync.Mutex
	undo []func()
}

type requestMemKey struct{}

func memOf(r *http.Request) *requestMem {
	m, _ := r.Context().Value(requestMemKey{}).(*requestMem)
	if m == nil {
		m = &requestMem{} // outside Handler (tests): nothing tracks it
	}
	return m
}

// hold registers fn to run when the request ends; the returned func runs
// it earlier, once.
func (m *requestMem) hold(fn func()) (early func()) {
	var once sync.Once
	f := func() { once.Do(fn) }
	m.mu.Lock()
	m.undo = append(m.undo, f)
	m.mu.Unlock()
	return f
}

func (m *requestMem) releaseAll() {
	m.mu.Lock()
	undo := m.undo
	m.undo = nil
	m.mu.Unlock()
	for i := len(undo) - 1; i >= 0; i-- {
		undo[i]()
	}
}

// ----- reading bodies -----

// bodySize checks the declared size of a body against limit. Every body
// with content must declare its size, so nothing is taken for bytes a
// client never sends.
func bodySize(w http.ResponseWriter, r *http.Request, limit int64) (int64, bool) {
	switch n := r.ContentLength; {
	case n > limit:
		writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeTooLarge, "body too large")
		return 0, false
	case n >= 0:
		return n, true
	default:
		writeErr(w, http.StatusLengthRequired, dearpost.ErrCodeBadRequest, "Content-Length required")
		return 0, false
	}
}

// flowReader reads a body under the floors: each read must return within
// readIdle, and after readIdle the body must have come at rate on average.
// The caller clears the deadline (clearDeadline) when it stops reading:
// the server keeps reading the connection in the background, and a
// deadline passing then would cancel the request while it is handled.
type flowReader struct {
	r     io.Reader
	rc    *http.ResponseController
	rate  int64
	start time.Time
	n     int64
}

func newFlowReader(w http.ResponseWriter, r io.Reader, rate int64) *flowReader {
	return &flowReader{r: r, rc: http.NewResponseController(w), rate: rate, start: time.Now()}
}

func (f *flowReader) Read(p []byte) (int, error) {
	now := time.Now()
	deadline := now.Add(readIdle)
	if avg := f.start.Add(readIdle + time.Duration(f.n+int64(len(p)))*time.Second/time.Duration(f.rate)); avg.Before(deadline) {
		deadline = avg
	}
	f.rc.SetReadDeadline(deadline)
	k, err := f.r.Read(p)
	f.n += int64(k)
	return k, err
}

func clearDeadline(w http.ResponseWriter) {
	http.NewResponseController(w).SetReadDeadline(time.Time{})
}

// bodyFailed answers a request whose body did not arrive whole
// (PROTOCOL.md, section 9.2). A body that came below the floors or past
// its deadline is answered 408 slow-upload: nothing was wrong with it,
// and the client sends the same bytes again, which costs nothing if they
// were stored after all. A client that went away gets no answer, since
// none would reach it: the connection is dropped, so that no other answer
// goes out in place of one. A body that arrived but is malformed is
// answered 400 by its reader, never here.
func bodyFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		writeErr(w, http.StatusRequestTimeout, dearpost.ErrCodeSlowUpload, "the body came too slowly: send it again")
		return
	}
	panic(http.ErrAbortHandler)
}

// readFault passes reads through and keeps the first error of the
// connection, so that a body cut short is told apart from one that is
// malformed.
type readFault struct {
	r   io.Reader
	err error
}

func (f *readFault) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if err != nil && err != io.EOF && f.err == nil {
		f.err = err
	}
	return n, err
}

// readCharged reads a body of exactly n bytes, taking memory from b as the
// buffer grows with the bytes that arrive, within the caps.
func (o *Office) readCharged(w http.ResponseWriter, r *http.Request, n, rate int64, b *budget, caps ...capKey) ([]byte, bool) {
	defer clearDeadline(w)
	fr := newFlowReader(w, http.MaxBytesReader(w, r.Body, n), rate)
	var data []byte
	var held *memHold
	for int64(len(data)) < n {
		if len(data) == cap(data) {
			// Grow by doubling, charging the new capacity before reading
			// into it; the old buffer is garbage the soft memory limit
			// covers.
			newCap := min(n, max(2*int64(cap(data)), 4<<10))
			more := newCap - int64(cap(data))
			if !takeAll(more, caps...) {
				o.metrics.refusedNetwork.Add(1)
				if b == o.unauthMem {
					o.metrics.hitLimit("open-bodies")
				}
				retryAfter(w, busyRetry)
				writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
				return nil, false
			}
			memOf(r).hold(func() { giveAll(more, caps...) })
			if held == nil {
				h, err := b.hold(r.Context(), more, memWait)
				if err != nil {
					o.refuseBusy(w)
					return nil, false
				}
				held = h
				memOf(r).hold(h.release)
			} else if err := held.grow(r.Context(), more, memWait); err != nil {
				o.refuseBusy(w)
				return nil, false
			}
			grown := make([]byte, len(data), newCap)
			copy(grown, data)
			data = grown
		}
		fr.rate = rate
		if b == o.unauthMem && b.inUse() > b.total/2 {
			fr.rate = max(rate, pressedRate)
		}
		k, err := fr.Read(data[len(data):cap(data)])
		data = data[:len(data)+k]
		if err != nil && !(err == io.EOF && int64(len(data)) == n) {
			bodyFailed(w, err)
			return nil, false
		}
	}
	if data == nil {
		data = []byte{}
	}
	return data, true
}

// refuseBusy answers a request that found no memory.
func (o *Office) refuseBusy(w http.ResponseWriter) {
	o.metrics.refusedMemory.Add(1)
	o.writeFull(w, busyRetry)
}

// busyRetry is the Retry-After for a request refused because the memory
// budget is exhausted.
const busyRetry = 10 * time.Second

// readOpen reads a small body that is not authenticated (yet) into the
// unauthenticated pool, within the caps of the client's network.
func (o *Office) readOpen(w http.ResponseWriter, r *http.Request, rate int64) ([]byte, bool) {
	n, ok := bodySize(w, r, maxSmallBody)
	if !ok {
		return nil, false
	}
	return o.readCharged(w, r, n, rate, o.unauthMem, o.openCaps(r, n)...)
}

// readSigned reads the small body of a request authenticated from its
// headers into budget b, within the cap of its sender there, and checks
// it against the signed hash.
func (o *Office) readSigned(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth, b *budget, sender string, limit, rate int64) ([]byte, bool) {
	return o.readSignedWithin(w, r, p, b, limit, rate, capKey{&b.small, sender, smallCap(b)})
}

// readSignedWithin is readSigned within the given caps.
func (o *Office) readSignedWithin(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth, b *budget, limit, rate int64, caps ...capKey) ([]byte, bool) {
	n, ok := bodySize(w, r, limit)
	if !ok {
		return nil, false
	}
	body, ok := o.readCharged(w, r, n, rate, b, caps...)
	if !ok {
		return nil, false
	}
	if p.Body(body) != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return nil, false
	}
	return body, true
}

// readBody reads the body of a request that carries no signature, such
// as a registration.
func (o *Office) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	return o.readOpen(w, r, minDeviceRate)
}

// deviceHead authenticates a request signed by a device from its headers
// alone. Without the body hash it can only find the signing device: the
// signature is checked once the (small) body is read (readDevice).
func (o *Office) deviceHead(w http.ResponseWriter, r *http.Request) (*dearpost.ParsedRequestAuth, *deviceAuth, bool) {
	p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderDevice, o.cfg.Now())
	if err != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return nil, nil, false
	}
	if p.BodyHashed() {
		a := o.deviceFromHead(w, r, p)
		if a == nil || !o.deviceAllowed(w, r, a) {
			return nil, nil, false
		}
		return p, a, true
	}
	// The signature is checked with the body: until then the device is
	// not told whether its address is closed or it is on hold.
	a, err := o.signingDevice(r.Context(), p, nil)
	if err != nil {
		o.authFailed(w, err)
		return nil, nil, false
	}
	return p, a, true
}

// readDevice authenticates a request signed by a device and reads its
// small body of at most limit bytes (PROTOCOL.md 9.2) into budget b: the
// senders' for a letter, the pickups' for anything else a device does.
func (o *Office) readDevice(w http.ResponseWriter, r *http.Request, b *budget, limit int64) (*deviceAuth, []byte, bool) {
	p, a, ok := o.deviceHead(w, r)
	if !ok {
		return nil, nil, false
	}
	return o.readDeviceBody(w, r, p, a, b, limit)
}

// readDeviceBody reads the body of a request whose headers deviceHead
// accepted.
func (o *Office) readDeviceBody(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth, a *deviceAuth, b *budget, limit int64) (*deviceAuth, []byte, bool) {
	if p.BodyHashed() {
		body, ok := o.readSigned(w, r, p, b, a.person, limit, minDeviceRate)
		return a, body, ok
	}
	body, ok := o.readOpen(w, r, minDeviceRate)
	if !ok {
		return nil, nil, false
	}
	if int64(len(body)) > limit {
		writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeTooLarge, "body too large")
		return nil, nil, false
	}
	if err := p.Body(body); err != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return nil, nil, false
	}
	if a = o.verifyDeviceOrFail(w, r, p, nil); a == nil || !o.deviceAllowed(w, r, a) {
		return nil, nil, false
	}
	return a, body, true
}

// officeHead authenticates a request signed by another post office from
// its headers alone, and applies the rate limit of its domain. Without the
// body hash it only checks the signer's domain: the signature is checked
// once the (small) body is read.
func (o *Office) officeHead(w http.ResponseWriter, r *http.Request) (*dearpost.ParsedRequestAuth, string, bool) {
	now := o.cfg.Now()
	p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderOffice, now)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return nil, "", false
	}
	var domain string
	if p.BodyHashed() {
		var ok bool
		if domain, ok = o.officeFromHead(w, r, p); !ok {
			return nil, "", false
		}
	} else if domain, err = officeDomain(p); err != nil || o.isLocal(domain) {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return nil, "", false
	}
	// A domain that has not proved itself yet pays once it has
	// (readOfficeBody): anyone can name it.
	if p.BodyHashed() && !o.countOffice(w, domain) {
		return nil, "", false
	}
	return p, domain, true
}

// countOffice counts a request of another post office that proved itself
// against the rate of its domain, and answers it when that is spent.
func (o *Office) countOffice(w http.ResponseWriter, domain string) bool {
	ok, wait := o.fedLimit.allow(domain, o.cfg.Now())
	if !ok {
		o.metrics.hitLimit("office-rate")
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "")
	}
	return ok
}

// readOffice authenticates a request signed by another post office and
// reads its small body (PROTOCOL.md 10.1). It returns the sending domain.
func (o *Office) readOffice(w http.ResponseWriter, r *http.Request, limit int64) (string, []byte, bool) {
	p, _, ok := o.officeHead(w, r)
	if !ok {
		return "", nil, false
	}
	return o.readOfficeBody(w, r, p, limit)
}

// readOfficeBody reads the small body of a request whose headers
// officeHead accepted, and returns the verified sending domain.
func (o *Office) readOfficeBody(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth, limit int64) (string, []byte, bool) {
	if p.BodyHashed() {
		domain, _ := officeDomain(p) // verified by officeHead
		caps := domCaps(&o.sendMem.small, "office:", domOf(domain), max(0, r.ContentLength), smallCap(o.sendMem))
		body, ok := o.readSignedWithin(w, r, p, o.sendMem, limit, minOfficeRate, caps...)
		return domain, body, ok
	}
	body, ok := o.readOpen(w, r, minOfficeRate)
	if !ok {
		return "", nil, false
	}
	if int64(len(body)) > limit {
		writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeTooLarge, "body too large")
		return "", nil, false
	}
	if p.Body(body) != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return "", nil, false
	}
	domain, ok := o.verifyOfficeOrFail(w, r, p)
	if !ok || !o.countOffice(w, domain) {
		return "", nil, false
	}
	return domain, body, true
}

func (o *Office) authFailed(w http.ResponseWriter, err error) {
	var tooMany *errNewDomains
	var later *errLater
	switch {
	case errors.Is(err, errUnauthorized):
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
	case errors.As(err, &later):
		o.metrics.hitLimit(later.name)
		o.tooMany(w, dearpost.ErrCodeRateLimited, later.wait, "too many requests; try again later")
	case errors.Is(err, store.ErrPinsBusy):
		// Many post offices seen for the first time at once: their keys
		// are pinned in a moment.
		o.refuseBusy(w)
	case errors.Is(err, errLookupsBusy):
		o.metrics.hitLimit("descriptor-lookups")
		o.writeFull(w, busyRetry)
	case errors.As(err, &tooMany):
		o.metrics.hitLimit("new-domains")
		o.writeFull(w, tooMany.wait)
	case errors.Is(err, errKeyWaits):
		retryAfter(w, keyWaitRetry)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "the domain has a new domain key, which does not count here yet")
	default:
		o.internal(w, err)
	}
}

func (o *Office) verifyDeviceOrFail(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth, pending *dearpost.AddressRecord) *deviceAuth {
	a, err := o.verifyDevice(r.Context(), p, pending)
	if err != nil {
		o.authFailed(w, err)
		return nil
	}
	return a
}

// deviceFromHead authenticates a device's request that names the hash of
// its body, from its headers: guardConn did it already, unless the check
// failed there.
func (o *Office) deviceFromHead(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth) *deviceAuth {
	if ha := headAuthOf(r); ha != nil && ha.device != nil {
		return ha.device
	}
	return o.verifyDeviceOrFail(w, r, p, nil)
}

// officeFromHead is deviceFromHead for another post office.
func (o *Office) officeFromHead(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth) (string, bool) {
	if ha := headAuthOf(r); ha != nil && ha.device == nil {
		return ha.domain, true
	}
	return o.verifyOfficeOrFail(w, r, p)
}

func (o *Office) verifyOfficeOrFail(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth) (string, bool) {
	domain, err := o.verifyOffice(r.Context(), p, o.strangerOf(r))
	// The check may have fetched the descriptor of the sender's post
	// office, which it serves when it likes: the step counts from here.
	anchor(r)
	if err != nil {
		o.authFailed(w, err)
		return "", false
	}
	return domain, true
}

// withRequestMem releases, after the handler returns, what the intake
// took for the request.
func (o *Office) withRequestMem(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := &requestMem{}
		defer m.releaseAll()
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestMemKey{}, m)))
	})
}
