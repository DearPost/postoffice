package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Discovery errors (PROTOCOL.md, section 5.2).
var (
	ErrNoOffice   = errors.New("no post office for this domain")
	ErrOfficeDown = errors.New("post office does not answer")
)

// Resolver finds and caches office descriptors of other domains.
type Resolver struct {
	Client    *http.Client
	Overrides map[string]string // domain -> base URL, for tests and private networks
	CacheFor  time.Duration
	Now       func() time.Time
	// MaxEntries bounds the cache; 0 means 10000. Requests naming many
	// domains cannot grow memory beyond it.
	MaxEntries int

	mu    sync.Mutex
	cache map[string]cachedDescriptor
}

type cachedDescriptor struct {
	d       dearpost.OfficeDescriptor
	fetched time.Time
}

// Descriptor returns the verified office descriptor of a domain.
func (r *Resolver) Descriptor(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error) {
	now := r.Now()
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]cachedDescriptor{}
	}
	if c, ok := r.cache[domain]; ok && now.Sub(c.fetched) < r.CacheFor && c.d.ValidUntil > uint64(now.Unix()) {
		r.mu.Unlock()
		return c.d, nil
	}
	r.mu.Unlock()

	u, err := r.descriptorURL(ctx, domain)
	if err != nil {
		return dearpost.OfficeDescriptor{}, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Accept", dearpost.ContentType)
	resp, err := r.Client.Do(req)
	if err != nil {
		return dearpost.OfficeDescriptor{}, classifyNetError(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return dearpost.OfficeDescriptor{}, ErrNoOffice
	case resp.StatusCode >= 500:
		return dearpost.OfficeDescriptor{}, ErrOfficeDown
	case resp.StatusCode != http.StatusOK:
		return dearpost.OfficeDescriptor{}, ErrNoOffice
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), dearpost.ContentType) {
		// A web page, not a post office.
		return dearpost.OfficeDescriptor{}, ErrNoOffice
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDescriptor))
	if err != nil {
		return dearpost.OfficeDescriptor{}, ErrOfficeDown
	}
	var d dearpost.OfficeDescriptor
	if err := dearpost.Unmarshal(body, &d); err != nil {
		return dearpost.OfficeDescriptor{}, fmt.Errorf("descriptor of %s: %w", domain, err)
	}
	if d.Domain != domain {
		return dearpost.OfficeDescriptor{}, fmt.Errorf("descriptor of %s names %s", domain, d.Domain)
	}
	if err := d.Verify(now); err != nil {
		return dearpost.OfficeDescriptor{}, err
	}
	if base, ok := r.Overrides[domain]; ok {
		d.API = base // tests run without TLS on loopback
	}
	r.mu.Lock()
	r.store(domain, cachedDescriptor{d: d, fetched: now}, now)
	r.mu.Unlock()
	return d, nil
}

// store caches a descriptor; r.mu is held. When the cache is full, stale
// entries go first, then arbitrary ones.
func (r *Resolver) store(domain string, c cachedDescriptor, now time.Time) {
	limit := r.MaxEntries
	if limit <= 0 {
		limit = 10000
	}
	if _, ok := r.cache[domain]; !ok && len(r.cache) >= limit {
		for k, v := range r.cache {
			if now.Sub(v.fetched) >= r.CacheFor || v.d.ValidUntil <= uint64(now.Unix()) {
				delete(r.cache, k)
			}
		}
		for k := range r.cache {
			if len(r.cache) < limit {
				break
			}
			delete(r.cache, k)
		}
	}
	r.cache[domain] = c
}

// Forget drops a cached descriptor, for example after a signature failure.
func (r *Resolver) Forget(domain string) {
	r.mu.Lock()
	delete(r.cache, domain)
	r.mu.Unlock()
}

func (r *Resolver) descriptorURL(ctx context.Context, domain string) (string, error) {
	q := "/.well-known/dearpost?domain=" + url.QueryEscape(domain)
	if base, ok := r.Overrides[domain]; ok {
		return strings.TrimRight(base, "/") + q, nil
	}
	_, srvs, err := net.DefaultResolver.LookupSRV(ctx, "dearpost", "tcp", domain)
	if err == nil && len(srvs) > 0 && srvs[0].Target != "." {
		host := strings.TrimSuffix(srvs[0].Target, ".")
		return "https://" + net.JoinHostPort(host, strconv.Itoa(int(srvs[0].Port))) + q, nil
	}
	var dnsErr *net.DNSError
	if err != nil && errors.As(err, &dnsErr) && dnsErr.IsTimeout {
		return "", ErrOfficeDown
	}
	return "https://" + domain + q, nil
}

func classifyNetError(err error) error {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return ErrNoOffice
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && strings.Contains(opErr.Err.Error(), "connection refused") {
		return ErrNoOffice
	}
	return ErrOfficeDown
}

// ----- calls to other post offices -----

// Calls to other post offices are bounded (PROTOCOL.md, section 13.3): in
// flight per registrable domain and in all, and by the size of the answer,
// whose bytes take memory from the budget as they arrive. A post office
// that answers slowly or at length holds up only its own calls.

const (
	outPerDomain = 16  // calls in flight to one registrable domain
	outGlobal    = 256 // calls in flight to all post offices
	// maxLookupAnswer bounds an address record or prekey bundle.
	maxLookupAnswer = 1 << 20
	// maxErrorAnswer bounds the answer to a delivery or a return, which
	// is empty or an error.
	maxErrorAnswer = 64 << 10
	// maxDescriptor bounds an office descriptor.
	maxDescriptor = 64 << 10
)

// Variables for tests: how long a call waits for a slot, and the bound of
// a call with a small body.
var (
	outWait    = 5 * time.Second
	fedTimeout = 30 * time.Second
)

// Outbound call failures.
var (
	errOutBusy     = errors.New("too many calls to other post offices in flight")
	errAnswerLarge = errors.New("answer of another post office too large")
)

// outGate bounds calls in flight.
type outGate struct {
	global    chan struct{}
	perDomain int
	mu        sync.Mutex
	per       map[string]*domainSlots
}

type domainSlots struct {
	slots chan struct{}
	users int // callers holding or waiting; the entry goes with the last
}

func newOutGate(global, perDomain int) *outGate {
	return &outGate{global: make(chan struct{}, global), per: map[string]*domainSlots{}, perDomain: perDomain}
}

// enter takes a slot for a call to domain, waiting at most outWait.
func (g *outGate) enter(ctx context.Context, domain string) (func(), error) {
	key := registrable(domain)
	g.mu.Lock()
	d := g.per[key]
	if d == nil {
		d = &domainSlots{slots: make(chan struct{}, g.perDomain)}
		g.per[key] = d
	}
	d.users++
	g.mu.Unlock()
	leave := func() {
		g.mu.Lock()
		if d.users--; d.users == 0 {
			delete(g.per, key)
		}
		g.mu.Unlock()
	}
	t := time.NewTimer(outWait)
	defer t.Stop()
	select {
	case d.slots <- struct{}{}:
	case <-t.C:
		leave()
		return nil, errOutBusy
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
	select {
	case g.global <- struct{}{}:
	case <-t.C:
		<-d.slots
		leave()
		return nil, errOutBusy
	case <-ctx.Done():
		<-d.slots
		leave()
		return nil, ctx.Err()
	}
	return func() {
		<-g.global
		<-d.slots
		leave()
	}, nil
}

// fedClient makes signed requests to other post offices.
type fedClient struct {
	resolver *Resolver
	client   *http.Client // no overall timeout: calls carry their deadlines
	key      *dearpost.SigningKey
	now      func() time.Time
	gate     *outGate
	mem      *budget
}

// outbound is a call to another post office.
type outbound struct {
	method, path string
	signer       string    // one of our domains (for deliveries, the sender's)
	small        []byte    // a small body, or nil
	body         io.Reader // a streamed body of size bytes with SHA-256 sum
	size         int64
	sum          []byte
	limit        int64 // the most answer bytes read
}

// answer is the answer of another post office. Its data holds memory of
// the budget until release.
type answer struct {
	status     int
	retryAfter time.Duration
	data       []byte
	release    func()
}

// call sends a signed request to the post office of domain and reads its
// answer.
func (f *fedClient) call(ctx context.Context, domain string, out outbound) (answer, error) {
	leave, err := f.gate.enter(ctx, domain)
	if err != nil {
		return answer{}, err
	}
	defer leave()
	held, err := f.mem.hold(ctx, maxDescriptor, outWait)
	if err != nil {
		return answer{}, errOutBusy
	}
	d, err := f.resolver.Descriptor(ctx, domain)
	held.release()
	if err != nil {
		return answer{}, err
	}
	u := strings.TrimRight(d.API, "/") + out.path
	var body io.Reader
	size := int64(len(out.small))
	if out.body != nil {
		body, size = out.body, out.size
	} else if out.small != nil {
		body = bytes.NewReader(out.small)
	}
	req, err := http.NewRequestWithContext(ctx, out.method, u, body)
	if err != nil {
		return answer{}, err
	}
	req.ContentLength = size
	if size == 0 {
		req.Body = http.NoBody
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	if out.body != nil {
		err = dearpost.SignRequestSum(req, out.sum, dearpost.HeaderOffice, out.signer, f.key, f.now())
	} else {
		err = dearpost.SignRequest(req, out.small, dearpost.HeaderOffice, out.signer, f.key, f.now())
	}
	if err != nil {
		return answer{}, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return answer{}, ErrOfficeDown
	}
	defer resp.Body.Close()
	data, release, err := f.readAnswer(ctx, resp, out.limit)
	if err != nil {
		return answer{}, err
	}
	a := answer{status: resp.StatusCode, data: data, release: release}
	if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
		a.retryAfter = time.Duration(min(secs, maxPassedRetry)) * time.Second
	}
	return a, nil
}

// maxPassedRetry bounds, in seconds, a Retry-After of another post office
// that is passed on: a little over the longest wait a share gives (its
// letters' 7 days, to the full hour, and the spread).
const maxPassedRetry = 8 * 24 * 3600

// readAnswer reads at most limit bytes of an answer, taking memory from
// the budget as the bytes arrive.
func (f *fedClient) readAnswer(ctx context.Context, resp *http.Response, limit int64) ([]byte, func(), error) {
	if resp.ContentLength > limit {
		return nil, nil, errAnswerLarge
	}
	var data []byte
	var held *memHold
	fail := func(err error) ([]byte, func(), error) {
		if held != nil {
			held.release()
		}
		return nil, nil, err
	}
	for {
		if len(data) == cap(data) {
			if int64(len(data)) > limit {
				return fail(errAnswerLarge)
			}
			newCap := min(limit+1, max(2*int64(cap(data)), 4<<10))
			more := newCap - int64(cap(data))
			if held == nil {
				h, err := f.mem.hold(ctx, more, outWait)
				if err != nil {
					return fail(errOutBusy)
				}
				held = h
			} else if err := held.grow(ctx, more, outWait); err != nil {
				return fail(errOutBusy)
			}
			grown := make([]byte, len(data), newCap)
			copy(grown, data)
			data = grown
		}
		n, err := resp.Body.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return fail(ErrOfficeDown)
		}
	}
	if int64(len(data)) > limit {
		return fail(errAnswerLarge)
	}
	release := func() {}
	if held != nil {
		release = held.release
	}
	return data, release, nil
}
