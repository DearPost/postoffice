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

	"github.com/DearPost/postoffice/internal/outgoing"
	"github.com/DearPost/protocol/go/dearpost"
)

// Discovery errors (PROTOCOL.md, section 5.2).
var (
	ErrNoOffice   = errors.New("no post office for this domain")
	ErrOfficeDown = errors.New("post office does not answer")
)

// errNoOfficeSaid is ErrNoOffice as the domain itself says it through
// the DNS (PROTOCOL.md, sections 5.1 and 10.1): its SRV record has the
// target ".", or it has no SRV record and either its name does not
// resolve or https://<domain>/.well-known/dearpost answers 404 or 410. It
// ends the descriptor held at once; any other failure only counts as a
// failed fetch.
var errNoOfficeSaid = fmt.Errorf("%w: the domain says it has none", ErrNoOffice)

// Resolver finds and caches office descriptors of other domains.
type Resolver struct {
	Client *http.Client
	// DNS looks up the SRV records of post offices; nil means
	// net.DefaultResolver. Client resolves the hosts it connects to.
	DNS       *net.Resolver
	Overrides map[string]string // domain -> base URL, for tests and private networks
	CacheFor  time.Duration
	Now       func() time.Time
	// MaxEntries bounds the descriptors held; 0 means maxDescriptors.
	// Requests naming many domains cannot grow memory beyond it.
	MaxEntries int

	mu      sync.Mutex
	cache   map[string]cachedDescriptor
	flights map[string]*descriptorFlight
	// strange is how many of the flights a stranger's request started.
	strange int
	// failed holds, for domains without a descriptor held, when a fetch
	// last failed and how, so that it is not tried again within
	// refreshAfter. It holds at most maxFailed domains.
	failed map[string]failedFetch
}

// failedFetch is a failed fetch of a domain without a descriptor held.
type failedFetch struct {
	at time.Time
	// noOffice is the failure when the domain has no post office; any
	// other failure is ErrOfficeDown until the next fetch.
	noOffice error
}

// err is what callers get for the domain until the next fetch: one that
// comes soon after a fetch found no post office gets the same answer, as
// a domain with an office that cannot be reached for a moment does.
func (f failedFetch) err() error {
	if f.noOffice != nil {
		return f.noOffice
	}
	return ErrOfficeDown
}

// Bounds of the resolver's memory and work. Any post office can make the
// office look up domains of its choosing, so each is bounded:
//   - maxDescriptors: descriptors held, unless MaxEntries says otherwise.
//     When it is full, descriptors past CacheFor or their validity go
//     first, then any other: a domain dropped is only fetched again when
//     needed. The domains under one registrable domain hold at most
//     maxPerOwner of them, so whoever makes up names under a domain of
//     theirs drops their own descriptors and nobody else's.
//   - maxFailed: domains without a descriptor held whose failed fetch is
//     remembered, to fetch them at most once per refreshAfter. When it is
//     full of recent failures, a new one is not remembered.
//   - maxFlights: fetches under way at once for the office's own calls,
//     each at most fetchTimeout long. Beyond it a domain that needs a
//     fetch is answered with the descriptor held, if it still serves, or
//     as down, and fetched later. Fetches for requests of strangers have
//     places of their own (strangers.go).
const (
	maxDescriptors = 4096
	maxPerOwner    = 64
	maxFailed      = 4096
	maxFlights     = 256
)

// descriptorGrace is how long after its last successful fetch a
// descriptor held serves while fetches of it fail (PROTOCOL.md, section
// 10.1). Whoever can make fetches fail for a while, by forged requests at
// the right moment or by cutting the office off, must not take it away
// sooner; and a domain key that leaked must not stay trusted for longer
// once the domain's office is down or gone.
const descriptorGrace = 24 * time.Hour

// staleWait is how long a caller that the descriptor held would serve
// waits for a fetch of it under way: a fetch that ends sooner, with a new
// descriptor or with the domain saying it has no office, decides; a slower
// one does not hold the caller up.
const staleWait = 2 * time.Second

type cachedDescriptor struct {
	d        dearpost.OfficeDescriptor
	owner    string    // the registrable domain, for its share of the descriptors held
	endpoint string    // host:port where discovery found it
	fetched  time.Time // when d was fetched
	tried    time.Time // when a fetch was last tried, whatever came of it
}

// descriptorFlight is a fetch in progress, which every caller that needs
// the same domain meanwhile waits for.
type descriptorFlight struct {
	done    chan struct{}
	strange bool   // a stranger's request started it
	end     func() // gives its place back
	d       dearpost.OfficeDescriptor
	err     error
}

// refreshAfter is how long after a fetch of a domain's descriptor, whatever
// came of it, the next one may start: anyone can send requests whose
// signature fails, or reach the office while a domain's descriptor cannot
// be had, and the office must not fetch the descriptor for each.
const refreshAfter = time.Minute

// fetchTimeout bounds a descriptor fetch, which runs on for the callers
// that wait for it even if the one that started it gives up.
const fetchTimeout = 30 * time.Second

// Descriptor returns the verified office descriptor of a domain, from the
// cache while it is younger than CacheFor. Once it is older, the
// descriptor is fetched again, at most once per refreshAfter and one fetch
// at a time. While fetches fail, the descriptor held serves for
// descriptorGrace after its last successful fetch, and within its own
// validity; it is dropped at once when the domain says it has no office,
// and replaced when a new one verifies.
func (r *Resolver) Descriptor(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error) {
	return r.descriptor(ctx, domain, nil)
}

// descriptor is Descriptor for the request of a stranger, whose fetches
// are bounded apart from the office's own; nil is the office itself.
func (r *Resolver) descriptor(ctx context.Context, domain string, who *stranger) (dearpost.OfficeDescriptor, error) {
	d, _, err := r.get(ctx, domain, false, who)
	return d, err
}

// cached returns what discovery found for a domain, if it is still fresh,
// without asking anyone.
func (r *Resolver) cached(domain string) (cachedDescriptor, bool) {
	now := r.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cache[domain]
	if !ok || !within(now, c.fetched, r.CacheFor) || c.d.ValidUntil <= uint64(now.Unix()) {
		return cachedDescriptor{}, false
	}
	return c, true
}

// discover returns the verified office descriptor of a domain and the
// host and port where it was found (section 5.1), as Descriptor finds it.
// A descriptor that serves while its fetch fails for a moment comes with
// the endpoint it was found at.
func (r *Resolver) discover(ctx context.Context, domain string) (cachedDescriptor, error) {
	d, _, err := r.get(ctx, domain, false, nil)
	if err != nil {
		return cachedDescriptor{}, err
	}
	r.mu.Lock()
	c, ok := r.cache[domain]
	r.mu.Unlock()
	if !ok || !c.d.DomainKey.Equal(d.DomainKey) {
		c = cachedDescriptor{d: d}
	}
	return c, nil
}

// fetchedAt returns when the descriptor d of a domain was fetched, or now
// if another one is held by now.
func (r *Resolver) fetchedAt(domain string, d dearpost.OfficeDescriptor) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.cache[domain]; ok && c.d.DomainKey.Equal(d.DomainKey) {
		return c.fetched
	}
	return r.Now()
}

// Refresh returns the descriptor of a domain fetched again, for a signature
// that failed under the cached one's key, as the key may have changed. If
// a fetch was tried less than refreshAfter ago, the descriptor held is
// returned as it is, with refreshed false; so is it, with the error, when
// the fetch fails and the descriptor held still serves. A fetch that fails
// for a moment never drops it.
func (r *Resolver) Refresh(ctx context.Context, domain string) (d dearpost.OfficeDescriptor, refreshed bool, err error) {
	return r.get(ctx, domain, true, nil)
}

// get returns the descriptor of a domain: the cached one while it is
// younger than CacheFor, unless force, else one fetched now if no fetch
// was tried in the last refreshAfter, joining a fetch already under way.
// A caller the descriptor held would serve waits for the fetch at most
// staleWait, unless force. fetched tells whether the descriptor returned
// is one fetched now. A fetch for a stranger that finds no place is
// errLookupsBusy, unless the descriptor held serves without it.
func (r *Resolver) get(ctx context.Context, domain string, force bool, who *stranger) (d dearpost.OfficeDescriptor, fetched bool, err error) {
	now := r.Now()
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]cachedDescriptor{}
		r.flights = map[string]*descriptorFlight{}
		r.failed = map[string]failedFetch{}
	}
	c, held := r.cache[domain]
	serves := held && c.serves(now)
	if serves && !force && within(now, c.fetched, r.CacheFor) {
		r.mu.Unlock()
		return c.d, false, nil
	}
	f := r.flights[domain]
	if f == nil {
		failed, recent := r.failed[domain]
		recent = recent && !held && within(now, failed.at, refreshAfter)
		if recent || held && within(now, c.tried, refreshAfter) || who == nil && len(r.flights)-r.strange >= maxFlights {
			r.mu.Unlock()
			if serves {
				return c.d, false, nil
			}
			if recent {
				return dearpost.OfficeDescriptor{}, false, failed.err()
			}
			return dearpost.OfficeDescriptor{}, false, ErrOfficeDown
		}
		end, err := who.start(domain)
		if err != nil {
			r.mu.Unlock()
			if serves && !force {
				return c.d, false, nil
			}
			return dearpost.OfficeDescriptor{}, false, err
		}
		f = &descriptorFlight{done: make(chan struct{}), strange: who != nil, end: end}
		r.flights[domain] = f
		if f.strange {
			r.strange++
		}
		if held {
			c.tried = now
			r.cache[domain] = c
		}
		go r.fetchFor(ctx, domain, f, now)
	}
	r.mu.Unlock()
	var slow <-chan time.Time
	if serves && !force {
		t := time.NewTimer(staleWait)
		defer t.Stop()
		slow = t.C
	}
	select {
	case <-f.done:
	case <-slow:
		return c.d, false, nil // the fetch goes on for later callers
	case <-ctx.Done():
		return dearpost.OfficeDescriptor{}, false, ctx.Err()
	}
	if f.err == nil {
		return f.d, true, nil
	}
	// The fetch failed: the descriptor held serves on unless it ended it.
	r.mu.Lock()
	c, held = r.cache[domain]
	serves = held && c.serves(r.Now())
	r.mu.Unlock()
	switch {
	case serves && !force:
		return c.d, false, nil // the office cannot be reached for a moment
	case serves:
		return c.d, false, f.err
	}
	return dearpost.OfficeDescriptor{}, false, f.err
}

// serves reports whether a descriptor held still serves at now: within
// its own validity, and fetched less than descriptorGrace ago.
func (c cachedDescriptor) serves(now time.Time) bool {
	return c.d.ValidUntil > uint64(now.Unix()) && within(now, c.fetched, descriptorGrace)
}

// within reports whether t is at most d before now, and not after it.
func within(now, t time.Time, d time.Duration) bool {
	age := now.Sub(t)
	return age >= 0 && age < d
}

// fetchFor fetches the descriptor of a domain for a flight and stores
// what came of it. A new descriptor replaces the one held, so a key it
// does not carry is refused from then on. The domain saying it has no
// office drops the one held. Any other failure keeps it, to serve for
// descriptorGrace after its last successful fetch (serves): the domain's
// key signed it, and whoever can make one fetch fail must not take it
// away.
func (r *Resolver) fetchFor(ctx context.Context, domain string, f *descriptorFlight, now time.Time) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
	defer cancel()
	d, endpoint, err := r.fetch(ctx, domain, now)
	r.mu.Lock()
	switch c, held := r.cache[domain]; {
	case err == nil:
		owner := registrable(domain)
		if !held {
			r.makeRoom(owner, now)
		}
		r.cache[domain] = cachedDescriptor{d: d, owner: owner, endpoint: endpoint, fetched: now, tried: now}
		delete(r.failed, domain)
	case held && !errors.Is(err, errNoOfficeSaid):
		c.tried = now
		r.cache[domain] = c
	default:
		delete(r.cache, domain)
		r.noteFailed(domain, now, err)
	}
	delete(r.flights, domain)
	if f.strange {
		r.strange--
	}
	f.end()
	f.d, f.err = d, err
	close(f.done)
	r.mu.Unlock()
}

// makeRoom drops descriptors until one more of owner fits: the one of
// owner's fetched longest ago, if owner holds maxPerOwner, and within
// maxDescriptors first those past CacheFor or their validity, then any
// other. The caller holds r.mu.
func (r *Resolver) makeRoom(owner string, now time.Time) {
	limit := r.MaxEntries
	if limit <= 0 {
		limit = maxDescriptors
	}
	own, oldest := 0, ""
	for k, c := range r.cache {
		if c.owner == owner {
			if own++; oldest == "" || c.fetched.Before(r.cache[oldest].fetched) {
				oldest = k
			}
		}
	}
	if own >= maxPerOwner {
		delete(r.cache, oldest)
	}
	if len(r.cache) < limit {
		return
	}
	for k, c := range r.cache {
		if c.d.ValidUntil <= uint64(now.Unix()) || !within(now, c.fetched, r.CacheFor) {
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

// noteFailed remembers a failed fetch of a domain without a descriptor
// held, making room among failures older than refreshAfter if it must.
// The caller holds r.mu.
func (r *Resolver) noteFailed(domain string, now time.Time, err error) {
	if _, ok := r.failed[domain]; !ok && len(r.failed) >= maxFailed {
		for k, f := range r.failed {
			if !within(now, f.at, refreshAfter) {
				delete(r.failed, k)
			}
		}
		if len(r.failed) >= maxFailed {
			return
		}
	}
	f := failedFetch{at: now}
	if errors.Is(err, ErrNoOffice) {
		f.noOffice = err
	}
	r.failed[domain] = f
}

// fetch fetches and verifies the descriptor of a domain. Its errors are
// those of PROTOCOL.md section 5.1. At the domain's own host, which the
// DNS sent the fetch to by saying there is no SRV record, a refused
// connection, an address that is not public, a redirect or another status
// than 404, 410 and 5xx, or a page of another type is ErrNoOffice: the host
// is not a post office, though it does not say so for the domain. At the
// target of an SRV record, which says the domain has a post office, any
// failure is ErrOfficeDown, and so is a descriptor that is not valid,
// wherever it is served.
func (r *Resolver) fetch(ctx context.Context, domain string, now time.Time) (dearpost.OfficeDescriptor, string, error) {
	u, own, err := r.descriptorURL(ctx, domain)
	if err != nil {
		return dearpost.OfficeDescriptor{}, "", err
	}
	endpoint, err := endpointOf(u)
	if err != nil {
		return dearpost.OfficeDescriptor{}, "", ErrNoOffice
	}
	notOffice := ErrOfficeDown
	if own {
		notOffice = ErrNoOffice
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Accept", dearpost.ContentType)
	resp, err := r.Client.Do(req)
	if err != nil {
		return dearpost.OfficeDescriptor{}, "", classifyNetError(err, own)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 500:
		return dearpost.OfficeDescriptor{}, "", ErrOfficeDown
	case own && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone):
		return dearpost.OfficeDescriptor{}, "", errNoOfficeSaid
	case resp.StatusCode != http.StatusOK:
		return dearpost.OfficeDescriptor{}, "", notOffice
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), dearpost.ContentType) {
		// A web page, not a post office.
		return dearpost.OfficeDescriptor{}, "", notOffice
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDescriptor))
	if err != nil {
		return dearpost.OfficeDescriptor{}, "", ErrOfficeDown
	}
	var d dearpost.OfficeDescriptor
	if err := dearpost.Unmarshal(body, &d); err != nil {
		return dearpost.OfficeDescriptor{}, "", fmt.Errorf("%w: descriptor of %s: %w", ErrOfficeDown, domain, err)
	}
	if d.Domain != domain {
		return dearpost.OfficeDescriptor{}, "", fmt.Errorf("%w: descriptor of %s names %s", ErrOfficeDown, domain, d.Domain)
	}
	if err := d.Verify(now); err != nil {
		return dearpost.OfficeDescriptor{}, "", fmt.Errorf("%w: descriptor of %s: %w", ErrOfficeDown, domain, err)
	}
	if base, ok := r.Overrides[domain]; ok {
		d.API = base // the operator says where it is, maybe without TLS
	} else if d.PlainAPI() {
		return dearpost.OfficeDescriptor{}, "", fmt.Errorf("%w: descriptor of %s: its API is not served over HTTPS", ErrOfficeDown, domain)
	}
	return d, endpoint, nil
}

// Forget drops a cached descriptor, and any failed fetch remembered.
func (r *Resolver) Forget(domain string) {
	r.mu.Lock()
	delete(r.cache, domain)
	delete(r.failed, domain)
	r.mu.Unlock()
}

// descriptorURL returns the URL of a domain's descriptor (PROTOCOL.md,
// section 5.1), and whether it is at the domain's own host: one the DNS
// sent the fetch to by saying the domain has no SRV record, or an
// override. Only there can an answer say for the domain that it has no
// post office. A failed SRV lookup that is not such an answer (SERVFAIL,
// a refusal, a timeout) is ErrOfficeDown: the domain's own host, which may
// be an ordinary web site, is not asked in its place.
func (r *Resolver) descriptorURL(ctx context.Context, domain string) (u string, own bool, err error) {
	q := "/.well-known/dearpost?domain=" + url.QueryEscape(domain)
	if base, ok := r.Overrides[domain]; ok {
		return strings.TrimRight(base, "/") + q, true, nil
	}
	dns := r.DNS
	if dns == nil {
		dns = net.DefaultResolver
	}
	// The name is rooted, so that no search domain of the host is tried:
	// an answer for another name would hide the domain's own.
	_, srvs, err := dns.LookupSRV(ctx, "dearpost", "tcp", domain+".")
	var dnsErr *net.DNSError
	switch {
	case len(srvs) > 0 && srvs[0].Target == ".":
		// "The service is decidedly not available at this domain" (RFC 2782).
		return "", false, errNoOfficeSaid
	case len(srvs) > 0:
		host := strings.TrimSuffix(srvs[0].Target, ".")
		return "https://" + net.JoinHostPort(host, strconv.Itoa(int(srvs[0].Port))) + q, false, nil
	case err == nil || errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return "https://" + domain + q, true, nil
	default:
		return "", false, ErrOfficeDown
	}
}

// endpointOf returns the host and port of a URL, in lower case, with the
// port of its scheme when it names none.
func endpointOf(u string) (string, error) {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return "", fmt.Errorf("no host in %q", u)
	}
	host, port := strings.ToLower(p.Hostname()), p.Port()
	if port == "" {
		port = "443"
		if p.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port), nil
}

// classifyNetError returns the discovery error for a failed connection to
// the host of a descriptor, own telling whether it is the domain's own
// host (descriptorURL).
func classifyNetError(err error, own bool) error {
	if !own {
		return ErrOfficeDown
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return errNoOfficeSaid
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && strings.Contains(opErr.Err.Error(), "connection refused") {
		return ErrNoOffice
	}
	// A domain parked at a loopback or private address: this office would
	// find nobody there, and post offices are on public addresses.
	if errors.Is(err, outgoing.ErrNotPublic) {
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
	// keyCounts refuses a post office whose domain key changed and does
	// not count yet (errKeyWaits): it is called again later.
	keyCounts func(ctx context.Context, domain string, d dearpost.OfficeDescriptor, fetched time.Time) error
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
	// lookup marks a lookup or prekey claim of a device, which goes out
	// also while the domain's new key does not count here yet: the device
	// judges the answer by a wait of its own, which runs at the same time
	// as ours (PROTOCOL.md, section 5.1): the lookup starts both, ours once
	// the descriptor held is older than CacheFor.
	lookup bool
	// public marks a GET that anyone may make, whose answer proves itself:
	// it goes out without a signature and whatever is known here of the
	// domain's key.
	public bool
}

// answer is the answer of another post office. Its data holds memory of
// the budget until release.
type answer struct {
	status     int
	retryAfter time.Duration
	data       []byte
	release    func()
}

// discover finds the post office of domain as call does: within a place
// at the gate of outgoing calls and the memory a descriptor takes.
func (f *fedClient) discover(ctx context.Context, domain string) (cachedDescriptor, error) {
	leave, err := f.gate.enter(ctx, domain)
	if err != nil {
		return cachedDescriptor{}, err
	}
	defer leave()
	held, err := f.mem.hold(ctx, maxDescriptor, outWait)
	if err != nil {
		return cachedDescriptor{}, errOutBusy
	}
	defer held.release()
	return f.resolver.discover(ctx, domain)
}

// errOwnTrouble means that a call failed here, at the database or the disk
// of this post office. The other one has no part in it, so a device must
// not count it against the recipient (PROTOCOL.md, section 9.2).
var errOwnTrouble = errors.New("this post office cannot make the call now")

// ownReader is the body of a call, read from this post office's disk. It
// remembers a read that failed, which the HTTP client reports as a failure
// of the call.
type ownReader struct {
	r   io.Reader
	mu  sync.Mutex
	err error
}

func (o *ownReader) Read(p []byte) (int, error) {
	n, err := o.r.Read(p)
	if err != nil && err != io.EOF {
		o.mu.Lock()
		o.err = err
		o.mu.Unlock()
	}
	return n, err
}

func (o *ownReader) failed() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.err
}

// call sends a request, signed unless it is public, to the post office of
// domain and reads its answer.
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
	if f.keyCounts != nil && !out.public {
		err := f.keyCounts(ctx, domain, d, f.resolver.fetchedAt(domain, d))
		switch {
		case errors.Is(err, errKeyWaits) && !out.lookup:
			return answer{}, ErrOfficeDown
		case err != nil && ctx.Err() != nil:
			return answer{}, ErrOfficeDown // its descriptor took all the time
		case err != nil && !errors.Is(err, errKeyWaits):
			return answer{}, fmt.Errorf("%w: %w", errOwnTrouble, err)
		}
	}
	u := strings.TrimRight(d.API, "/") + out.path
	var body io.Reader
	size := int64(len(out.small))
	var own ownReader
	if out.body != nil {
		own.r = out.body
		body, size = &own, out.size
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
	switch {
	case out.public:
	case out.body != nil:
		err = dearpost.SignRequestSum(req, out.sum, dearpost.HeaderOffice, out.signer, f.key, f.now())
	default:
		err = dearpost.SignRequest(req, out.small, dearpost.HeaderOffice, out.signer, f.key, f.now())
	}
	if err != nil {
		return answer{}, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		if e := own.failed(); e != nil && ctx.Err() == nil {
			return answer{}, fmt.Errorf("%w: %w", errOwnTrouble, e)
		}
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
