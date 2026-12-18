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
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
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

// fedClient makes signed requests to other post offices.
type fedClient struct {
	resolver *Resolver
	key      *dearpost.SigningKey
	now      func() time.Time
}

// do sends a signed request to the office of domain. signer is one of our
// domains (for deliveries, the sender's domain).
func (f *fedClient) do(ctx context.Context, domain, method, path, signer string, body []byte) (*http.Response, []byte, error) {
	d, err := f.resolver.Descriptor(ctx, domain)
	if err != nil {
		return nil, nil, err
	}
	u := strings.TrimRight(d.API, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderOffice, signer, f.key, f.now()); err != nil {
		return nil, nil, err
	}
	resp, err := f.resolver.Client.Do(req)
	if err != nil {
		return nil, nil, ErrOfficeDown
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, dearpost.MaxEnvelopeSize+1<<20))
	if err != nil {
		return nil, nil, ErrOfficeDown
	}
	return resp, data, nil
}
