package attest

import (
	"context"
	"crypto/rsa"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/outgoing"
)

// JWKS fetches and caches a JSON Web Key Set (RFC 7517) of RSA signing keys.
//
// Keys are cached for the max-age the server announces, clamped to
// [MinTTL, MaxTTL]. A token with an unknown key id triggers a refresh, but at
// most once per MinRefresh, so a flood of forged key ids cannot turn into a
// flood of requests to the provider. Concurrent callers share one request,
// and a caller that gives up waiting does not cancel it for the others. If
// the provider is unreachable, cached keys stay usable for MaxStale past
// their expiry, so a short outage does not stop registrations.
type JWKS struct {
	URL        string
	Client     *http.Client
	Now        func() time.Time
	MinRefresh time.Duration // default 1 minute
	MinTTL     time.Duration // default 5 minutes
	MaxTTL     time.Duration // default 24 hours
	MaxStale   time.Duration // default 24 hours

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	expires     time.Time
	lastAttempt time.Time
	lastErr     error         // error of the last refresh, nil after a success
	inflight    chan struct{} // closed when the running refresh ends
}

const (
	maxJWKSBody  = 256 << 10
	maxJWKSKeys  = 64
	fetchTimeout = 15 * time.Second
)

// fetchClient asks Apple and Google where no other client is set.
var fetchClient = outgoing.Client(fetchTimeout)

func (j *JWKS) defaults() {
	if j.Client == nil {
		j.Client = fetchClient
	}
	if j.Now == nil {
		j.Now = time.Now
	}
	if j.MinRefresh <= 0 {
		j.MinRefresh = time.Minute
	}
	if j.MinTTL <= 0 {
		j.MinTTL = 5 * time.Minute
	}
	if j.MaxTTL <= 0 {
		j.MaxTTL = 24 * time.Hour
	}
	if j.MaxStale <= 0 {
		j.MaxStale = 24 * time.Hour
	}
}

// Key returns the RSA key with the given key id. It answers ErrInvalid for
// a key id the provider does not publish and ErrUnavailable when the key set
// cannot be fetched.
func (j *JWKS) Key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	j.mu.Lock()
	j.defaults()
	if k, ok := j.keys[kid]; ok && j.Now().Before(j.expires) {
		j.mu.Unlock()
		return k, nil
	}
	if ch := j.inflight; ch != nil {
		// Another caller is fetching; wait for it.
		j.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, unavailable("waiting for signing keys", ctx.Err())
		}
		j.mu.Lock()
	} else if j.Now().Sub(j.lastAttempt) >= j.MinRefresh {
		j.lastAttempt = j.Now()
		ch := make(chan struct{})
		j.inflight = ch
		j.mu.Unlock()
		// Detached from the caller: others may be waiting for the result.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		keys, ttl, err := j.fetch(fctx)
		cancel()
		j.mu.Lock()
		j.inflight = nil
		close(ch)
		j.lastErr = err
		if err == nil {
			j.keys, j.expires = keys, j.Now().Add(ttl)
		}
	}
	k, ok := j.keys[kid]
	usable := ok && j.Now().Before(j.expires.Add(j.MaxStale))
	lastErr := j.lastErr
	j.mu.Unlock()
	switch {
	case usable:
		return k, nil
	case lastErr != nil:
		return nil, lastErr
	default:
		return nil, invalid("unknown signing key")
	}
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (j *JWKS) fetch(ctx context.Context) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.URL, nil)
	if err != nil {
		return nil, 0, unavailable("key set URL", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := j.Client.Do(req)
	if err != nil {
		return nil, 0, unavailable("fetch keys", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, unavailable(fmt.Sprintf("fetch keys: HTTP %d", resp.StatusCode), nil)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBody+1))
	if err != nil {
		return nil, 0, unavailable("read keys", err)
	}
	if len(body) > maxJWKSBody {
		return nil, 0, unavailable("key set too large", nil)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return nil, 0, unavailable("parse keys", err)
	}
	return keys, j.ttl(resp.Header.Get("Cache-Control")), nil
}

// parseJWKS reads the RSA signature keys of a key set and skips every other
// key. It fails only if no usable key remains.
func parseJWKS(body []byte) (map[string]*rsa.PublicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := strictJSON(body, &set); err != nil {
		return nil, err
	}
	if len(set.Keys) > maxJWKSKeys {
		return nil, fmt.Errorf("%d keys", len(set.Keys))
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		nb, err := b64url.DecodeString(k.N)
		if err != nil || len(nb) == 0 || nb[0] == 0 {
			continue
		}
		eb, err := b64url.DecodeString(k.E)
		if err != nil || len(eb) == 0 || len(eb) > 4 || eb[0] == 0 {
			continue
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
		if pub.N.BitLen() < 2048 || pub.N.BitLen() > 8192 || e < 3 || e%2 == 0 {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no usable keys")
	}
	return keys, nil
}

func (j *JWKS) ttl(cacheControl string) time.Duration {
	ttl := time.Hour
	for _, d := range strings.Split(cacheControl, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(d), "=")
		if strings.EqualFold(k, "max-age") {
			if s, err := strconv.Atoi(v); err == nil && s >= 0 {
				ttl = time.Duration(s) * time.Second
			}
		}
	}
	return min(max(ttl, j.MinTTL), j.MaxTTL)
}
