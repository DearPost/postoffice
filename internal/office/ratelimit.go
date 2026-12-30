package office

import (
	"crypto/sha256"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// limiter is an in-memory token bucket per key. Keys are device ids, domains
// or client networks; nothing is written to disk or logs. There are at most
// maxTrackedKeys of them.
type limiter struct {
	mu       sync.Mutex
	rate     float64 // tokens per second
	burst    float64
	buckets  map[string]*bucket
	onDelete func(key string) // called when a bucket is dropped, under mu
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perHour float64, burst int) *limiter {
	return &limiter{rate: perHour / 3600, burst: float64(burst), buckets: map[string]*bucket{}}
}

// allow takes one token for key. If none is left it returns the time to wait.
func (l *limiter) allow(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucketOf(key, now)
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
}

// peek reports whether a token is left for key, taking none, or the wait
// until one is.
func (l *limiter) peek(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	tokens := l.burst
	if b := l.buckets[key]; b != nil {
		tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	}
	if tokens >= 1 {
		return true, 0
	}
	return false, time.Duration((1 - tokens) / l.rate * float64(time.Second))
}

// tokens returns the tokens left for key at now.
func (l *limiter) tokens(key string, now time.Time) float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.buckets[key]; b != nil {
		return min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	}
	return l.burst
}

// charge takes a token for something that happened, whether one is left
// or not: the bucket may go below empty, down to minus the burst, and then
// refills from there.
func (l *limiter) charge(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucketOf(key, now)
	b.tokens = max(-l.burst, min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)-1)
	b.last = now
}

// refund gives key back a token taken by allow, up to the burst.
func (l *limiter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.buckets[key]; b != nil {
		b.tokens = min(l.burst, b.tokens+1)
	}
}

// bucketOf returns the bucket of key, a full one if it has none yet. The
// caller holds l.mu.
func (l *limiter) bucketOf(key string, now time.Time) *bucket {
	b := l.buckets[key]
	if b == nil {
		// The tables of a netLimiter are smaller, and it makes room itself.
		if len(l.buckets) >= maxTrackedKeys && l.onDelete == nil {
			l.evict()
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	return b
}

// evict drops a tenth of the buckets: those that are full, and then those
// that will be soonest. Whoever is dropped starts again with a full one, so
// this gives away the least, and a flood of new keys goes before a key at
// its limit, however long ago that one asked. The caller holds l.mu.
func (l *limiter) evict() {
	evictOldest(l.buckets, len(l.buckets)/10, func(b *bucket) time.Time {
		return b.last.Add(time.Duration((l.burst - b.tokens) / l.rate * float64(time.Second)))
	})
}

// cleanup drops full buckets.
func (l *limiter) cleanup(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			l.drop(k)
		}
	}
}

// drop deletes a bucket. The caller holds l.mu.
func (l *limiter) drop(key string) {
	delete(l.buckets, key)
	if l.onDelete != nil {
		l.onDelete(key)
	}
}

// nonceCache rejects replayed request nonces within the clock-skew window.
//
// It keeps 16 bytes of a hash per nonce, in two generations: every ttl the
// older one is dropped whole, so a nonce is remembered for at least ttl and
// at most twice that. None is ever dropped early to make room: then a
// request could be repeated. Instead a signer waits (room) when the cache
// is full, one that has many nonces in it before the others.
type nonceCache struct {
	mu       sync.Mutex
	seed     []byte
	max      int
	ttl      time.Duration
	cur, old nonces
	rotated  time.Time
}

type nonces struct {
	seen map[[16]byte]struct{}
	of   map[string]int // how many of a signer
}

func newNonces() nonces { return nonces{map[[16]byte]struct{}{}, map[string]int{}} }

const (
	nonceTTL = 2 * dearpost.MaxClockSkew
	// maxNonces is how many nonces are kept: 870 requests a second for as
	// long as they are remembered (20 minutes), in about 50 MB. While
	// three quarters are taken, a signer that has manyNonces waits.
	maxNonces  = 1 << 20
	manyNonces = 500
)

func newNonceCache() *nonceCache {
	return &nonceCache{seed: dearpost.RandomBytes(32), max: maxNonces, ttl: nonceTTL, cur: newNonces(), old: newNonces()}
}

// room reports whether a request of signer may be checked: whether its
// nonce would find a place. If not, it returns when one frees. It is asked
// before the signature is checked, so requests at once may pass the bounds
// by as many as are in flight.
func (n *nonceCache) room(signer string, now time.Time) (bool, time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate(now)
	if n.fits(signer, &n.cur, &n.old) {
		return true, 0
	}
	wait := n.rotated.Add(n.ttl).Sub(now)
	if !n.fits(signer, &n.cur) {
		wait += n.ttl // dropping the older generation does not suffice
	}
	return false, max(time.Second, wait)
}

// fits reports whether signer may add a nonce to what the generations hold.
func (n *nonceCache) fits(signer string, gens ...*nonces) bool {
	total, own := 0, 0
	for _, g := range gens {
		total += len(g.seen)
		own += g.of[signer]
	}
	return total < n.max && (total < n.max/4*3 || own < manyNonces)
}

// use records a nonce and reports false if it was seen before.
func (n *nonceCache) use(signer string, nonce []byte, now time.Time) bool {
	h := sha256.New()
	h.Write(n.seed)
	h.Write([]byte(signer))
	h.Write([]byte{0})
	h.Write(nonce)
	k := [16]byte(h.Sum(nil))
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate(now)
	if _, ok := n.cur.seen[k]; ok {
		return false
	}
	if _, ok := n.old.seen[k]; ok {
		return false
	}
	n.cur.seen[k] = struct{}{}
	n.cur.of[signer]++
	return true
}

// rotate drops the nonces that are older than ttl. The caller holds n.mu.
func (n *nonceCache) rotate(now time.Time) {
	switch age := now.Sub(n.rotated); {
	case age >= 2*n.ttl: // also the first call
		n.cur, n.old, n.rotated = newNonces(), newNonces(), now
	case age >= n.ttl:
		n.cur, n.old, n.rotated = newNonces(), n.cur, now
	}
}

func (n *nonceCache) cleanup(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate(now)
}
