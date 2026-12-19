package office

import (
	"sync"
	"time"
)

// limiter is an in-memory token bucket per key. Keys are device ids, domains
// or, for registration only, client IPs; nothing is written to disk or logs.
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
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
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
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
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

// cleanup drops full buckets so memory stays bounded.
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
type nonceCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func newNonceCache() *nonceCache { return &nonceCache{seen: map[string]time.Time{}} }

// use records a nonce and reports false if it was seen before.
func (n *nonceCache) use(signer string, nonce []byte, now time.Time, ttl time.Duration) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	k := signer + "\x00" + string(nonce)
	if exp, ok := n.seen[k]; ok && exp.After(now) {
		return false
	}
	n.seen[k] = now.Add(ttl)
	return true
}

func (n *nonceCache) cleanup(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, exp := range n.seen {
		if !exp.After(now) {
			delete(n.seen, k)
		}
	}
}
