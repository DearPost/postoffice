package office

import (
	"context"
	"encoding/binary"
	"math"
	"slices"
	"sync"
	"time"
)

// Bounded in-memory counters for abuse resistance (PROTOCOL.md, section
// 13). They hold keyed hashes and counts, never content, and they are lost
// on restart, which only makes the post office briefly more lenient.

// maxTrackedKeys bounds every counter map. When a map is full, the oldest
// entries go first.
const maxTrackedKeys = 200000

// distinctTargets counts distinct targets per key in a sliding window: the
// new people a sender wrote first letters to, or the addresses a device
// looked up. A target counts from the moment it is taken, and while a
// letter to it is in flight (begin, end): one that ends untaken gives it
// back only if no other letter to it is in flight and none was taken, so
// a target counted by a letter that fails stays counted for a letter to
// the same target that was taken meanwhile.
type distinctTargets struct {
	mu     sync.Mutex
	window time.Duration
	m      map[string]*targetSet
}

type targetSet struct {
	items []targetUse
	last  time.Time
}

type targetUse struct {
	h        uint64
	at       time.Time
	inflight int  // letters to it that have begun and not ended
	taken    bool // a letter to it was taken, or it was taken outright
}

func newDistinctTargets(window time.Duration) *distinctTargets {
	return &distinctTargets{window: window, m: map[string]*targetSet{}}
}

// take counts target for key at once. A target already in the window
// costs nothing. Otherwise it is allowed while fewer than limit targets
// are in the window; if not, the wait until a slot frees is returned.
func (d *distinctTargets) take(key string, target uint64, limit int, now time.Time) (bool, time.Duration) {
	return d.use(key, target, limit, now, false)
}

// begin counts target for key for a letter in flight, like take; the
// letter then ends with end, taken or not.
func (d *distinctTargets) begin(key string, target uint64, limit int, now time.Time) (bool, time.Duration) {
	return d.use(key, target, limit, now, true)
}

func (d *distinctTargets) use(key string, target uint64, limit int, now time.Time, inflight bool) (bool, time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.m[key]
	if s == nil {
		if limit <= 0 {
			return false, d.window
		}
		if len(d.m) >= maxTrackedKeys {
			d.evictLocked(now)
		}
		s = &targetSet{}
		d.m[key] = s
	}
	s.prune(now, d.window)
	s.last = now
	u := targetUse{h: target, at: now, taken: !inflight}
	if inflight {
		u.inflight = 1
	}
	for i := range s.items {
		if s.items[i].h == target {
			s.items[i].inflight += u.inflight
			s.items[i].taken = s.items[i].taken || u.taken
			return true, 0
		}
	}
	if len(s.items) >= limit {
		if len(s.items) == 0 {
			return false, d.window
		}
		return false, s.items[0].at.Add(d.window).Sub(now)
	}
	s.items = append(s.items, u)
	return true, 0
}

// end ends a letter to target that began. A target nothing was taken for
// and no letter to which is still in flight is given back.
func (d *distinctTargets) end(key string, target uint64, taken bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.m[key]
	if s == nil {
		return
	}
	for i := range s.items {
		u := &s.items[i]
		if u.h != target {
			continue
		}
		u.inflight = max(0, u.inflight-1)
		u.taken = u.taken || taken
		if u.inflight == 0 && !u.taken {
			s.items = append(s.items[:i], s.items[i+1:]...)
		}
		return
	}
}

func (s *targetSet) prune(now time.Time, window time.Duration) {
	i := 0
	for i < len(s.items) && !s.items[i].at.Add(window).After(now) {
		i++
	}
	if i > 0 {
		s.items = append(s.items[:0], s.items[i:]...)
	}
}

// untake gives back a target that was taken outright and stands for one
// event only (rollingCounts).
func (d *distinctTargets) untake(key string, target uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.m[key]
	if s == nil {
		return
	}
	for i, u := range s.items {
		if u.h == target {
			s.items = append(s.items[:i], s.items[i+1:]...)
			return
		}
	}
}

// evictLocked drops expired sets and, if the map is still full, the least
// recently used tenth.
func (d *distinctTargets) evictLocked(now time.Time) {
	for k, s := range d.m {
		if !s.last.Add(d.window).After(now) {
			delete(d.m, k)
		}
	}
	if len(d.m) < maxTrackedKeys {
		return
	}
	evictOldest(d.m, len(d.m)/10, func(s *targetSet) time.Time { return s.last })
}

func (d *distinctTargets) cleanup(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, s := range d.m {
		if !s.last.Add(d.window).After(now) {
			delete(d.m, k)
		}
	}
}

// evictOldest deletes about n entries with the oldest timestamps.
func evictOldest[V any](m map[string]V, n int, at func(V) time.Time) {
	if n <= 0 {
		return
	}
	// Find a cut-off time by sampling, then delete older entries.
	var times []time.Time
	for _, v := range m {
		times = append(times, at(v))
		if len(times) == 1000 {
			break
		}
	}
	slices.SortFunc(times, func(a, b time.Time) int { return a.Compare(b) })
	cut := times[min(len(times)-1, len(times)*n/len(m))]
	deleted := 0
	for k, v := range m {
		if !at(v).After(cut) {
			delete(m, k)
			if deleted++; deleted >= n {
				return
			}
		}
	}
}

// leakyCounts is a leaky bucket per key whose capacity is given on every
// call: it allows up to limit events per window on average, so a limit
// that grows with standing takes effect at once.
type leakyCounts struct {
	mu     sync.Mutex
	window time.Duration
	m      map[string]*leaky
}

type leaky struct {
	level float64
	last  time.Time
}

func newLeakyCounts(window time.Duration) *leakyCounts {
	return &leakyCounts{window: window, m: map[string]*leaky{}}
}

// blocked reports whether one more event would go over limit, without
// counting one.
func (l *leakyCounts) blocked(key string, limit int, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 {
		return l.window, true
	}
	b := l.m[key]
	if b == nil {
		return 0, false
	}
	rate := float64(limit) / l.window.Seconds()
	level := max(0, b.level-now.Sub(b.last).Seconds()*rate)
	if level+1 > float64(limit) {
		return time.Duration((level + 1 - float64(limit)) / rate * float64(time.Second)), true
	}
	return 0, false
}

func (l *leakyCounts) take(key string, limit int, now time.Time) (bool, time.Duration) {
	return l.takeN(key, 1, limit, now)
}

// takeN counts n events at once, such as the bytes of a message.
func (l *leakyCounts) takeN(key string, n float64, limit int, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 {
		return false, l.window
	}
	b := l.bucketLocked(key, float64(limit), now)
	if wait := l.waitLocked(b, n, float64(limit)); wait > 0 {
		return false, wait
	}
	b.level += n
	return true, 0
}

// bucketLocked returns the bucket of key, drained up to now at limit per
// window; it makes one if there is none. The caller holds l.mu.
func (l *leakyCounts) bucketLocked(key string, limit float64, now time.Time) *leaky {
	b := l.m[key]
	if b == nil {
		if len(l.m) >= maxTrackedKeys {
			for k, v := range l.m {
				if v.level <= 0 || !v.last.Add(l.window).After(now) {
					delete(l.m, k)
				}
			}
			evictOldest(l.m, len(l.m)/10, func(v *leaky) time.Time { return v.last })
		}
		b = &leaky{last: now}
		l.m[key] = b
	}
	b.level = max(0, b.level-now.Sub(b.last).Seconds()*limit/l.window.Seconds())
	b.last = now
	return b
}

// waitLocked returns how long until n more events fit into b, 0 if they do.
func (l *leakyCounts) waitLocked(b *leaky, n, limit float64) time.Duration {
	if b.level+n <= limit {
		return 0
	}
	return max(1, time.Duration((b.level+n-limit)/limit*float64(l.window)))
}

// give returns n events taken in vain, such as a first letter refused by
// the next check.
func (l *leakyCounts) give(key string, n float64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.m[key]; b != nil {
		b.level = max(0, b.level-n)
	}
}

// peekN reports whether n more events would fit, without counting them.
func (l *leakyCounts) peekN(key string, n float64, limit int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 {
		return false
	}
	b := l.m[key]
	if b == nil {
		return n <= float64(limit)
	}
	rate := float64(limit) / l.window.Seconds()
	return max(0, b.level-now.Sub(b.last).Seconds()*rate)+n <= float64(limit)
}

func (l *leakyCounts) cleanup(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, v := range l.m {
		if !v.last.Add(l.window).After(now) {
			delete(l.m, k)
		}
	}
}

// claimGuard slows down claims of prekeys that are not followed by a
// letter (section 13.5). Each (writer, recipient) pair may claim a few
// times freely; after that every claim doubles the wait for the next one,
// up to a day. Only a letter sealed to one of the prekeys handed to the
// pair resets it, so junk envelopes do not.
type claimGuard struct {
	mu   sync.Mutex
	free int
	m    map[string]*claimState
}

type claimState struct {
	n      int
	next   time.Time
	last   time.Time
	handed []uint64 // keyed hashes of the prekeys handed to the pair, newest last
}

const (
	maxClaimDelay = 24 * time.Hour
	maxHanded     = 32
)

func newClaimGuard(free int) *claimGuard {
	return &claimGuard{free: free, m: map[string]*claimState{}}
}

func (g *claimGuard) claim(key string, now time.Time) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.m[key]
	if s == nil {
		if len(g.m) >= maxTrackedKeys {
			g.cleanupLocked(now)
			evictOldest(g.m, len(g.m)/10, func(s *claimState) time.Time { return s.last })
		}
		s = &claimState{}
		g.m[key] = s
	}
	if now.Before(s.next) {
		return false, s.next.Sub(now)
	}
	s.n++
	s.last = now
	if s.n >= g.free {
		s.next = now.Add(min(maxClaimDelay, time.Minute<<min(s.n-g.free, 11)))
	}
	return true, 0
}

// hand records the prekeys a claim of the pair returned.
func (g *claimGuard) hand(key string, prekeys []uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.m[key]
	if s == nil {
		return
	}
	s.handed = append(s.handed, prekeys...)
	if over := len(s.handed) - maxHanded; over > 0 {
		s.handed = append(s.handed[:0], s.handed[over:]...)
	}
}

// delivered resets the pair if the letter was sealed to a prekey handed
// to it, and reports whether it did.
func (g *claimGuard) delivered(key string, sealedTo []uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.m[key]
	if s == nil {
		return false
	}
	for _, h := range sealedTo {
		if slices.Contains(s.handed, h) {
			delete(g.m, key)
			return true
		}
	}
	return false
}

func (g *claimGuard) cleanup(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cleanupLocked(now)
}

func (g *claimGuard) cleanupLocked(now time.Time) {
	for k, s := range g.m {
		if now.Sub(s.last) > maxClaimDelay && !now.Before(s.next) {
			delete(g.m, k)
		}
	}
}

// seenSet remembers keys for a while: a reply between two people counts
// once a day, a message instance is known until its end of data.
type seenSet struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]time.Time // key -> expiry
}

func newSeenSet(ttl time.Duration) *seenSet {
	return &seenSet{ttl: ttl, m: map[string]time.Time{}}
}

// first records key and reports whether it was new.
func (s *seenSet) first(key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.m[key]; ok && exp.After(now) {
		return false
	}
	if len(s.m) >= maxTrackedKeys {
		s.cleanupLocked(now)
		evictOldest(s.m, len(s.m)/10, func(t time.Time) time.Time { return t })
	}
	s.m[key] = now.Add(s.ttl)
	return true
}

func (s *seenSet) has(key string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.m[key]
	return ok && exp.After(now)
}

func (s *seenSet) cleanup(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupLocked(now)
}

func (s *seenSet) cleanupLocked(now time.Time) {
	for k, exp := range s.m {
		if !exp.After(now) {
			delete(s.m, k)
		}
	}
}

// decayingCounts is a counter per key that halves every halfLife: the
// distinct existing addresses a post office looked up recently.
type decayingCounts struct {
	mu       sync.Mutex
	halfLife time.Duration
	m        map[string]*decaying
}

type decaying struct {
	v  float64
	at time.Time
}

func newDecayingCounts(halfLife time.Duration) *decayingCounts {
	return &decayingCounts{halfLife: halfLife, m: map[string]*decaying{}}
}

func (c *decayingCounts) valueLocked(d *decaying, now time.Time) float64 {
	return d.v * math.Exp2(-now.Sub(d.at).Seconds()/c.halfLife.Seconds())
}

func (c *decayingCounts) add(key string, n float64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.m[key]
	if d == nil {
		if len(c.m) >= maxTrackedKeys {
			evictOldest(c.m, len(c.m)/10, func(d *decaying) time.Time { return d.at })
		}
		d = &decaying{at: now}
		c.m[key] = d
	}
	d.v = c.valueLocked(d, now) + n
	d.at = now
}

func (c *decayingCounts) get(key string, now time.Time) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := c.m[key]; d != nil {
		return c.valueLocked(d, now)
	}
	return 0
}

func (c *decayingCounts) cleanup(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, d := range c.m {
		if c.valueLocked(d, now) < 0.5 {
			delete(c.m, k)
		}
	}
}

// keyedHash64 is a keyed 64-bit hash for in-memory sets.
func keyedHash64(key []byte, parts ...string) uint64 {
	b := make([][]byte, len(parts))
	for i, p := range parts {
		b[i] = []byte(p)
	}
	return binary.BigEndian.Uint64(mac(key, b...))
}

// keyedName is a keyed hash used as a map key, so memory holds no
// addresses.
func keyedName(key []byte, parts ...string) string {
	b := make([][]byte, len(parts))
	for i, p := range parts {
		b[i] = []byte(p)
	}
	return string(mac(key, b...)[:16])
}

// blocked reports whether key has no token left, without taking one.
func (l *limiter) blocked(key string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		return 0, false
	}
	tokens := min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	if tokens >= 1 {
		return 0, false
	}
	return time.Duration((1 - tokens) / l.rate * float64(time.Second)), true
}

// rollingCounts counts events per key in a sliding window: "at most N a
// day" means at most N in any 24 hours, never a burst and then a day of
// refill. Each event is a distinct target of a distinctTargets, so one
// taken in vain can be given back.
type rollingCounts struct {
	d    *distinctTargets
	mu   sync.Mutex
	next uint64
}

func newRollingCounts(window time.Duration) *rollingCounts {
	return &rollingCounts{d: newDistinctTargets(window)}
}

// take counts one event for key if fewer than limit are in the window. It
// returns the event, for give, or the wait until one leaves the window.
func (r *rollingCounts) take(key string, limit int, now time.Time) (event uint64, ok bool, wait time.Duration) {
	r.mu.Lock()
	r.next++
	event = r.next
	r.mu.Unlock()
	ok, wait = r.d.take(key, event, limit, now)
	return event, ok, wait
}

// peek reports whether fewer than limit events of key are in the window,
// counting none, or the wait until one leaves it.
func (r *rollingCounts) peek(key string, limit int, now time.Time) (bool, time.Duration) {
	d := r.d
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.m[key]
	if s == nil {
		return limit > 0, d.window
	}
	s.prune(now, d.window)
	if len(s.items) < limit {
		return true, 0
	}
	if len(s.items) == 0 {
		return false, d.window
	}
	return false, s.items[0].at.Add(d.window).Sub(now)
}

// add counts one event for key that happened, whatever the limit. The
// caller bounds how many it adds beyond the limit.
func (r *rollingCounts) add(key string, now time.Time) {
	r.mu.Lock()
	r.next++
	event := r.next
	r.mu.Unlock()
	r.d.take(key, event, math.MaxInt32, now)
}

// give takes back an event counted in vain.
func (r *rollingCounts) give(key string, event uint64) { r.d.untake(key, event) }

func (r *rollingCounts) cleanup(now time.Time) { r.d.cleanup(now) }

// flightCounts counts requests in flight per key, in memory only, and
// keeps no key without one.
type flightCounts struct {
	mu sync.Mutex
	m  map[string]*flights
}

type flights struct {
	n    int
	free chan struct{} // closed when one ends
}

func newFlightCounts() *flightCounts { return &flightCounts{m: map[string]*flights{}} }

// begin counts a request for key if fewer than limit are in flight.
func (f *flightCounts) begin(key string, limit int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.m[key]
	if c == nil {
		c = &flights{free: make(chan struct{})}
		f.m[key] = c
	}
	if c.n >= limit {
		return false
	}
	c.n++
	return true
}

// wait counts a request for key, waiting while limit() are in flight,
// until ctx ends. limit is asked again whenever one ends; the request
// gives up at once while it is 0.
func (f *flightCounts) wait(ctx context.Context, key string, limit func() int) bool {
	for {
		f.mu.Lock()
		n := limit()
		if n <= 0 {
			f.mu.Unlock()
			return false
		}
		c := f.m[key]
		if c == nil {
			c = &flights{free: make(chan struct{})}
			f.m[key] = c
		}
		if c.n < n {
			c.n++
			f.mu.Unlock()
			return true
		}
		free := c.free
		f.mu.Unlock()
		select {
		case <-free:
		case <-ctx.Done():
			return false
		}
	}
}

// end ends a request that began, and wakes those waiting for key.
func (f *flightCounts) end(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.m[key]
	if c == nil {
		return
	}
	c.n--
	close(c.free)
	c.free = make(chan struct{})
	if c.n <= 0 {
		delete(f.m, key)
	}
}
