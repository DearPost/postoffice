package pushgw

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/DearPost/protocol/go/dearpost"
)

// limiter is an in-memory token bucket per key (a registrable domain, or the
// address of a connecting server before it has authenticated). Nothing is
// written to disk or logs. The number of keys is capped: when the table is
// full, the least recently used of a few sampled buckets makes room, so a
// flood of new keys never locks out the ones that come after it.
type limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	maxKeys int
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// evictSample is how many buckets are looked at to choose one to drop.
const evictSample = 8

func newLimiter(perHour float64, burst, maxKeys int) *limiter {
	return &limiter{rate: perHour / 3600, burst: float64(burst), maxKeys: maxKeys, buckets: map[string]*bucket{}}
}

// allow takes n tokens for key. If there are not enough, it takes none and
// returns how long to wait.
func (l *limiter) allow(key string, n int, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(key, now)
	need := float64(n)
	if need > l.burst {
		return false, time.Hour // can never pass; the caller sends smaller batches
	}
	if b.tokens >= need {
		b.tokens -= need
		return true, 0
	}
	return false, l.waitFor(b, need)
}

// allowN is allow for a fractional n.
func (l *limiter) allowN(key string, n float64, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(key, now)
	if n > l.burst {
		return false, time.Hour
	}
	if b.tokens >= n {
		b.tokens -= n
		return true, 0
	}
	return false, l.waitFor(b, n)
}

// check reports whether key has need tokens, without taking them, and if
// not how long until it has.
func (l *limiter) check(key string, need float64, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		return need <= l.burst, 0
	}
	l.refill(b, now)
	if b.tokens >= need {
		return true, 0
	}
	return false, l.waitFor(b, need)
}

// charge takes n tokens from key even when fewer are left. The balance may
// go below zero; key then waits until it has refilled. It is for costs
// known only afterwards: a failed lookup, or the time a lookup took.
func (l *limiter) charge(key string, n float64, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bucket(key, now).tokens -= n
}

// refund gives key back n tokens, up to its burst.
func (l *limiter) refund(key string, n float64, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(key, now)
	b.tokens = min(l.burst, b.tokens+n)
}

// The limits of a post office's dom: the bucket of its registrable domain
// and, under a private suffix, the bucket of its name besides, which pays
// nameCost tokens for each one, so that the name gets a namePart-th of the
// rate and burst of the suffix. Both are taken under one lock. A limiter
// used so has a burst of at least namePart times the most one call takes
// (checkNameBurst), so that a name can take all it may at once.

// nameCost returns what n tokens cost in the bucket of a name.
func (l *limiter) nameCost(n float64) float64 {
	return n * namePart
}

// checkNameBurst returns an error naming what if a burst is too small for
// the names under a private suffix: below namePart times most, the most a
// call takes at once.
func checkNameBurst(what string, burst, most float64) error {
	if burst < namePart*most {
		return fmt.Errorf("pushgw: %s must be at least %g, %d times the most one request takes (%g), so that each name under a private suffix gets a part of it", what, namePart*most, namePart, most)
	}
	return nil
}

// allowDom is allow for d: both buckets have enough, and both pay, or
// neither does.
func (l *limiter) allowDom(d dom, n float64, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > l.burst {
		return false, time.Hour // can never pass; the caller sends smaller batches
	}
	ok, wait := l.hasLocked(d, n, now)
	if ok {
		l.chargeLocked(d, n, now)
	}
	return ok, wait
}

// checkDom is check for d.
func (l *limiter) checkDom(d dom, n float64, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hasLocked(d, n, now)
}

// chargeDom is charge for d.
func (l *limiter) chargeDom(d dom, n float64, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.chargeLocked(d, n, now)
}

// refundDom is refund for d.
func (l *limiter) refundDom(d dom, n float64, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(d.group, now)
	b.tokens = min(l.burst, b.tokens+n)
	if d.name != "" {
		b := l.bucket(d.nameKey(), now)
		b.tokens = min(l.burst, b.tokens+l.nameCost(n))
	}
}

// hasLocked reports whether both buckets of d have n, without taking
// them, and if not how long until they have; l.mu is held. A bucket not
// yet made is full and is not made.
func (l *limiter) hasLocked(d dom, n float64, now time.Time) (bool, time.Duration) {
	ok, wait := true, time.Duration(0)
	has := func(key string, need float64) {
		b := l.buckets[key]
		if b == nil {
			if need > l.burst {
				ok, wait = false, time.Hour
			}
			return
		}
		l.refill(b, now)
		if b.tokens < need {
			ok, wait = false, max(wait, l.waitFor(b, need))
		}
	}
	has(d.group, n)
	if d.name != "" {
		has(d.nameKey(), l.nameCost(n))
	}
	return ok, wait
}

// chargeLocked takes n from both buckets of d, even below zero; l.mu is
// held.
func (l *limiter) chargeLocked(d dom, n float64, now time.Time) {
	l.bucket(d.group, now).tokens -= n
	if d.name != "" {
		l.bucket(d.nameKey(), now).tokens -= l.nameCost(n)
	}
}

// bucket returns the bucket of key, refilled up to now, creating a full one
// if there is none; l.mu is held.
func (l *limiter) bucket(key string, now time.Time) *bucket {
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= l.maxKeys {
			l.evict()
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	l.refill(b, now)
	return b
}

func (l *limiter) refill(b *bucket, now time.Time) {
	if d := now.Sub(b.last); d > 0 {
		b.tokens = min(l.burst, b.tokens+d.Seconds()*l.rate)
		b.last = now
	}
}

func (l *limiter) waitFor(b *bucket, need float64) time.Duration {
	return time.Duration((need - b.tokens) / l.rate * float64(time.Second))
}

// evict drops the least recently used of a few buckets; l.mu is held. Map
// iteration starts at a random place, so the sample is random.
func (l *limiter) evict() {
	var victim string
	var oldest time.Time
	i := 0
	for k, b := range l.buckets {
		if i == 0 || b.last.Before(oldest) {
			victim, oldest = k, b.last
		}
		if i++; i == evictSample {
			break
		}
	}
	delete(l.buckets, victim)
}

// cleanup drops full buckets.
func (l *limiter) cleanup(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*l.rate >= l.burst {
			delete(l.buckets, k)
		}
	}
}

func (l *limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// nonceCache rejects replayed request nonces within the clock-skew window.
//
// Nonces are kept as 16-byte keyed hashes in two generations: every ttl the
// older generation is dropped whole, so a nonce is remembered for at least
// ttl. Each registrable domain may hold at most quota of them; above that
// only that domain is refused. If the whole cache fills up all the same,
// the older generation is dropped early (and the current one too, if it
// alone fills the cache). That weakens replay protection
// for a while but refuses no one; a replay needs a captured request, and
// replaying a signal or registration gains nothing beyond extra rate-limited
// work.
type nonceCache struct {
	mu       sync.Mutex
	mac      []byte
	ttl      time.Duration
	max      int
	quota    int
	cur, old map[[16]byte]struct{}
	curN     map[string]int // entries per group in cur
	oldN     map[string]int
	rotated  time.Time
	// pending: the nonces of requests being checked (reserve), so that
	// copies of a request sent at once cost one check. Bounded by the
	// requests at once; past maxPendingNonces a nonce is not reserved,
	// and copies are refused only once one is recorded.
	pending map[[16]byte]struct{}
}

const maxPendingNonces = 1 << 16

func newNonceCache(max, quota int, ttl time.Duration) *nonceCache {
	return &nonceCache{
		mac: dearpost.RandomBytes(32), ttl: ttl, max: max, quota: quota,
		cur: map[[16]byte]struct{}{}, old: map[[16]byte]struct{}{},
		curN: map[string]int{}, oldN: map[string]int{},
		pending: map[[16]byte]struct{}{},
	}
}

var (
	errReplay     = errors.New("pushgw: replayed nonce")
	errNonceQuota = errors.New("pushgw: too many requests in flight from one domain")
)

func (n *nonceCache) rotate(now time.Time) {
	switch age := now.Sub(n.rotated); {
	case n.rotated.IsZero():
		n.rotated = now
	case age >= 2*n.ttl:
		n.drop(now)
		n.drop(now)
	case age >= n.ttl:
		n.drop(now)
	}
}

// drop discards the older generation and starts a new one.
func (n *nonceCache) drop(now time.Time) {
	n.old, n.oldN = n.cur, n.curN
	n.cur, n.curN = map[[16]byte]struct{}{}, map[string]int{}
	n.rotated = now
}

func (n *nonceCache) key(signer string, nonce []byte) [16]byte {
	m := hmac.New(sha256.New, n.mac)
	m.Write([]byte(signer))
	m.Write([]byte{0})
	m.Write(nonce)
	var k [16]byte
	copy(k[:], m.Sum(nil))
	return k
}

// reserve reports whether the nonce of signer is neither recorded nor
// reserved, and reserves it until use or release: a replay, or a copy of a
// request being checked, is refused before anything is spent on it.
func (n *nonceCache) reserve(signer string, nonce []byte, now time.Time) bool {
	k := n.key(signer, nonce)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate(now)
	_, cur := n.cur[k]
	_, old := n.old[k]
	_, pending := n.pending[k]
	if cur || old || pending {
		return false
	}
	if len(n.pending) < maxPendingNonces {
		n.pending[k] = struct{}{}
	}
	return true
}

// release ends the reservation of a nonce that was not recorded: the
// request was refused before its signature verified.
func (n *nonceCache) release(signer string, nonce []byte) {
	k := n.key(signer, nonce)
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.pending, k)
}

// use records a nonce of signer, counted against group (the signer's
// registrable domain).
func (n *nonceCache) use(signer string, d dom, nonce []byte, now time.Time) error {
	k := n.key(signer, nonce)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate(now)
	delete(n.pending, k)
	if _, ok := n.cur[k]; ok {
		return errReplay
	}
	if _, ok := n.old[k]; ok {
		return errReplay
	}
	if n.curN[d.group]+n.oldN[d.group] >= n.quota {
		return errNonceQuota
	}
	if nk := d.nameKey(); d.name != "" && n.curN[nk]+n.oldN[nk] >= max(1, n.quota/namePart) {
		return errNonceQuota
	}
	for range 2 {
		if len(n.cur)+len(n.old) < n.max {
			break
		}
		n.drop(now)
	}
	n.cur[k] = struct{}{}
	n.curN[d.group]++
	if d.name != "" {
		n.curN[d.nameKey()]++
	}
	return nil
}

func (n *nonceCache) cleanup(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.rotate(now)
}

func (n *nonceCache) size() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.cur) + len(n.old) + len(n.pending)
}

// expiringSet remembers keys for a short time. When full, an arbitrary
// entry makes room.
type expiringSet struct {
	mu   sync.Mutex
	max  int
	ttl  time.Duration
	seen map[string]time.Time
}

func newExpiringSet(max int, ttl time.Duration) *expiringSet {
	return &expiringSet{max: max, ttl: ttl, seen: map[string]time.Time{}}
}

func (c *expiringSet) has(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.seen[key]
	return ok && exp.After(now)
}

func (c *expiringSet) add(key string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen[key]; !ok && len(c.seen) >= c.max {
		for k := range c.seen {
			delete(c.seen, k)
			break
		}
	}
	c.seen[key] = now.Add(c.ttl)
}

func (c *expiringSet) cleanup(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, exp := range c.seen {
		if !exp.After(now) {
			delete(c.seen, k)
		}
	}
}

// registrable returns the registrable domain of a domain: its public suffix
// and one more label ("mail.example.co.uk" gives "example.co.uk"). Limits
// apply per registrable domain, so many subdomains, which anyone can make
// with a wildcard DNS record, count as one post office.
//
// Under a suffix of the private section of the Public Suffix List (a
// service that gives out names to anyone: github.io, duckdns.org,
// netlify.app, pages.dev, ...) it returns that suffix: its names cost
// nothing and need no proof of anything, so all of them together count as
// one registrable domain. Each name gets a part of its limits (dom).
func registrable(domain string) string {
	if suffix, icann := publicsuffix.PublicSuffix(domain); !icann && strings.Contains(suffix, ".") {
		return suffix
	}
	r, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return domain
	}
	return r
}

// dom is a post office's domain as its limits see it. group is its
// registrable domain, whose limits all its post offices share. Under a
// private suffix, where anyone gets a name for free, group is the suffix,
// and name the post office's name under it (home.duckdns.org): its limits
// are a namePart-th of those of the suffix, so that one name cannot take
// what the others need, and its standing (established, key warnings) is
// its own. A home post office does better with a domain of its own.
type dom struct {
	group string
	name  string // under a private suffix, else ""
}

// namePart: a name under a private suffix gets a namePart-th of the
// suffix's limits.
const namePart = 4

func domOf(domain string) dom {
	d := dom{group: registrable(domain)}
	if n, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil && n != d.group {
		d.name = n
	}
	return d
}

// decr counts one fewer of k in m, dropping it at none.
func decr(m map[string]int, k string) {
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}

// nameKey is the key of the name's own limits, apart from any domain's.
func (d dom) nameKey() string { return "\x00" + d.name }

// unitGroup returns the registrable domain of a unit (dom.unit).
func unitGroup(u string) string {
	if name, ok := strings.CutPrefix(u, "\x00"); ok {
		return domOf(name).group
	}
	return u
}

// unit returns the key of the post office's standing: its name under a
// private suffix, else its registrable domain.
func (d dom) unit() string {
	if d.name != "" {
		return d.nameKey()
	}
	return d.group
}

// String is the domain that logs name.
func (d dom) String() string {
	if d.name != "" {
		return d.name
	}
	return d.group
}

// tiered is a rate limit per connecting network at several sizes at once:
// for IPv6 per /64, per /48 at 4 times the rate and burst, and per /32 at
// 16 times, because a provider gives out many /64s of one /48 and many /48s
// of one /32; for IPv4 per address or per /24 (v4Bits). A request passes
// only if every tier lets it. Nothing is written to disk or logs.
type tiered struct {
	v4Bits int
	levels [len(tierBits)]*limiter
}

// tierBits are the IPv6 prefix lengths of the tiers, and tierFactor what
// each tier allows, in multiples of the first.
var (
	tierBits   = [...]int{64, 48, 32}
	tierFactor = [len(tierBits)]int{1, 4, 16}
)

const maxNets = 1 << 16 // buckets per tier, about 5 MB

func newTiered(perHour float64, burst, v4Bits, maxKeys int) *tiered {
	t := &tiered{v4Bits: v4Bits}
	for i, f := range tierFactor {
		t.levels[i] = newLimiter(perHour*float64(f), burst*f, maxKeys)
	}
	return t
}

// tierKeys returns the keys of the networks of peer, a key from peerKey, at
// each tier: an IPv6 /64, /48 and /32, or for IPv4 one key, of the address
// or its /v4Bits network.
func tierKeys(peer string, v4Bits int) []string {
	if p, err := netip.ParsePrefix(peer); err == nil && p.Addr().Is6() {
		keys := make([]string, len(tierBits))
		for i, b := range tierBits {
			n, _ := p.Addr().Prefix(b)
			keys[i] = n.String()
		}
		return keys
	}
	if a, err := netip.ParseAddr(peer); err == nil && a.Is4() {
		n, _ := a.Prefix(v4Bits)
		if v4Bits == 32 {
			return []string{a.String()}
		}
		return []string{n.String()}
	}
	return []string{peer}
}

// check reports whether every tier of peer has n left, and if not, how
// long until it has.
func (t *tiered) check(peer string, n float64, now time.Time) (bool, time.Duration) {
	ok, wait := true, time.Duration(0)
	for i, k := range tierKeys(peer, t.v4Bits) {
		if lok, lwait := t.levels[i].check(k, n, now); !lok {
			ok, wait = false, max(wait, lwait)
		}
	}
	return ok, wait
}

// allow takes n from every tier of peer if each has it.
func (t *tiered) allow(peer string, n int, now time.Time) (bool, time.Duration) {
	if ok, wait := t.check(peer, float64(n), now); !ok {
		return false, wait
	}
	t.charge(peer, float64(n), now)
	return true, 0
}

// charge takes n from every tier of peer, also below zero.
func (t *tiered) charge(peer string, n float64, now time.Time) {
	for i, k := range tierKeys(peer, t.v4Bits) {
		t.levels[i].charge(k, n, now)
	}
}

// refund gives every tier of peer back n, up to its burst.
func (t *tiered) refund(peer string, n float64, now time.Time) {
	for i, k := range tierKeys(peer, t.v4Bits) {
		t.levels[i].refund(k, n, now)
	}
}

func (t *tiered) cleanup(now time.Time) {
	for _, l := range t.levels {
		l.cleanup(now)
	}
}

func (t *tiered) size() int {
	n := 0
	for _, l := range t.levels {
		n += l.size()
	}
	return n
}

// peerKey turns a connecting address into the key of its rate limits: the
// address itself for IPv4, its /64 network for IPv6, where one host
// usually has a whole /64.
func peerKey(addr string) string {
	ip, err := netip.ParseAddr(strings.Trim(addr, "[]"))
	if err != nil {
		return addr
	}
	ip = ip.Unmap()
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}
