package pushgw

import (
	"container/list"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// officeKeys finds and keeps the domain keys of the post offices that sign
// requests (PROTOCOL.md, section 5.1).
//
// Before a request is authenticated anyone can name any domain, so the
// lookups this needs must never stand between a post office the gateway
// has served and its requests. Every shared resource has a bound per
// consumer in front of its global bound:
//
//   - A post office whose request verified once is known. Its key is kept,
//     and saved when a store is configured, so a restart needs no lookups.
//     It is used without any lookup while its descriptor is valid and
//     refreshed in the background. A key used within keep is never evicted
//     to make room for a new one; the least recently used key is, in O(1).
//     One registrable domain may have at most maxPerGroup known keys, so
//     its subdomains cannot fill the table.
//   - There are three pools of lookup slots. Lookups of known post offices
//     (a refresh, or a descriptor that ended) run in the background in a
//     pool of their own, one at a time per registrable domain, and wait in
//     a bounded queue for a slot. Each registrable domain has a budget of
//     lookup time there, charged with how long its lookups took, so slow
//     lookups of a few domains cannot hold the pool. Requests wait for
//     such a lookup only briefly, and a refresh never makes them wait.
//   - A request whose signature does not verify with the known key makes
//     the gateway look the domain up again (the post office may have
//     changed its key), at most once every refetchEvery per domain, in a
//     small pool of its own, so that forged requests cannot hold the other
//     pools.
//   - First-time lookups have the third pool.
//   - The lookups that requests cause (first-time ones and those after a
//     bad signature) are one at a time per registrable domain and per
//     connecting address, and spend the budget of the networks of the
//     connecting address (IPv4 /24, IPv6 /64 and /48), in which a failed
//     lookup costs more than one that found a post office. Behind these,
//     first-time lookups have a global rate, which can therefore only be
//     drained by many networks. An address whose lookups under one
//     registrable domain keep failing is refused further ones there for a
//     minute.
//   - Concurrent lookups of one domain share one result, and a domain whose
//     lookup failed is not looked up again for a minute.
//   - A key that was looked up but has not verified a request yet is kept
//     apart, in a small table that evicts the oldest, so forged requests
//     cannot fill the table of known keys.
//   - A lookup never makes the gateway forget the key of a known post
//     office. A new key that a lookup brings is accepted besides the known
//     one for pendingTTL, and replaces it, in memory and in the store, only
//     once a request verifies with it. The keys it replaced stay accepted
//     for keyOverlap, so that someone who controls the domain's DNS or web
//     server for a while cannot lock the post office out, even soon after
//     a real change of key. A domain may change its key at most
//     maxKeyChanges times within keyOverlap: a further new key is refused
//     (not accepted at all) until the oldest change is that old, so at
//     most maxPastKeys past keys are ever accepted, and a takeover cannot
//     push out with new keys the key the post office signs with. Should a
//     third past key be kept all the same, the one that verified a request
//     least recently goes. A request that verifies with a past key makes the
//     gateway look the domain up again, and once the domain publishes it
//     again, the first request that verifies with it brings it back, which
//     is no change and always allowed, and drops at once the keys that were
//     current after it and their changes: changes undone so do not count.
//     That takes in a key the post office moved to after a takeover:
//     should whoever holds the domain bring back a key of its own from
//     before that move, the post office's new key goes at once, and its
//     key from before the takeover stays accepted for its keyOverlap. A
//     post office that takes its own key back after a takeover may change
//     its key again at once. And whoever holds the domain may change its
//     key without limit as long as each change is undone; that is no loss,
//     as whoever holds the domain controls it anyway. Changes and refusals
//     are logged as warnings: a new domain key is a security event
//     (section 5.1).
type officeKeys struct {
	resolver OfficeResolver
	store    OfficeStore
	now      func() time.Time
	log      *slog.Logger
	lim      officeLimits

	poolNew     *lookupPool  // first-time lookups
	poolKnown   *lookupPool  // known post offices, in the background
	poolRefetch *lookupPool  // known post offices after a bad signature
	newRate     *limiter     // first-time lookups over all addresses
	failRate    *limiter     // failed first-time lookups over all addresses, before newRate
	newGroup    *limiter     // first-time lookups per registrable domain
	nets        *tiered      // lookups that requests cause, per network of the connecting address
	groupTime   *limiter     // seconds of lookup time in poolKnown per registrable domain
	neg         *expiringSet // domains whose lookup failed
	fails       *failCounter // failed first-time lookups per registrable domain and address

	mu       sync.Mutex
	known    map[string]*officeKey
	lru      *list.List     // of the known keys, most recently used first
	perGroup map[string]int // known keys per registrable domain, and per name under a private suffix (dom)
	// groupSeen: per registrable domain with known keys, or name under a
	// private suffix (dom.unit), when the first of them became known. It
	// stays while the domain has any.
	groupSeen map[string]time.Time
	// proof: per registrable domain with known keys, or name under a
	// private suffix, its pushes that a push service accepted
	// (established). It stays while the domain has known keys.
	proof map[string]*groupProof
	// devices: the keyed hashes of the devices that count in a proof,
	// each for the registrable domain (or name) whose push reached it
	// first; in memory only, at most proofDevices per proof.
	devices     map[[8]byte]string
	pending     map[string]*officeKey
	pendingQ    *list.List // of the pending keys, oldest lookup first
	flights     map[string]*flight
	queued      int             // background lookups waiting for a slot
	dirty       map[string]bool // known keys to save: true with the key, false only the times
	removed     map[string]bool // keys to delete from the store
	fullLogged  time.Time
	groupLogged time.Time
	keyWarned   map[string]*keyWarning // per registrable domain and level
	bg          sync.WaitGroup
}

type officeLimits struct {
	max          int           // known keys
	maxPerGroup  int           // known keys per registrable domain
	maxPending   int           // keys not yet confirmed by a verified request
	keep         time.Duration // a key used within this long is never evicted by a new one
	forget       time.Duration // a key not used this long is dropped
	refresh      time.Duration // look a known key up again after this long
	timeout      time.Duration // one lookup
	wait         time.Duration // longest wait of a request for a lookup slot
	perPeer      int           // lookups at once per connecting address
	newSlots     int           // first-time lookups at once
	knownSlots   int           // lookups of known post offices at once
	refetchSlots int           // lookups after a bad signature at once
	newPerHour   float64       // first-time lookups over all addresses
	newBurst     int
	failPerHour  float64 // failed first-time lookups over all addresses; burst as newBurst
	groupPerHour float64 // first-time lookups per registrable domain; burst a sixth
	netPerHour   float64 // lookups per network of the connecting address (netBudget)
	netBurst     int
	failCost     int     // what a failed lookup costs in that budget; one that found a post office costs 1
	groupSeconds float64 // lookup time per hour of the known post offices of one registrable domain
}

// newGroupBurst is the burst of the first-time lookups per registrable
// domain: a sixth of an hour's.
func newGroupBurst(perHour float64) int {
	return max(1, int(perHour/6))
}

// lookupPool is a set of lookup slots with the lookups running or waiting
// in it per registrable domain (and per name under a private suffix) and
// per connecting address; the maps are under officeKeys.mu.
type lookupPool struct {
	slots  chan struct{}
	groups map[string]int
	peers  map[string]int
}

func newLookupPool(slots int) *lookupPool {
	return &lookupPool{slots: make(chan struct{}, max(slots, 1)), groups: map[string]int{}, peers: map[string]int{}}
}

// busy reports whether a lookup of d must not start: a registrable domain
// has one at a time; under a private suffix each name has one, and the
// suffix namePart.
func (p *lookupPool) busy(d dom) bool {
	if d.name == "" {
		return p.groups[d.group] > 0
	}
	return p.groups[d.nameKey()] > 0 || p.groups[d.group] >= namePart
}

func (p *lookupPool) add(d dom) {
	p.groups[d.group]++
	if d.name != "" {
		p.groups[d.nameKey()]++
	}
}

func (p *lookupPool) release(d dom, peer string) {
	decr(p.groups, d.group)
	if d.name != "" {
		decr(p.groups, d.nameKey())
	}
	if peer == "" {
		return
	}
	if p.peers[peer]--; p.peers[peer] <= 0 {
		delete(p.peers, peer)
	}
}

type officeKey struct {
	domain    string
	dom       dom
	elem      *list.Element
	key       dearpost.HybridPublicKey  // verified; the one saved
	since     time.Time                 // when key became the current one
	keyUsed   time.Time                 // the last request that verified with key
	changes   []time.Time               // its changes of key within keyOverlap, oldest first; replaced, never changed in place
	firstSeen time.Time                 // when the post office became known; zero: long ago
	next      *dearpost.HybridPublicKey // published, no request verified with it yet; accepted until nextUntil
	nextUntil time.Time
	past      []pastKey // keys it had before, accepted until their until; replaced, never changed in place
	fetched   time.Time
	until     time.Time // valid_until of the descriptor
	used      time.Time // last verified request; zero while pending
	saved     time.Time // used, as last saved
	retry     time.Time // its last background lookup failed: none before this
	refetched time.Time // last lookup after a bad signature
}

// pastKey is a key that a known post office had before.
type pastKey struct {
	key          dearpost.HybridPublicKey
	since, ended time.Time // when it was the current key
	until        time.Time // accepted until
	used         time.Time // the last request that verified with it
}

// changesLeft reports whether k may change its key now, and if not, when
// it may again.
func (k *officeKey) changesLeft(now time.Time) (bool, time.Time) {
	n, oldest := 0, time.Time{}
	for _, t := range k.changes {
		if recent(now, t, keyOverlap) {
			if n == 0 {
				oldest = t
			}
			n++
		}
	}
	return n < maxKeyChanges, oldest.Add(keyOverlap)
}

func (p pastKey) held() time.Duration { return p.ended.Sub(p.since) }

// accepted returns the keys a request may verify with: the known key, the
// new one while a change is under way, and the past ones still accepted.
func (k *officeKey) accepted(now time.Time) []dearpost.HybridPublicKey {
	keys := []dearpost.HybridPublicKey{k.key}
	if k.next != nil && now.Before(k.nextUntil) {
		keys = append(keys, *k.next)
	}
	for _, p := range k.past {
		if now.Before(p.until) {
			keys = append(keys, p.key)
		}
	}
	return keys
}

// pastIndex returns the index of key among the past keys still accepted,
// or -1.
func (k *officeKey) pastIndex(key dearpost.HybridPublicKey, now time.Time) int {
	for i, p := range k.past {
		if now.Before(p.until) && p.key.Equal(key) {
			return i
		}
	}
	return -1
}

// due reports whether a known key is to be looked up again in the
// background.
func (k *officeKey) due(now time.Time, refresh time.Duration) bool {
	return (now.Sub(k.fetched) >= refresh || now.Before(k.fetched)) && !now.Before(k.retry)
}

type flight struct {
	done chan struct{}
	key  dearpost.HybridPublicKey
	err  error
}

// wait waits for the result of a lookup, at most d.
func (f *flight) wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-f.done:
		return f.err
	case <-t.C:
		return errLookupsBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Lookup errors.
var (
	errNoOffice    = errors.New("pushgw: no post office for this domain")
	errLookupsBusy = errors.New("pushgw: too many post office lookups")
)

// bill is what the lookups and failed signature checks a request causes
// are charged to: the networks of its connecting address, or, for a request
// with a valid ticket, the registrable domain of the ticket, so that the
// requests of a post office with a ticket cost its network nothing.
type bill interface {
	check(n float64, now time.Time) (bool, time.Duration)
	allow(n float64, now time.Time) (bool, time.Duration) // take n if there are
	charge(n float64, now time.Time)                      // take n, also below zero
	refund(n float64, now time.Time)
	key() string   // for lookups at once per payer
	payer() string // whose budget it is: checks under way are counted per payer
}

// netBill charges the networks of a connecting address.
type netBill struct {
	t    *tiered
	peer string
}

func (b netBill) check(n float64, now time.Time) (bool, time.Duration) {
	return b.t.check(b.peer, n, now)
}

func (b netBill) allow(n float64, now time.Time) (bool, time.Duration) {
	if ok, wait := b.t.check(b.peer, n, now); !ok {
		return false, wait
	}
	b.t.charge(b.peer, n, now)
	return true, 0
}

func (b netBill) charge(n float64, now time.Time) { b.t.charge(b.peer, n, now) }
func (b netBill) refund(n float64, now time.Time) { b.t.refund(b.peer, n, now) }
func (b netBill) key() string                     { return b.peer }
func (b netBill) payer() string                   { return "net:" + tierKeys(b.peer, b.t.v4Bits)[0] }

// domainBill charges the buckets of a post office's dom; kind names them
// ("ticket:", "unproven:").
type domainBill struct {
	l    *limiter
	d    dom
	kind string
}

func (b domainBill) check(n float64, now time.Time) (bool, time.Duration) {
	return b.l.checkDom(b.d, n, now)
}

func (b domainBill) allow(n float64, now time.Time) (bool, time.Duration) {
	return b.l.allowDom(b.d, n, now)
}

func (b domainBill) charge(n float64, now time.Time) { b.l.chargeDom(b.d, n, now) }
func (b domainBill) refund(n float64, now time.Time) { b.l.refundDom(b.d, n, now) }
func (b domainBill) key() string                     { return b.kind + b.d.unit() }

// payer is the registrable domain, also of a name under a private suffix,
// whose checks wake each other: what one of them gives back may let the
// other pass.
func (b domainBill) payer() string { return b.kind + b.d.group }

// prepaid is a bill of which a request paid one unit before its signature
// check: the lookups it causes use that unit first, and what is left of it
// goes back when the check ends.
type prepaid struct {
	bill
	left float64
}

func (p *prepaid) check(n float64, now time.Time) (bool, time.Duration) {
	if n <= p.left {
		return true, 0
	}
	return p.bill.check(n-p.left, now)
}

func (p *prepaid) allow(n float64, now time.Time) (bool, time.Duration) {
	if ok, wait := p.check(n, now); !ok {
		return false, wait
	}
	p.charge(n, now)
	return true, 0
}

func (p *prepaid) charge(n float64, now time.Time) {
	use := min(n, p.left)
	p.left -= use
	if n > use {
		p.bill.charge(n-use, now)
	}
}

// lookupLimitedError: the network of the connecting address, or the
// registrable domain looked up, has used up its lookups for now; it may
// try again after wait.
type lookupLimitedError struct{ wait time.Duration }

func (e lookupLimitedError) Error() string {
	return "pushgw: post office lookups used up for now"
}

const (
	negativeTTL     = time.Minute
	pendingTTL      = time.Hour
	peerFailLimit   = 8              // failed lookups per registrable domain and address within negativeTTL
	savedEvery      = 24 * time.Hour // how often the time of use is saved; keep is far longer
	fullLogInterval = 10 * time.Minute
	// refetchEvery: a known domain is looked up after a bad signature at
	// most this often.
	refetchEvery = 10 * time.Minute
	// knownQueueWait and maxKnownQueue bound the background lookups that
	// wait for a slot.
	knownQueueWait = 30 * time.Second
	maxKnownQueue  = 1024
	// minLookupCharge is the least lookup time, in seconds, charged for one
	// lookup of a known post office.
	minLookupCharge = 0.25
	// keyOverlap: after a change of key, the old key stays accepted this
	// long.
	keyOverlap = 7 * 24 * time.Hour
	// maxPastKeys: past keys accepted at once.
	maxPastKeys = 2
	// maxKeyChanges: changes of key a domain may make within keyOverlap;
	// going back to a past key is none.
	maxKeyChanges = 2
)

func newOfficeKeys(r OfficeResolver, store OfficeStore, now func() time.Time, log *slog.Logger, lim officeLimits) *officeKeys {
	return &officeKeys{
		resolver:    r,
		store:       store,
		now:         now,
		log:         log,
		lim:         lim,
		poolNew:     newLookupPool(lim.newSlots),
		poolKnown:   newLookupPool(lim.knownSlots),
		poolRefetch: newLookupPool(lim.refetchSlots),
		newRate:     newLimiter(lim.newPerHour, lim.newBurst, 1),
		failRate:    newLimiter(lim.failPerHour, lim.newBurst, 1),
		newGroup:    newLimiter(lim.groupPerHour, newGroupBurst(lim.groupPerHour), 100_000),
		nets:        newTiered(lim.netPerHour, lim.netBurst, 24, maxNets),
		groupTime:   newLimiter(lim.groupSeconds, max(int(lim.groupSeconds/2), 1), max(lim.max, 1024)),
		neg:         newExpiringSet(lim.maxPending*16, negativeTTL),
		fails:       newFailCounter(1<<16, peerFailLimit, negativeTTL),
		known:       map[string]*officeKey{},
		lru:         list.New(),
		perGroup:    map[string]int{},
		groupSeen:   map[string]time.Time{},
		proof:       map[string]*groupProof{},
		devices:     map[[8]byte]string{},
		pending:     map[string]*officeKey{},
		pendingQ:    list.New(),
		flights:     map[string]*flight{},
		dirty:       map[string]bool{},
		removed:     map[string]bool{},
		keyWarned:   map[string]*keyWarning{},
	}
}

// load fills the table of known keys from the store, and deletes from it
// the keys that are not kept.
func (c *officeKeys) load() error {
	if c.store == nil {
		return nil
	}
	saved, err := c.store.LoadOffices()
	if err != nil {
		return err
	}
	now := c.now()
	sort.Slice(saved, func(i, j int) bool { return saved[i].LastUsed > saved[j].LastUsed })
	defer c.save()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range saved {
		used := time.Unix(s.LastUsed, 0)
		d := domOf(s.Domain)
		var key dearpost.HybridPublicKey
		if len(c.known) >= c.lim.max || c.groupFullLocked(d) || now.Sub(used) >= c.lim.forget || dearpost.Unmarshal(s.Key, &key) != nil {
			c.removed[s.Domain] = true
			continue
		}
		k := &officeKey{domain: s.Domain, dom: d, key: key, since: time.Unix(s.Since, 0), fetched: time.Unix(s.Fetched, 0), until: time.Unix(s.ValidUntil, 0), used: used, saved: used, keyUsed: used}
		if s.KeyUsed > 0 {
			k.keyUsed = time.Unix(s.KeyUsed, 0)
		}
		if s.FirstSeen > 0 {
			k.firstSeen = time.Unix(s.FirstSeen, 0)
		}
		for _, sp := range s.Past {
			var pk dearpost.HybridPublicKey
			if until := time.Unix(sp.Until, 0); now.Before(until) && dearpost.Unmarshal(sp.Key, &pk) == nil {
				k.past, _ = keepPast(k.past, pastKey{key: pk, since: time.Unix(sp.Since, 0), ended: time.Unix(sp.Ended, 0), until: until, used: time.Unix(sp.Used, 0)})
			}
		}
		for _, t := range s.Changes {
			if t := time.Unix(t, 0); recent(now, t, keyOverlap) && len(k.changes) < maxKeyChanges {
				k.changes = append(k.changes, t)
			}
		}
		if (s.ProofDevices > 0 || s.ProofDays > 0) && (d.name == "" || s.ProofOfName) {
			p := c.proof[d.unit()]
			if p == nil {
				p = &groupProof{}
				c.proof[d.unit()] = p
			}
			p.devices = max(p.devices, int(min(s.ProofDevices, proofDevices)))
			p.days = max(p.days, int(min(s.ProofDays, proofDays)))
			p.lastDay = max(p.lastDay, s.ProofDay)
		}
		k.elem = c.lru.PushBack(k) // saved is sorted by use, most recent first
		c.known[s.Domain] = k
		c.addToGroupLocked(k)
	}
	return nil
}

// groupFullLocked reports whether d has as many known keys as it may:
// maxPerGroup per registrable domain, and a namePart-th of that per name
// under a private suffix.
func (c *officeKeys) groupFullLocked(d dom) bool {
	return c.perGroup[d.group] >= c.lim.maxPerGroup ||
		d.name != "" && c.perGroup[d.nameKey()] >= max(1, c.lim.maxPerGroup/namePart)
}

// addToGroupLocked counts the known key k in its registrable domain, and
// in its name under a private suffix.
func (c *officeKeys) addToGroupLocked(k *officeKey) {
	c.perGroup[k.dom.group]++
	if k.dom.name != "" {
		c.perGroup[k.dom.nameKey()]++
	}
	u := k.dom.unit()
	if t, ok := c.groupSeen[u]; !ok || k.firstSeen.Before(t) {
		c.groupSeen[u] = k.firstSeen
	}
}

// A registrable domain is established once it has had known post offices
// for establishedAge and push services accepted its pushes to proofDevices
// devices, on proofDays days.
const (
	establishedAge = 7 * 24 * time.Hour
	proofDevices   = 3
	proofDays      = 3
)

// groupProof counts the pushes of a registrable domain that a push service
// accepted: the devices and the days, up to what established needs. It
// never says which devices: seen holds keyed hashes of the ones counted,
// in memory only. A device counts for one registrable domain only, the
// first that reached it (officeKeys.devices), so that the devices of a few
// users cannot make many domains established. After a restart a device
// may count once more, also for another domain.
type groupProof struct {
	devices, days int
	lastDay       int64 // the last day counted, in days since 1970
	seen          [][8]byte
}

func (p *groupProof) proven() bool {
	return p != nil && p.devices >= proofDevices && p.days >= proofDays
}

// established reports whether the registrable domain of d (its name,
// under a private suffix) has had a known post office for establishedAge,
// and its post offices reached devices on a few days. Those of new domains
// share a capped part of the gateway (fairSlots, Listener), so that
// domains made for the purpose cannot crowd out the post offices it has
// long served: a domain costs money and a week, and reaching devices takes
// real users. A name under a private suffix costs nothing, so it proves
// itself, whatever other names there did.
func (c *officeKeys) established(d dom, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	u := d.unit()
	t, ok := c.groupSeen[u]
	return ok && now.Sub(t) >= establishedAge && c.proof[u].proven()
}

// countEstablished returns the number of established registrable domains:
// established names under one private suffix count once, as the suffix.
func (c *officeKeys) countEstablished(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	groups := map[string]struct{}{}
	for u, t := range c.groupSeen {
		if now.Sub(t) >= establishedAge && c.proof[u].proven() {
			groups[unitGroup(u)] = struct{}{}
		}
	}
	return len(groups)
}

// delivered records that a push service accepted a push that the post
// office domain, of d, asked for, to the device whose keyed token hash is
// device.
func (c *officeKeys) delivered(domain string, d dom, device [16]byte, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	u := d.unit()
	if c.perGroup[u] == 0 {
		return // not known: nothing to prove
	}
	p := c.proof[u]
	if p == nil {
		p = &groupProof{}
		c.proof[u] = p
	}
	if p.proven() {
		return
	}
	h := [8]byte(device[:8])
	owner, owned := c.devices[h]
	if owned && owner != u {
		return // it counts for another domain, also its days
	}
	changed := false
	if !owned && p.devices < proofDevices {
		p.devices++
		p.seen = append(p.seen, h)
		c.devices[h] = u
		changed = true
	}
	if day := now.Unix() / 86400; day > p.lastDay && p.days < proofDays {
		p.days, p.lastDay = p.days+1, day
		changed = true
	}
	if _, ok := c.dirty[domain]; changed && !ok && c.known[domain] != nil {
		c.dirty[domain] = false
	}
}

// isKnown reports whether a request of domain verified before and its key
// is kept.
func (c *officeKeys) isKnown(domain string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.known[domain] != nil
}

// keys returns the keys to check a request of domain with. A first-time
// lookup is charged to b.
func (c *officeKeys) keys(ctx context.Context, domain string, b bill) ([]dearpost.HybridPublicKey, error) {
	now := c.now()
	c.mu.Lock()
	if k := c.known[domain]; k != nil {
		if now.Before(k.until) {
			if k.due(now, c.lim.refresh) {
				c.startKnownLocked(k, now) // requests go on with the keys they have
			}
			keys := k.accepted(now)
			c.mu.Unlock()
			return keys, nil
		}
		// Its descriptor ended: the key is used again only once a lookup
		// brought a valid descriptor.
		f, err := c.startKnownLocked(k, now)
		c.mu.Unlock()
		if err == nil {
			err = f.wait(ctx, c.lim.wait+c.lim.timeout)
		}
		if err != nil {
			return nil, err
		}
		// The resolver checked the descriptor, its validity too.
		return c.acceptedAfter(domain, f), nil
	}
	if k := c.pending[domain]; k != nil && now.Before(k.until) && recent(now, k.fetched, pendingTTL) {
		key := k.key
		c.mu.Unlock()
		return []dearpost.HybridPublicKey{key}, nil
	}
	c.mu.Unlock()
	f, err := c.lookup(ctx, domain, b, c.poolNew, true, nil)
	if err != nil {
		return nil, err
	}
	return []dearpost.HybridPublicKey{f.key}, nil
}

// acceptedAfter returns the keys accepted for domain after the lookup f
// succeeded.
func (c *officeKeys) acceptedAfter(domain string, f *flight) []dearpost.HybridPublicKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	if k := c.known[domain]; k != nil {
		return k.accepted(c.now())
	}
	return []dearpost.HybridPublicKey{f.key}
}

// recent reports whether t is at most d before now, and not after it.
func recent(now, t time.Time, d time.Duration) bool {
	return !now.Before(t) && now.Sub(t) < d
}

// refetch looks the key of domain up again because a request did not
// verify with the one the gateway has: the post office may have changed
// it. Anyone can send such a request, so for a known domain it happens at
// most once every refetchEvery, never soon after any other lookup of it,
// and in a pool of its own. The lookup is charged to b. It returns the keys
// accepted after the lookup; the known key is among them.
func (c *officeKeys) refetch(ctx context.Context, domain string, b bill) ([]dearpost.HybridPublicKey, error) {
	now := c.now()
	c.mu.Lock()
	if k := c.known[domain]; k != nil {
		if recent(now, k.fetched, refetchEvery) || recent(now, k.refetched, refetchEvery) {
			c.mu.Unlock()
			return nil, errNoOffice
		}
		c.mu.Unlock()
		f, err := c.lookup(ctx, domain, b, c.poolRefetch, false, func() { k.refetched = now })
		if err != nil {
			return nil, err
		}
		return c.acceptedAfter(domain, f), nil
	}
	p := c.pending[domain]
	fresh := p != nil && recent(now, p.fetched, negativeTTL)
	c.mu.Unlock()
	if fresh {
		return nil, errNoOffice
	}
	f, err := c.lookup(ctx, domain, b, c.poolNew, true, nil)
	if err != nil {
		return nil, err
	}
	return []dearpost.HybridPublicKey{f.key}, nil
}

// confirm records that a request of domain verified with key. A key looked
// up for the first time becomes known here.
func (c *officeKeys) confirm(domain string, key dearpost.HybridPublicKey) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if k := c.known[domain]; k != nil {
		switch i := k.pastIndex(key, now); {
		case key.Equal(k.key):
			k.keyUsed = now
		case k.next != nil && now.Before(k.nextUntil) && key.Equal(*k.next):
			c.changeKeyLocked(k, now)
		case i >= 0:
			// It still signs with a key it had: perhaps the change was not
			// its own. See what the domain publishes now.
			if !recent(now, k.fetched, refetchEvery) {
				c.startKnownLocked(k, now)
			}
			if !recent(now, k.past[i].used, savedEvery) {
				c.dirty[domain] = true // its time of use, at least daily
			}
			past := slices.Clone(k.past)
			past[i].used = now
			k.past = past
		default:
			return
		}
		k.used = now
		c.lru.MoveToFront(k.elem)
		if _, ok := c.dirty[domain]; !ok && (now.Sub(k.saved) >= savedEvery || now.Before(k.saved)) {
			c.dirty[domain] = false
		}
		return
	}
	p := c.pending[domain]
	if p == nil || !p.key.Equal(key) {
		return
	}
	// Until it can become known, it stays pending: it is looked up again
	// once an hour.
	if c.groupFullLocked(p.dom) {
		if now.Sub(c.groupLogged) >= fullLogInterval {
			c.groupLogged = now
			c.log.Warn("a registrable domain has as many known post offices as -max-offices-per-domain allows (a quarter of that a name under a private suffix); its further post offices need a lookup an hour. Raise the limit if it runs that many",
				"domain", p.dom.String(), "max", c.lim.maxPerGroup)
		}
		return
	}
	if !c.makeRoomLocked(now) {
		if now.Sub(c.fullLogged) >= fullLogInterval {
			c.fullLogged = now
			c.log.Warn("the table of known post offices is full of recently used keys; new post offices need a lookup an hour until one goes idle. Raise -max-offices",
				"max", c.lim.max)
		}
		return
	}
	c.dropPendingLocked(p)
	p.used, p.since, p.firstSeen, p.keyUsed = now, now, now, now
	p.elem = c.lru.PushFront(p)
	c.known[domain] = p
	c.addToGroupLocked(p)
	c.dirty[domain] = true
	delete(c.removed, domain) // evicted and back before the next save
}

// changeKeyLocked makes the new key of k, which a request verified with,
// its key, in memory and in the store. The key it had joins the past keys,
// accepted for keyOverlap (keepPast). If the new key is a past key coming
// back, the keys that were current after it go at once, and so do the
// changes that made them current: they are undone, so they do not count
// against the changes the office may make (maxKeyChanges).
func (c *officeKeys) changeKeyLocked(k *officeKey, now time.Time) {
	old, oldUsed, next := k.key, k.keyUsed, *k.next
	k.next = nil
	c.dirty[k.domain] = true
	k.keyUsed = now
	if i := k.pastIndex(next, now); i >= 0 {
		back := k.past[i]
		past := make([]pastKey, 0, len(k.past))
		dropped := []string{fingerprint(old)}
		for j, p := range k.past {
			switch {
			case j == i:
			case p.since.After(back.since):
				dropped = append(dropped, fingerprint(p.key))
			default:
				past = append(past, p)
			}
		}
		// The changes from it onwards made the keys just dropped current:
		// a key changes at the moment the one before it ended.
		changes := make([]time.Time, 0, len(k.changes))
		for _, t := range k.changes {
			if t.Before(back.ended) {
				changes = append(changes, t)
			}
		}
		// It counts as current for as long as it was before.
		k.key, k.since, k.past, k.changes = next, now.Add(-back.held()), past, changes
		c.keyWarn(k.dom, slog.LevelWarn, now, "a known post office went back to an earlier domain key: a request verified with it, and the domain publishes it again. The keys it had after that one are no longer accepted",
			"office", k.domain, "key", fingerprint(next), "dropped_keys", strings.Join(dropped, ","))
		return
	}
	past := make([]pastKey, 0, maxPastKeys+1)
	for _, p := range k.past {
		if now.Before(p.until) {
			past = append(past, p)
		}
	}
	past, dropped := keepPast(past, pastKey{key: old, since: k.since, ended: now, until: now.Add(keyOverlap), used: oldUsed})
	changes := []time.Time{}
	for _, t := range k.changes {
		if recent(now, t, keyOverlap) {
			changes = append(changes, t)
		}
	}
	k.key, k.since, k.past, k.changes = next, now, past, append(changes, now)
	c.keyWarn(k.dom, slog.LevelWarn, now, "a known post office changed its domain key: a request verified with the new key it publishes. The keys it had stay accepted for a week, in case the change was not the office's own",
		"office", k.domain, "key", fingerprint(next), "old_key", fingerprint(old), "dropped_key", dropped)
}

// keepPast adds p to the past keys, a new slice. Of more than maxPastKeys,
// the one that verified a request least recently goes, so that a key the
// post office still signs with is kept, however briefly it was current; it
// returns the fingerprint of the one that went, if any.
func keepPast(past []pastKey, p pastKey) ([]pastKey, string) {
	past = append(slices.Clone(past), p)
	if len(past) <= maxPastKeys {
		return past, ""
	}
	lru := 0
	for j, q := range past {
		if q.used.Before(past[lru].used) || q.used.Equal(past[lru].used) && q.held() < past[lru].held() {
			lru = j
		}
	}
	dropped := fingerprint(past[lru].key)
	return slices.Delete(past, lru, lru+1), dropped
}

// keyWarning throttles the warnings about domain keys of one registrable
// domain (or name under a private suffix), at one level.
type keyWarning struct {
	domain     string
	level      slog.Level
	last       time.Time
	suppressed int
}

// Key warnings: at most one a minute per registrable domain; the next one,
// or flushKeyWarnings once the minute is over, says how many were left
// out. At most maxKeyWarned domains are tracked.
const (
	keyWarnEvery = time.Minute
	maxKeyWarned = 4096
)

// keyWarn logs a message about the domain key of a post office of d, at
// most once every keyWarnEvery for that registrable domain (or name under
// a private suffix) and level.
func (c *officeKeys) keyWarn(d dom, level slog.Level, now time.Time, msg string, args ...any) {
	key := d.unit() + "\x00" + level.String()
	w := c.keyWarned[key]
	if w != nil && recent(now, w.last, keyWarnEvery) {
		w.suppressed++
		return
	}
	if w == nil {
		if len(c.keyWarned) >= maxKeyWarned {
			c.flushKeyWarningsLocked(now)
			if len(c.keyWarned) >= maxKeyWarned {
				for _, old := range c.keyWarned {
					old.flush(c.log)
				}
				clear(c.keyWarned)
			}
		}
		w = &keyWarning{domain: d.String(), level: level}
		c.keyWarned[key] = w
	}
	if w.suppressed > 0 {
		args = append(args, "left_out", w.suppressed)
	}
	w.last, w.suppressed = now, 0
	c.log.Log(context.Background(), level, msg, args...)
}

// flush logs how many warnings w left out, if any.
func (w *keyWarning) flush(log *slog.Logger) {
	if w.suppressed > 0 {
		log.Log(context.Background(), w.level, "further messages about the domain keys of a registrable domain were left out", "domain", w.domain, "left_out", w.suppressed)
		w.suppressed = 0
	}
}

// flushKeyWarnings logs the warnings left out whose minute is over, so
// that none goes unsaid when no further one comes, and forgets the
// domains with none.
func (c *officeKeys) flushKeyWarnings(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.flushKeyWarningsLocked(now)
}

func (c *officeKeys) flushKeyWarningsLocked(now time.Time) {
	for k, w := range c.keyWarned {
		if !recent(now, w.last, keyWarnEvery) {
			w.flush(c.log)
			delete(c.keyWarned, k)
		}
	}
}

func fingerprint(k dearpost.HybridPublicKey) string { return dearpost.B64(k.Fingerprint()) }

// makeRoomLocked makes room for one more known key, evicting the least
// recently used one only if it has not been used within keep.
func (c *officeKeys) makeRoomLocked(now time.Time) bool {
	if len(c.known) < c.lim.max {
		return true
	}
	back := c.lru.Back()
	if back == nil {
		return false
	}
	if k := back.Value.(*officeKey); now.Sub(k.used) >= c.lim.keep {
		c.dropKnownLocked(k)
		return true
	}
	return false
}

// dropKnownLocked forgets a known key, here and in the store.
func (c *officeKeys) dropKnownLocked(k *officeKey) {
	c.lru.Remove(k.elem)
	delete(c.known, k.domain)
	decr(c.perGroup, k.dom.group)
	if k.dom.name != "" {
		decr(c.perGroup, k.dom.nameKey())
	}
	if u := k.dom.unit(); c.perGroup[u] == 0 {
		delete(c.groupSeen, u)
		if p := c.proof[u]; p != nil {
			for _, h := range p.seen {
				if c.devices[h] == u {
					delete(c.devices, h)
				}
			}
		}
		delete(c.proof, u)
	}
	delete(c.dirty, k.domain)
	c.removed[k.domain] = true
}

func (c *officeKeys) dropPendingLocked(p *officeKey) {
	c.pendingQ.Remove(p.elem)
	delete(c.pending, p.domain)
}

// lookup looks domain up for a request whose lookups are charged to b, in
// pool p, or waits for a lookup of it under way. first: a first-time
// lookup, which also spends the global rate and counts its failures per
// payer.
func (c *officeKeys) lookup(ctx context.Context, domain string, b bill, p *lookupPool, first bool, onStart func()) (*flight, error) {
	od := domOf(domain)
	peer := b.key()
	failKey := od.group + "\x00" + peer
	c.mu.Lock()
	if f := c.flights[domain]; f != nil {
		c.mu.Unlock()
		return f, f.wait(ctx, c.lim.wait+c.lim.timeout)
	}
	now := c.now()
	if c.neg.has(domain, now) || first && c.fails.blocked(failKey, now) {
		c.mu.Unlock()
		return nil, errNoOffice
	}
	if p.busy(od) || p.peers[peer] >= c.lim.perPeer {
		c.mu.Unlock()
		return nil, errLookupsBusy
	}
	if ok, wait := b.check(1, now); !ok {
		c.mu.Unlock()
		return nil, lookupLimitedError{wait}
	}
	p.peers[peer]++
	p.add(od)
	c.mu.Unlock()

	fail := func(err error) (*flight, error) {
		c.mu.Lock()
		p.release(od, peer)
		c.mu.Unlock()
		return nil, err
	}
	timer := time.NewTimer(c.lim.wait)
	select {
	case p.slots <- struct{}{}:
		timer.Stop()
	case <-timer.C:
		return fail(errLookupsBusy)
	case <-ctx.Done():
		timer.Stop()
		return fail(ctx.Err())
	}

	c.mu.Lock()
	if f := c.flights[domain]; f != nil {
		// Someone started the same lookup while we waited for a slot.
		<-p.slots
		p.release(od, peer)
		c.mu.Unlock()
		return f, f.wait(ctx, c.lim.wait+c.lim.timeout)
	}
	// The budgets are spent only by a lookup that runs: first the
	// network's and the registrable domain's, then the global rate behind
	// them.
	now = c.now()
	ok, wait := b.check(1, now)
	var err error = lookupLimitedError{wait}
	if ok && first {
		if ok, wait = c.newGroup.checkDom(od, 1, now); !ok {
			err = lookupLimitedError{wait}
		} else if ok, _ = c.newRate.allow("", 1, now); !ok {
			err = errLookupsBusy
		}
	}
	if !ok {
		<-p.slots
		p.release(od, peer)
		c.mu.Unlock()
		return nil, err
	}
	b.charge(1, now)
	if first {
		c.newGroup.chargeDom(od, 1, now)
	}
	if onStart != nil {
		onStart()
	}
	f := &flight{done: make(chan struct{})}
	c.flights[domain] = f
	c.mu.Unlock()

	d, err := c.fetch(ctx, domain)

	c.mu.Lock()
	defer c.mu.Unlock()
	<-p.slots
	p.release(od, peer)
	delete(c.flights, domain)
	now = c.now()
	if err == nil {
		c.setLocked(domain, d, now)
		f.key = d.DomainKey
	} else {
		f.err = errNoOffice
		c.neg.add(domain, now)
		b.charge(float64(c.lim.failCost-1), now)
		if first {
			c.fails.add(failKey, now)
			// A failure draws on its own bucket while it lasts, and
			// gives back what it took of the one for new post offices.
			if ok, _ := c.failRate.allow("", 1, now); ok {
				c.newRate.refund("", 1, now)
			}
		}
	}
	close(f.done)
	return f, f.err
}

// startKnownLocked starts a lookup of a known post office in the
// background, or returns the lookup of its domain under way. The lookup
// waits in a bounded queue for a slot of poolKnown. c.mu is held.
func (c *officeKeys) startKnownLocked(k *officeKey, now time.Time) (*flight, error) {
	if f := c.flights[k.domain]; f != nil {
		return f, nil
	}
	if now.Before(k.retry) {
		return nil, errNoOffice
	}
	if c.poolKnown.busy(k.dom) || c.queued >= maxKnownQueue {
		return nil, errLookupsBusy
	}
	if ok, wait := c.groupTime.checkDom(k.dom, minLookupCharge, now); !ok {
		return nil, lookupLimitedError{wait}
	}
	c.poolKnown.add(k.dom)
	c.queued++
	f := &flight{done: make(chan struct{})}
	c.flights[k.domain] = f
	domain, od := k.domain, k.dom
	c.bg.Go(func() { c.runKnown(domain, od, f) })
	return f, nil
}

// runKnown runs a lookup started by startKnownLocked.
func (c *officeKeys) runKnown(domain string, od dom, f *flight) {
	timer := time.NewTimer(knownQueueWait)
	got := false
	select {
	case c.poolKnown.slots <- struct{}{}:
		got = true
	case <-timer.C:
	}
	timer.Stop()
	c.mu.Lock()
	c.queued--
	c.mu.Unlock()

	var d dearpost.OfficeDescriptor
	var err error = errLookupsBusy
	var took time.Duration
	if got {
		start := time.Now()
		d, err = c.fetch(context.Background(), domain)
		took = time.Since(start)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if got {
		<-c.poolKnown.slots
		// The lookup time of the registrable domain, at least a quarter
		// of a second, so many quick lookups count too.
		c.groupTime.chargeDom(od, max(took.Seconds(), minLookupCharge), c.now())
	}
	c.poolKnown.release(od, "")
	delete(c.flights, domain)
	now := c.now()
	switch {
	case err == nil:
		c.setLocked(domain, d, now)
		f.key = d.DomainKey
	case got:
		if k := c.known[domain]; k != nil {
			k.retry = now.Add(negativeTTL)
		}
		f.err = errNoOffice
	default:
		f.err = errLookupsBusy // try again with a later request
	}
	close(f.done)
}

func (c *officeKeys) fetch(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error) {
	// The lookup outlives the request that started it: others may wait for
	// it. It is bounded by its own timeout.
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.lim.timeout)
	defer cancel()
	c.resolver.Forget(domain)
	d, err := c.resolver.Descriptor(lctx, domain)
	c.resolver.Forget(domain) // the key is kept here, nothing else
	return d, err
}

// setLocked keeps a looked-up key: for a known post office, a key other
// than its own becomes the new key it may change to; otherwise the key is
// pending.
func (c *officeKeys) setLocked(domain string, d dearpost.OfficeDescriptor, now time.Time) {
	until := time.Unix(int64(min(d.ValidUntil, 1<<62)), 0)
	if k := c.known[domain]; k != nil {
		k.fetched, k.until, k.retry = now, until, time.Time{}
		ok, after := k.changesLeft(now)
		switch {
		case d.DomainKey.Equal(k.key):
			k.next = nil // published for a while and no more: not a change
		case k.next != nil && now.Before(k.nextUntil) && d.DomainKey.Equal(*k.next):
		case !ok && k.pastIndex(d.DomainKey, now) < 0:
			k.next = nil
			c.keyWarn(k.dom, slog.LevelWarn, now, "a known post office publishes another new domain key, after two changes within a week; it is refused until a week after the first of them. If the office's operator did not change the key, the domain's DNS or web server may be in other hands",
				"office", domain, "key", fingerprint(d.DomainKey), "known_key", fingerprint(k.key), "refused_until", after.UTC().Format(time.RFC3339))
		default:
			next := d.DomainKey
			k.next, k.nextUntil = &next, now.Add(pendingTTL)
			// Not a change yet: only a request that verifies with it is.
			c.keyWarn(k.dom, slog.LevelInfo, now, "a known post office publishes a new domain key; it is accepted besides the known one, which it replaces once a request verifies with it",
				"office", domain, "key", fingerprint(next), "known_key", fingerprint(k.key))
		}
		if _, ok := c.dirty[domain]; !ok {
			c.dirty[domain] = false
		}
		return
	}
	if p := c.pending[domain]; p != nil {
		p.key, p.fetched, p.until = d.DomainKey, now, until
		c.pendingQ.MoveToBack(p.elem)
		return
	}
	if len(c.pending) >= c.lim.maxPending {
		c.dropPendingLocked(c.pendingQ.Front().Value.(*officeKey))
	}
	p := &officeKey{domain: domain, dom: domOf(domain), key: d.DomainKey, fetched: now, until: until}
	p.elem = c.pendingQ.PushBack(p)
	c.pending[domain] = p
}

// cleanup drops expired state.
func (c *officeKeys) cleanup(now time.Time) {
	c.flushKeyWarnings(now)
	c.neg.cleanup(now)
	c.fails.cleanup(now)
	c.nets.cleanup(now)
	c.groupTime.cleanup(now)
	c.newGroup.cleanup(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pending {
		if !now.Before(p.until) || now.Sub(p.fetched) >= pendingTTL {
			c.dropPendingLocked(p)
		}
	}
	for e := c.lru.Back(); e != nil; {
		k := e.Value.(*officeKey)
		if now.Sub(k.used) < c.lim.forget {
			break // the rest were used later
		}
		e = e.Prev()
		c.dropKnownLocked(k)
	}
}

// save writes changed known keys to the store. The keys are encoded
// outside the lock; an entry whose key did not change only gets its times
// updated.
func (c *officeKeys) save() error {
	if c.store == nil {
		return nil
	}
	type change struct {
		domain  string
		k       officeKey
		withKey bool
		proof   groupProof
	}
	c.mu.Lock()
	changes := make([]change, 0, len(c.dirty))
	for d, withKey := range c.dirty {
		k := c.known[d]
		ch := change{domain: d, k: *k, withKey: withKey}
		if p := c.proof[k.dom.unit()]; p != nil {
			ch.proof = groupProof{devices: p.devices, days: p.days, lastDay: p.lastDay}
		}
		changes = append(changes, ch)
		k.saved = k.used
	}
	del := make([]string, 0, len(c.removed))
	for d := range c.removed {
		del = append(del, d)
	}
	clear(c.dirty)
	clear(c.removed)
	c.mu.Unlock()
	if len(changes) == 0 && len(del) == 0 {
		return nil
	}
	put := make([]StoredOffice, len(changes))
	for i, ch := range changes {
		put[i] = StoredOffice{Domain: ch.domain, ValidUntil: ch.k.until.Unix(), Fetched: ch.k.fetched.Unix(), LastUsed: ch.k.used.Unix(), KeyUsed: ch.k.keyUsed.Unix(),
			ProofDevices: int64(ch.proof.devices), ProofDays: int64(ch.proof.days), ProofDay: ch.proof.lastDay, ProofOfName: true}
		if ch.withKey {
			put[i].Key, put[i].Since = dearpost.MustMarshal(ch.k.key), ch.k.since.Unix()
			if !ch.k.firstSeen.IsZero() {
				put[i].FirstSeen = ch.k.firstSeen.Unix()
			}
			for _, p := range ch.k.past {
				put[i].Past = append(put[i].Past, StoredPastKey{Key: dearpost.MustMarshal(p.key), Since: p.since.Unix(), Ended: p.ended.Unix(), Until: p.until.Unix(), Used: p.used.Unix()})
			}
			for _, t := range ch.k.changes {
				put[i].Changes = append(put[i].Changes, t.Unix())
			}
		}
	}
	err := c.store.SaveOffices(put, del)
	if err != nil {
		c.mu.Lock()
		for _, ch := range changes {
			if k := c.known[ch.domain]; k != nil {
				c.dirty[ch.domain] = c.dirty[ch.domain] || ch.withKey
				k.saved = time.Time{}
			}
		}
		for _, d := range del {
			if c.known[d] == nil {
				c.removed[d] = true
			}
		}
		c.mu.Unlock()
	}
	return err
}

func (c *officeKeys) size() (known, pending int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.known), len(c.pending)
}

// failCounter counts failures per key within a window; a key with limit
// failures is blocked until the window ends. It is bounded: when full, an
// arbitrary entry makes room.
type failCounter struct {
	mu     sync.Mutex
	max    int
	limit  int
	window time.Duration
	m      map[string]*failWindow
}

type failWindow struct {
	n     int
	until time.Time
}

func newFailCounter(max, limit int, window time.Duration) *failCounter {
	return &failCounter{max: max, limit: limit, window: window, m: map[string]*failWindow{}}
}

func (f *failCounter) add(key string, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.m[key]
	if w == nil || !now.Before(w.until) {
		if w == nil && len(f.m) >= f.max {
			for k := range f.m {
				delete(f.m, k)
				break
			}
		}
		w = &failWindow{until: now.Add(f.window)}
		f.m[key] = w
	}
	w.n++
}

func (f *failCounter) blocked(key string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.m[key]
	return w != nil && w.n >= f.limit && now.Before(w.until)
}

func (f *failCounter) cleanup(now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, w := range f.m {
		if !now.Before(w.until) {
			delete(f.m, k)
		}
	}
}
