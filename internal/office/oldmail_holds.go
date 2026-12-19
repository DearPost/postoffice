package office

import (
	"sync"
	"time"
)

// Room for old email queued at a front mail server (PROTOCOL.md, section
// 12.7). The policy server checks room at the end of a message, with its
// real size, and reserves it until the front server hands the message over
// by LMTP, a few minutes later. Recipients it admits are remembered with
// the front server's queue id for as long as the front server may retry,
// so that the limits that apply to the sending network and to the hour are
// not applied a second time at LMTP: only the capacity of the cache can
// still defer the message. Both live in memory only and are bounded.

// roomHolds is cache room reserved for old email, per queued message and
// recipient, so that messages admitted at the same time cannot together
// take more room than there is. Past maxHolds, or past the cap of one
// client network, nothing more is reserved and the recipient waits.
type roomHolds struct {
	mu      sync.Mutex
	byKey   map[string]*roomHold
	perAddr map[string]map[string]struct{}
	perNet  map[string]int64
	total   int64
}

type roomHold struct {
	address string
	network string
	bytes   int64 // room in the cache
	sent    int64 // bytes the network sent, as its daily volume counts them
	expires time.Time
}

func newRoomHolds() *roomHolds {
	return &roomHolds{byKey: map[string]*roomHold{}, perAddr: map[string]map[string]struct{}{}, perNet: map[string]int64{}}
}

// reserve holds bytes of room for address under key until expires, for a
// message of sent bytes from network. The messages one client network has
// holds for stay within netCap together. A key that holds room already is
// renewed.
func (h *roomHolds) reserve(key, address, network string, bytes, sent, netCap int64, expires, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.releaseLocked(key)
	if len(h.byKey) >= maxHolds {
		h.cleanupLocked(now)
		if len(h.byKey) >= maxHolds {
			return false
		}
	}
	if network != "" && h.perNet[network]+sent > netCap {
		h.cleanupLocked(now)
		if h.perNet[network]+sent > netCap {
			return false
		}
	}
	h.byKey[key] = &roomHold{address: address, network: network, bytes: bytes, sent: sent, expires: expires}
	if h.perAddr[address] == nil {
		h.perAddr[address] = map[string]struct{}{}
	}
	h.perAddr[address][key] = struct{}{}
	if network != "" {
		h.perNet[network] += sent
	}
	h.total += bytes
	return true
}

// release gives a hold back; releasing it again does nothing.
func (h *roomHolds) release(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.releaseLocked(key)
}

func (h *roomHolds) releaseLocked(key string) {
	r := h.byKey[key]
	if r == nil {
		return
	}
	delete(h.byKey, key)
	h.total -= r.bytes
	if m := h.perAddr[r.address]; m != nil {
		delete(m, key)
		if len(m) == 0 {
			delete(h.perAddr, r.address)
		}
	}
	if r.network != "" {
		if h.perNet[r.network] -= r.sent; h.perNet[r.network] <= 0 {
			delete(h.perNet, r.network)
		}
	}
}

// bytes returns the size of a current hold, 0 if it is gone or expired.
func (h *roomHolds) bytes(key string, now time.Time) int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r := h.byKey[key]; r != nil && r.expires.After(now) {
		return r.bytes
	}
	return 0
}

// held returns the bytes held for address and for all addresses.
func (h *roomHolds) held(address string, now time.Time) (mine, all int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for key := range h.perAddr[address] {
		if r := h.byKey[key]; r.expires.After(now) {
			mine += r.bytes
		}
	}
	return mine, h.total
}

func (h *roomHolds) cleanup(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cleanupLocked(now)
}

func (h *roomHolds) cleanupLocked(now time.Time) {
	for key, r := range h.byKey {
		if !r.expires.After(now) {
			h.releaseLocked(key)
		}
	}
}

// admission is a message the policy server admitted at the end of data,
// by the front server's queue id: its admitted recipients and what was
// taken for them, given back if the message is refused after all.
type admission struct {
	network string
	bytes   float64             // bytes taken from the network's daily budget
	addrs   map[string]struct{} // admitted DearPost addresses
	expires time.Time
}

// admissions are the admitted messages, by keyed queue id.
type admissions struct {
	mu sync.Mutex
	m  map[string]*admission
}

func newAdmissions() *admissions { return &admissions{m: map[string]*admission{}} }

// add records an admitted message.
func (a *admissions) add(key string, ad *admission) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.m[key]; !ok && len(a.m) >= maxTrackedKeys {
		evictOldest(a.m, len(a.m)/10, func(ad *admission) time.Time { return ad.expires })
	}
	a.m[key] = ad
}

// has reports whether address was admitted for the message.
func (a *admissions) has(key, address string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ad := a.m[key]
	if ad == nil || !ad.expires.After(now) {
		return false
	}
	_, ok := ad.addrs[address]
	return ok
}

// knows reports whether the message was admitted for any address.
func (a *admissions) knows(key string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ad := a.m[key]
	return ad != nil && ad.expires.After(now)
}

// done forgets an address of a message once it is delivered or refused
// for good.
func (a *admissions) done(key, address string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ad := a.m[key]; ad != nil {
		delete(ad.addrs, address)
		if len(ad.addrs) == 0 {
			delete(a.m, key)
		}
	}
}

// take returns and forgets a message.
func (a *admissions) take(key string) *admission {
	a.mu.Lock()
	defer a.mu.Unlock()
	ad := a.m[key]
	delete(a.m, key)
	return ad
}

func (a *admissions) cleanup(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, ad := range a.m {
		if !ad.expires.After(now) {
			delete(a.m, k)
		}
	}
}

// instanceSet follows the messages a front Postfix is receiving, by its
// message instance, from RCPT to the end of data: their DearPost
// recipients, and whether they have others.
type instanceSet struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]*instance
}

type instance struct {
	others int      // recipients that are not DearPost addresses
	addrs  []string // DearPost addresses, each once
	at     time.Time
}

// maxInstanceRcpts bounds the DearPost recipients followed per message.
const maxInstanceRcpts = 1000

func newInstanceSet(ttl time.Duration) *instanceSet {
	return &instanceSet{ttl: ttl, m: map[string]*instance{}}
}

// add records a recipient of an instance: a DearPost address, or another
// recipient (address "").
func (s *instanceSet) add(key, address string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	in := s.m[key]
	if in == nil {
		if len(s.m) >= maxTrackedKeys {
			evictOldest(s.m, len(s.m)/10, func(in *instance) time.Time { return in.at })
		}
		in = &instance{at: now}
		s.m[key] = in
	}
	switch {
	case address == "":
		in.others++
	case len(in.addrs) >= maxInstanceRcpts:
		in.others++ // not followed: decided at LMTP
	default:
		for _, a := range in.addrs {
			if a == address {
				return
			}
		}
		in.addrs = append(in.addrs, address)
	}
}

// take returns and forgets an instance; nil if it is unknown or too old.
func (s *instanceSet) take(key string, now time.Time) *instance {
	s.mu.Lock()
	defer s.mu.Unlock()
	in := s.m[key]
	delete(s.m, key)
	if in == nil || now.Sub(in.at) > s.ttl {
		return nil
	}
	return in
}

func (s *instanceSet) cleanup(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, in := range s.m {
		if now.Sub(in.at) > s.ttl {
			delete(s.m, k)
		}
	}
}
