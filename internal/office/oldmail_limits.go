package office

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// The temporary limits of old email (PROTOCOL.md, sections 12.3 and 12.6).
// Each one is checked while the sender's server is connected, so that mail
// over a limit waits there and never piles up in the queue of a front mail
// server, and every refusal is counted by its limit (metrics.hitLimit), so
// that the operator learns that one is too small before people do. The
// counts live in memory under keyed hashes and are lost on a restart,
// which only makes the post office more lenient for a while; the share of
// all old email is charged in the database.

const (
	// networkPart: one client network may use a third of the hour of an
	// address, and of the bytes it may hold, so that a flood from one
	// network leaves the rest to everybody else.
	networkPart = 3
	// freePart: one address, or one sending site, may hold half of what is
	// free of the share of old email. Alone it takes at most a third of
	// the share, and eight together leave a fifth of it free. A fixed
	// number would refuse a big provider while most of the share is empty,
	// or let a few networks fill it.
	freePart = 2
	// Recipients that do not exist, per day and all at once. One sender
	// that guesses is stopped first, on its own, so that it does not close
	// a big provider's network to everybody who writes from there.
	missesPerSender = 10
	missesPerNet    = domainMissesPerDay
)

// mailSource names where old email comes from, as keyed hashes; empty when
// the client is unknown.
type mailSource struct {
	network string // IPv4 /32, IPv6 /64: the hour, and unknown recipients
	site    string // IPv4 /32, IPv6 /48: bytes, or one customer's /48 would count as 65536 networks
}

func (o *Office) sourceOf(ip netip.Addr) mailSource {
	if !ip.IsValid() {
		return mailSource{}
	}
	ip = ip.Unmap()
	return mailSource{
		network: keyedName(o.sec.memory, "network", smtpd.ClientNetwork(ip).String()),
		site:    keyedName(o.sec.memory, "site", smtpd.ClientSite(ip).String()),
	}
}

// mailTarget is an address that receives a message, with the keys of what
// is counted for it.
type mailTarget struct {
	to    string
	hour  string // its hourly number: the person's, or that of role mail
	share string // its share of old email: the person's; "" if nothing is stored here
	role  bool
}

// targetOf is the target of old email for an address here.
func (o *Office) targetOf(ctx context.Context, address string) mailTarget {
	key := o.oldMailKey(ctx, address)
	return mailTarget{to: address, hour: key, share: key}
}

// roleTarget is the target of role mail. It has an hour of its own: a
// flood of ordinary mail to the operator's address does not close
// abuse@ and postmaster@, nor the other way round.
func (o *Office) roleTarget(ctx context.Context) mailTarget {
	t := mailTarget{to: o.postmaster(ctx), hour: o.roleHour(""), role: true}
	if !o.roleMailAway() {
		t.share = o.oldMailKey(ctx, t.to)
	}
	return t
}

// roleHour is the key of the hourly number of role mail: of this post
// office's own (from ""), or of what the post office of the domain from
// forwards here.
func (o *Office) roleHour(from string) string {
	return keyedName(o.sec.memory, "role-mail", from)
}

// overLimit counts a refusal by the limit called name and returns it.
func (o *Office) overLimit(name string, r smtpd.Reply) *smtpd.Reply {
	o.metrics.hitLimit(name)
	return &r
}

// ----- the hour -----

// hourRoom checks, without counting, that t may get one more message from
// network now.
func (o *Office) hourRoom(t mailTarget, network string, now time.Time) *smtpd.Reply {
	if _, full := o.om.recipients.blocked(t.hour, now); full {
		if t.role {
			return o.overLimit("oldmail-role-hour", replyFlood)
		}
		return o.overLimit("oldmail-hour", replyFlood)
	}
	if network != "" {
		if _, full := o.om.netHours.blocked(network+t.hour, now); full {
			return o.overLimit("oldmail-network-hour", replyNetwork)
		}
	}
	return nil
}

// countFor counts a message of need bytes for t, and what its source may
// still send to t; giveFor gives it back. The bytes of the site for all
// addresses are counted apart, and those of the address when they are
// stored.
func (o *Office) countFor(t mailTarget, src mailSource, need int64, now time.Time) {
	o.om.recipients.allow(t.hour, now)
	if src.network != "" {
		o.om.netHours.allow(src.network+t.hour, now)
	}
	if src.site != "" && t.share != "" {
		o.om.siteBytes.add(src.site+t.share, need, now)
	}
}

func (o *Office) giveFor(t mailTarget, src mailSource, need int64) {
	o.om.recipients.refund(t.hour)
	if src.network != "" {
		o.om.netHours.refund(src.network + t.hour)
	}
	if src.site != "" && t.share != "" {
		o.om.siteBytes.give(src.site+t.share, need)
	}
}

// ----- the share -----

// oldMailFree is what is left of the share of all old email, counting what
// is charged until it expires and what is reserved, less own, the room
// reserved for this message.
func (o *Office) oldMailFree(ctx context.Context, own int64) (int64, error) {
	all, err := o.store.OldEmailBytes(ctx)
	if err != nil {
		return 0, err
	}
	_, held := o.om.holds.held("", o.cfg.Now())
	return o.oldEmailShare() - all - max(0, held-own), nil
}

// oldMailPart is the most one address or one site may hold while free
// bytes of the share are left (freePart), but always two messages of the
// largest size. A configured limit takes its place.
func (o *Office) oldMailPart(configured, free int64) int64 {
	if configured > 0 {
		return configured
	}
	return max(2*(o.om.cfg.MaxMessageBytes+envelopeOverhead), free/freePart)
}

// oldMailFits checks that need more bytes fit in the share of an address
// and of all old email. A message counts for its address until it
// expires, fetched or not, as it does for the share of all: a refusal
// never shows when the person's devices were there.
func (o *Office) oldMailFits(t mailTarget, need, own, free int64, now time.Time) *smtpd.Reply {
	held, _ := o.om.holds.held(t.to, now)
	mine := o.om.addrBytes.sum(t.share, now) + max(0, held-own)
	if mine+need > o.oldMailPart(o.om.cfg.AddressBytes, free) {
		return o.overLimit("oldmail-address-share", replyMailboxFull)
	}
	if need > free {
		return o.overLimit("oldmail-share", replyCacheFull)
	}
	return nil
}

// siteFits checks that a site may send need more bytes now.
func (o *Office) siteFits(site string, need, free int64, now time.Time) *smtpd.Reply {
	if site != "" && o.om.siteBytes.sum(site, now)+need > o.oldMailPart(o.om.cfg.NetworkBytes, free) {
		return o.overLimit("oldmail-network-share", replyNetwork)
	}
	return nil
}

// siteFitsAddress checks that a site may send need more bytes to t: a part
// of what t may hold (networkPart), and always one message.
func (o *Office) siteFitsAddress(site string, t mailTarget, need, free int64, now time.Time) *smtpd.Reply {
	if site == "" || t.share == "" {
		return nil
	}
	limit := max(o.om.cfg.MaxMessageBytes+envelopeOverhead, o.oldMailPart(o.om.cfg.AddressBytes, free)/networkPart)
	if o.om.siteBytes.sum(site+t.share, now)+need > limit {
		return o.overLimit("oldmail-network-address-share", replyNetwork)
	}
	return nil
}

// ----- unknown recipients -----

// harvesting reports whether a sender, or its network, tried so many
// recipients that do not exist that it waits for every address, so that
// the answers do not tell which exist.
func (o *Office) harvesting(src mailSource, from smtpd.Path, now time.Time) bool {
	if src.network == "" {
		return false
	}
	_, sender := o.om.senderMisses.blocked(o.senderKey(src, from), missesPerSender, now)
	_, network := o.om.netMisses.blocked(src.network, o.netMissLimit(src, now), now)
	return sender || network
}

// countRcpt counts a recipient that does not exist, or one that does: a
// network that writes to many real addresses, such as a big provider's,
// may also miss more, as another post office may (domainMissLimit).
func (o *Office) countRcpt(src mailSource, from smtpd.Path, res rcptResult, now time.Time) {
	switch {
	case src.network == "":
	case res.unknown:
		o.om.senderMisses.take(o.senderKey(src, from), missesPerSender, now)
		o.om.netMisses.take(src.network, o.netMissLimit(src, now), now)
	case res.to != "" && !res.role:
		if o.om.hitSeen.first(keyedName(o.sec.memory, "old-email-hit", src.network, res.to), now) {
			o.om.netHits.add(src.network, 1, now)
		}
	}
}

func (o *Office) netMissLimit(src mailSource, now time.Time) int {
	return missesPerNet + min(domainMissesMaxPlus, int(o.om.netHits.get(src.network, now)/5))
}

func (o *Office) senderKey(src mailSource, from smtpd.Path) string {
	return keyedName(o.sec.memory, "old-email-sender", src.network, strings.ToLower(from.Address()))
}

// ----- counting bytes -----

// rollingBytes sums bytes per key over a window, by the hour in which they
// came, so that a message stops counting when the cache's own charge of
// it ends (store/charges.go): at the first full hour after the window.
type rollingBytes struct {
	mu     sync.Mutex
	window time.Duration
	m      map[string]*byteHours
}

type byteHours struct {
	hours []hourBytes // oldest first
	last  time.Time
}

type hourBytes struct {
	end   int64 // Unix time at which they stop counting
	bytes int64
}

func newRollingBytes(window time.Duration) *rollingBytes {
	return &rollingBytes{window: window, m: map[string]*byteHours{}}
}

// sum returns the bytes of key that still count.
func (r *rollingBytes) sum(key string, now time.Time) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sumLocked(key, now)
}

func (r *rollingBytes) sumLocked(key string, now time.Time) int64 {
	b := r.m[key]
	if b == nil {
		return 0
	}
	for len(b.hours) > 0 && b.hours[0].end <= now.Unix() {
		b.hours = b.hours[1:]
	}
	var n int64
	for _, h := range b.hours {
		n += h.bytes
	}
	return n
}

// add counts n bytes for key, over any limit too.
func (r *rollingBytes) add(key string, n int64, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addLocked(key, n, now)
}

func (r *rollingBytes) addLocked(key string, n int64, now time.Time) {
	b := r.m[key]
	if b == nil {
		if len(r.m) >= maxTrackedKeys {
			evictOldest(r.m, len(r.m)/10, func(b *byteHours) time.Time { return b.last })
		}
		b = &byteHours{}
		r.m[key] = b
	}
	b.last = now
	end := now.Add(r.window + time.Hour - time.Second).Truncate(time.Hour).Unix()
	if k := len(b.hours); k > 0 && b.hours[k-1].end >= end {
		b.hours[k-1].bytes += n
		return
	}
	b.hours = append(b.hours, hourBytes{end, n})
}

// take counts n bytes for key if they stay within limit.
func (r *rollingBytes) take(key string, n, limit int64, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sumLocked(key, now)+n > limit {
		return false
	}
	r.addLocked(key, n, now)
	return true
}

// give takes back n bytes counted for key, the newest first.
func (r *rollingBytes) give(key string, n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.m[key]
	if b == nil {
		return
	}
	for i := len(b.hours) - 1; i >= 0 && n > 0; i-- {
		k := min(n, b.hours[i].bytes)
		b.hours[i].bytes -= k
		n -= k
	}
}

func (r *rollingBytes) cleanup(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key := range r.m {
		if r.sumLocked(key, now) == 0 {
			delete(r.m, key)
		}
	}
}
