package office

import (
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/DearPost/postoffice/internal/regdomain"
)

// registrable returns the registrable domain of a domain (its public
// suffix and one label more), or the domain itself if it has none. A name
// that a service gives out for free (home.duckdns.org) is one of its own
// here: what limits other post offices take counts under dom.
func registrable(domain string) string {
	if r, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		return r
	}
	return domain
}

// dom is the domain of another post office as its limits see it
// (PROTOCOL.md, section 13.4). group is its registrable domain, whose
// limits all its post offices share. Under a private suffix, where names
// cost nothing, group is the suffix, and name the post office's name under
// it (home.duckdns.org), which gets a part of the limits that shrinks with
// what the other names use (regdomain.NameLimit): names can be made without
// end, so they must not multiply a limit, and a small post office on such
// a name must still get through while others there take all they can.
type dom struct {
	group string
	name  string // under a private suffix, else ""
}

func domOf(domain string) dom {
	group, name := regdomain.Of(domain)
	return dom{group: group, name: name}
}

// unit names the domain that has a standing and an age (regdomain.Unit).
func (d dom) unit() string {
	if d.name != "" {
		return d.name
	}
	return d.group
}

// domCaps returns the caps of n (requests or bytes) in flight of a post
// office: limit for its registrable domain, and under a private suffix its
// name's part besides, in which one request always fits.
func domCaps(f *inflight, prefix string, d dom, n, limit int64) []capKey {
	caps := []capKey{{f, prefix + d.group, limit}}
	if d.name != "" {
		others := f.get(prefix+d.group) - f.get(prefix+d.name)
		caps = append(caps, capKey{f, prefix + d.name, max(n, int64(regdomain.NameLimit(float64(limit), float64(others), float64(n))))})
	}
	return caps
}

// takeDom is take for another post office: limit is that of its
// registrable domain, and own the most its unit may use of it. Under a
// private suffix the event counts for the suffix and for the name.
func (l *leakyCounts) takeDom(d dom, own, limit int, now time.Time) (bool, time.Duration) {
	return l.useDom(d, own, limit, now, true)
}

// peekDom is takeDom that counts nothing.
func (l *leakyCounts) peekDom(d dom, own, limit int, now time.Time) (bool, time.Duration) {
	return l.useDom(d, own, limit, now, false)
}

func (l *leakyCounts) useDom(d dom, own, limit int, now time.Time, take bool) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if own <= 0 || limit <= 0 {
		return false, l.window
	}
	if d.name == "" {
		limit = min(own, limit)
	}
	g := l.bucketLocked(d.group, float64(limit), now)
	wait := l.waitLocked(g, 1, float64(limit))
	var n *leaky
	if d.name != "" {
		var used float64
		if n = l.m[d.name]; n != nil {
			used = n.level
		}
		part := min(float64(own), max(1, regdomain.NameLimit(float64(limit), g.level-used, 1)))
		n = l.bucketLocked(d.name, part, now)
		wait = max(wait, l.waitLocked(n, 1, part))
	}
	if wait > 0 {
		return false, wait
	}
	if take {
		g.level++
		if n != nil {
			n.level++
		}
	}
	return true, 0
}

// giveDom returns an event taken by takeDom.
func (l *leakyCounts) giveDom(d dom) {
	l.give(d.group, 1)
	if d.name != "" {
		l.give(d.name, 1)
	}
}

// officeRate limits the requests of other post offices, by dom: burst at
// once, refilled at perHour.
type officeRate struct {
	*leakyCounts
	burst int
}

func newOfficeRate(perHour float64, burst int) *officeRate {
	return &officeRate{newLeakyCounts(time.Duration(float64(burst) / perHour * float64(time.Hour))), burst}
}

func (l *officeRate) allow(domain string, now time.Time) (bool, time.Duration) {
	return l.takeDom(domOf(domain), l.burst, l.burst, now)
}

func (l *officeRate) peek(domain string, now time.Time) (bool, time.Duration) {
	return l.peekDom(domOf(domain), l.burst, l.burst, now)
}
