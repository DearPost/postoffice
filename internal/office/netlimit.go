package office

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Requests that cost the office work before anyone is authenticated
// (registration, rebind, challenges, witness reports, address records
// from devices no address knows, the directory, and history and cosign
// requests that fail authentication) are limited per network, in memory
// only. Nothing about the network is stored or logged. IPv4 clients are
// counted per address, IPv6 clients per /64, because one person easily
// holds a whole /64. Registration and rebinds also count each /24 and
// /48, and a /48 from which many /64s are counted at once becomes one
// network, so one site cannot fill the table with its /64s or spread its
// requests over them. Nothing is grouped wider than a /24 or a /48: an
// attacker cannot lock out a whole provider. Rebinds have their own
// budget, so a flood of registrations cannot keep someone who lost
// everything from their address. Challenges, witness reports, records
// from unknown devices, the directory and failed history and cosign
// requests count only the narrow network, so that a host outside the
// device's address (IPv4) or /64 (IPv6) cannot use up the device's
// budget; nothing limits witness reports from all networks together, so
// that no network can make the witness refuse another. The tables are
// bounded: when one is full, a new network takes the place of an idle one
// and never waits for room.

// clientAddr returns the address of the client, which every limit per
// address or network counts (PROTOCOL.md, section 9.2). On a connection
// from a trusted reverse proxy it is the last X-Forwarded-For entry, the
// one the proxy appended: entries before it come from the client and are
// never believed. Behind a chain of trusted proxies it is the right-most
// entry that is not one of them. A malformed entry, or none, counts as
// the proxy itself; on any other connection the header is ignored. A
// proxy on a socket (ProxyListener) has no address: what counts as the
// proxy there is the zero address, one network of its own for every limit.
func (o *Office) clientAddr(r *http.Request) netip.Addr {
	var peer netip.Addr
	if r.RemoteAddr != proxyPeer.String() {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if peer, err = netip.ParseAddr(host); err != nil {
			return netip.Addr{}
		}
		if peer = peer.Unmap(); !o.trustedProxy(peer) {
			return peer
		}
	}
	hops := r.Header.Values("X-Forwarded-For")
	var all []string
	for _, h := range hops {
		all = append(all, strings.Split(h, ",")...)
	}
	for i := len(all) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(all[i]))
		if err != nil {
			return peer // a malformed chain: count it as the proxy itself
		}
		a = a.Unmap()
		if !o.trustedProxy(a) {
			return a
		}
	}
	return peer
}

// ProxyListener marks the connections of l as those of the reverse proxy
// in front of the office, like Config.TrustedProxies those from its
// address. Only the proxy may reach l: a unix socket, whose peers have no
// address to tell them by, guarded by its directory and its mode.
func ProxyListener(l net.Listener) net.Listener { return proxyListener{l} }

type proxyListener struct{ net.Listener }

func (l proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return proxyConn{c}, nil
}

type proxyConn struct{ net.Conn }

func (proxyConn) RemoteAddr() net.Addr { return proxyPeer }

// proxyPeer is the peer of every connection of a ProxyListener: a name,
// which no TCP connection has for its address.
var proxyPeer = &net.UnixAddr{Name: "proxy", Net: "unix"}

func (o *Office) trustedProxy(a netip.Addr) bool {
	for _, p := range o.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// networkKeys returns the narrow and the wide network of an address.
// coarse widens IPv6 networks to /48 and /32.
func networkKeys(a netip.Addr, coarse bool) (narrow, wide string) {
	if !a.IsValid() {
		return "invalid", "invalid"
	}
	if a.Is4() {
		n, _ := a.Prefix(32)
		w, _ := a.Prefix(24)
		return n.String(), w.String()
	}
	nb, wb := 64, 48
	if coarse {
		nb, wb = 48, 32
	}
	n, _ := a.Prefix(nb)
	w, _ := a.Prefix(wb)
	return n.String(), w.String()
}

// siteAggregate is how many /64s of one /48 are counted on their own at
// once; more of them count together as the /48.
const siteAggregate = 16

// netLimiter limits per narrow network and, if wide is set, per wide
// network too, aggregating busy /48s. Each table holds at most maxKeys
// networks.
type netLimiter struct {
	narrow, wide *limiter
	maxKeys      int
	mu           sync.Mutex
	sites        map[string]int // /48 -> its /64s in the narrow table (with wide only)
}

// newNetLimiter limits per narrow network, per wide network, and per
// busy /48.
func newNetLimiter(perHour float64, burst int, widePerHour float64, wideBurst int, maxKeys int) *netLimiter {
	n := &netLimiter{narrow: newLimiter(perHour, burst), wide: newLimiter(widePerHour, wideBurst), maxKeys: maxKeys, sites: map[string]int{}}
	n.narrow.onDelete = n.forgetNarrow
	return n
}

// newRebindLimit is the budget of rebinds: per narrow network, and per /24
// and /48 like registration, so one site cannot spread a flood over its
// /64s.
func newRebindLimit() *netLimiter { return newNetLimiter(30, 10, 120, 30, 100_000) }

// newNarrowLimiter limits per narrow network only.
func newNarrowLimiter(perHour float64, burst int, maxKeys int) *netLimiter {
	return &netLimiter{narrow: newLimiter(perHour, burst), maxKeys: maxKeys}
}

func (n *netLimiter) allow(a netip.Addr, now time.Time) (bool, time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	narrow, wide := networkKeys(a, false)
	if n.wide == nil {
		n.narrow.makeRoom(narrow, n.maxKeys, now)
		return n.narrow.allow(narrow, now)
	}
	site := a.Is6() && narrow != wide
	if site && !n.narrow.has(narrow) && n.sites[wide] >= siteAggregate {
		narrow, site = wide, false // a busy /48 counts as one network
	}
	n.wide.makeRoom(wide, n.maxKeys, now)
	n.narrow.makeRoom(narrow, n.maxKeys, now)
	// The wide network pays first, so a flood from one /48 or /24 cannot
	// fill the narrow table.
	if ok, wait := n.wide.allow(wide, now); !ok {
		return false, wait
	}
	isNew := !n.narrow.has(narrow)
	ok, wait := n.narrow.allow(narrow, now)
	if site && isNew {
		n.sites[wide]++
	}
	return ok, wait
}

// refund gives back the token a request from a's network took with allow,
// once the request turned out not to be one the budget counts: a request
// that might fail takes its token before the work, so that requests at
// once cannot all pass a budget that has one token left. Narrow-only
// limiters refund; others take what they take.
func (n *netLimiter) refund(a netip.Addr) {
	if n.wide != nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	narrow, _ := networkKeys(a, false)
	n.narrow.refund(narrow)
}

// forgetNarrow keeps the /64 count of a /48 in step when the narrow table
// drops a /64. It runs under n.mu, from makeRoom and cleanup.
func (n *netLimiter) forgetNarrow(key string) {
	p, err := netip.ParsePrefix(key)
	if err != nil || !p.Addr().Is6() || p.Bits() != 64 {
		return
	}
	site, _ := p.Addr().Prefix(48)
	k := site.String()
	if n.sites[k] <= 1 {
		delete(n.sites, k)
	} else {
		n.sites[k]--
	}
}

func (n *netLimiter) cleanup(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.narrow.cleanup(now)
	if n.wide != nil {
		n.wide.cleanup(now)
	}
}

// evictSample is how many entries makeRoom compares to pick one to evict.
const evictSample = 8

// makeRoom makes sure key fits: if the table is full and key is new, it
// evicts the fullest of a few entries taken at random (map order), that
// is the one idle longest relative to its use, much like LRU but in
// constant time. An evicted network starts again with a full bucket,
// which is what it would have after being idle.
func (l *limiter) makeRoom(key string, maxKeys int, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.buckets[key]; ok || len(l.buckets) < maxKeys {
		return
	}
	var victim string
	best := -1.0
	i := 0
	for k, b := range l.buckets {
		if t := b.tokens + now.Sub(b.last).Seconds()*l.rate; t > best {
			victim, best = k, t
		}
		if i++; i >= evictSample {
			break
		}
	}
	l.drop(victim)
}

func (l *limiter) has(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.buckets[key]
	return ok
}

func (l *limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// LimitListener closes connections beyond perNetwork open at once from one
// network (an IPv4 address or IPv6 /64), so a single client cannot take
// all the server's connections. Connections from trusted reverse proxies
// are not limited here: the office counts their clients by
// X-Forwarded-For (Config.NetworkRequests).
func LimitListener(l net.Listener, perNetwork int, trusted []netip.Prefix) net.Listener {
	return &limitListener{Listener: l, per: perNetwork, trusted: trusted, open: map[string]int{}}
}

type limitListener struct {
	net.Listener
	per     int
	trusted []netip.Prefix

	mu   sync.Mutex
	open map[string]int
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key, ok := l.key(c.RemoteAddr())
		if !ok {
			return c, nil
		}
		l.mu.Lock()
		if l.open[key] >= l.per {
			l.mu.Unlock()
			c.Close()
			continue
		}
		l.open[key]++
		l.mu.Unlock()
		return &limitConn{Conn: c, l: l, key: key}, nil
	}
}

func (l *limitListener) key(a net.Addr) (string, bool) {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return "", false
	}
	ip := ap.Addr().Unmap()
	for _, p := range l.trusted {
		if p.Contains(ip) {
			return "", false
		}
	}
	narrow, _ := networkKeys(ip, false)
	return narrow, true
}

type limitConn struct {
	net.Conn
	l    *limitListener
	key  string
	once sync.Once
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.l.mu.Lock()
		if c.l.open[c.key]--; c.l.open[c.key] <= 0 {
			delete(c.l.open, c.key)
		}
		c.l.mu.Unlock()
	})
	return err
}
