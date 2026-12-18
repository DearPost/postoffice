package pushgw

import (
	"container/list"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"runtime"
	"sync"
	"time"
)

// ListenerLimits bound the connections of a gateway that clients reach
// directly, without a reverse proxy in front (-acme, -direct), before any
// request on them is read. Zero values take the defaults.
type ListenerLimits struct {
	// MaxConns: connections at once, in all. Default 8,192; the process
	// needs as many open files.
	MaxConns int
	// MaxNetConns: untrusted connections (not kept, see Listener) at once
	// from one IPv4 address or IPv6 /64; four times that per IPv6 /48 and
	// sixteen times per /32. Default 64.
	MaxNetConns int
	// MaxHandshakes: TLS handshakes at once, in all (default MaxConns, so
	// that a stalled handshake holds a goroutine and its own connection,
	// never a slot another connection needs), and per IPv4 address or
	// IPv6 /64 (MaxNetHandshakes, default 8; four times that per IPv6
	// /48).
	MaxHandshakes    int
	MaxNetHandshakes int
	// MaxHandshakeCPU: TLS handshakes computing at once, which bounds the
	// CPU that handshakes take (default half the CPUs, at least one),
	// handed out fairly per network (cpuGate). A handshake costs the
	// gateway a key exchange and a signature before the client proves
	// anything; it takes a place only while it computes, from what it read
	// to its next read or write, never while it waits for the client.
	MaxHandshakeCPU int
	// HandshakeTimeout bounds a TLS handshake, the wait for a slot
	// included. Default 10 seconds.
	HandshakeTimeout time.Duration
}

// Trusted connections per registrable domain: an established one gets an
// equal part of the trusted connections among the established domains that
// hold some, within these bounds; a new one gets newTrustedShare.
const (
	maxTrustedShare = 32
	minTrustedShare = 4
	newTrustedShare = 2
)

// Listener accepts connections within ListenerLimits and, with a TLS
// configuration, does the TLS handshakes itself, so that their number at
// once is bounded too, and the handshakes computing at once apart. Set
// ConnContext as the http.Server's ConnContext: a connection that carries
// a request the gateway authenticates becomes trusted (kept), within the
// bounds below, and no longer counts against the limits of its network, so
// that others there cannot crowd a post office out (Gateway marks it); the
// other connections, authenticated ones over those bounds included, are
// untrusted (not kept). When a network has as many connections as it may,
// its oldest untrusted connection goes to make room for the new one; when
// the gateway has as many as it may, the oldest untrusted one of the
// network (IPv4 address or IPv6 /48, and in a /48 its /64) that has the
// most untrusted connections, so that a flood from a few networks closes
// its own connections, not the one new connection of a post office
// elsewhere; when no network has more than spreadConns, the oldest
// untrusted one of all (victimLocked). A new connection is never refused
// while the gateway has any.
//
// Trusted connections are bounded too, so that they can never fill the
// gateway: at most half of MaxConns in all. An established registrable
// domain (Gateway) may hold an equal part of them among the established
// domains that hold some, between minTrustedShare and maxTrustedShare; one
// that is not established newTrustedShare, and those together at most a
// quarter of the trusted connections. When a bound is reached, the domain
// holding the most gives its least recently used connection back to the
// limits of its network (it stays open) if it holds at least two more than
// the domain asking; an established domain takes one of a new domain also
// if that one holds more. So the trusted connections are shared max-min
// fairly, and new domains made for the purpose take at most their quarter.
//
// Nothing about connections is logged or kept after they close.
type Listener struct {
	inner net.Listener
	tls   *tls.Config
	lim   ListenerLimits
	ready chan net.Conn
	ctx   context.Context
	stop  context.CancelFunc
	once  sync.Once
	wg    sync.WaitGroup

	hsNet  *fairSlots // handshakes per IPv4 address or IPv6 /64
	hsSite *fairSlots // handshakes in all, shared per IPv4 address or IPv6 /48
	gate   *cpuGate   // the places of handshakes computing

	mu        sync.Mutex
	err       error // why the inner listener stopped, if not Close
	total     int
	untrusted list.List             // of *guardedConn, oldest first
	nets      map[string]*list.List // the untrusted connections per network key, oldest first
	// bySite finds the network, by site key (siteKey), that has the most
	// untrusted connections; sites holds each one's element in it.
	bySite countIndex
	sites  map[string]*list.Element
	// The trusted connections: per registrable domain, in all, and of new
	// domains in all; byTrusted finds the domain that holds the most.
	groups                map[string]*trustGroup
	newGroups             int // of groups, the new ones
	nTrusted, nNewTrusted int
	byTrusted             countIndex
	// keptSites: per site key, the trusted connections of established
	// domains, whose handshakes the gate serves first.
	keptSites map[string]int
}

// trustGroup holds the trusted connections of a registrable domain.
type trustGroup struct {
	name  string
	isNew bool
	conns list.List     // of *guardedConn, least recently used first
	idx   *list.Element // in Listener.byTrusted
}

func (t *trustGroup) ring() int {
	if t.isNew {
		return 1
	}
	return 0
}

// guardedConn is a connection the Listener counts.
type guardedConn struct {
	net.Conn
	l      *Listener
	keys   []string // network keys, from tierKeys
	ctx    context.Context
	cancel context.CancelFunc
	elem   *list.Element   // in l.untrusted while untrusted
	elems  []*list.Element // in l.nets[keys[i]] while untrusted
	group  *trustGroup     // the registrable domain it is trusted for
	telem  *list.Element   // in group.conns while trusted
	gone   bool            // released
	// Its site key, and whether the site held kept connections of
	// established domains when it came; during its TLS handshake, the gate
	// of places to compute and the handshake in it, the function giving
	// back the place it holds, and the handshake's context.
	site    string
	kept    bool
	gate    *cpuGate
	hs      *gateHandshake
	release func()
	hsCtx   context.Context
}

// NewListener starts accepting connections from inner. With a TLS
// configuration it returns *tls.Conn connections whose handshake is done.
func NewListener(inner net.Listener, tlsConfig *tls.Config, lim ListenerLimits) *Listener {
	if lim.MaxConns <= 0 {
		lim.MaxConns = 8192
	}
	for _, d := range []struct {
		v   *int
		def int
	}{{&lim.MaxNetConns, 64}, {&lim.MaxHandshakes, lim.MaxConns}, {&lim.MaxNetHandshakes, 8},
		{&lim.MaxHandshakeCPU, max(1, runtime.GOMAXPROCS(0)/2)}} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	if tlsConfig != nil && tlsConfig.GetCertificate != nil {
		tlsConfig = yieldingCertificates(tlsConfig)
	}
	if lim.HandshakeTimeout <= 0 {
		lim.HandshakeTimeout = 10 * time.Second
	}
	l := &Listener{
		inner:  inner,
		tls:    tlsConfig,
		lim:    lim,
		ready:  make(chan net.Conn),
		nets:   map[string]*list.List{},
		sites:  map[string]*list.Element{},
		groups: map[string]*trustGroup{},
		hsNet:  newFairSlots(lim.MaxConns, lim.MaxConns),
		hsSite: newFairSlots(lim.MaxHandshakes, lim.MaxHandshakes),
		gate:   newCPUGate(lim.MaxHandshakeCPU),

		keptSites: map[string]int{},
	}
	l.ctx, l.stop = context.WithCancel(context.Background())
	l.wg.Go(l.run)
	return l
}

// Accept returns the next admitted connection.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.ctx.Done():
		l.mu.Lock()
		err := l.err
		l.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
}

// Close stops accepting and ends the handshakes under way; the
// connections already accepted stay open.
func (l *Listener) Close() error {
	var err error
	l.once.Do(func() {
		err = l.inner.Close()
		l.stop()
	})
	l.wg.Wait()
	return err
}

func (l *Listener) Addr() net.Addr { return l.inner.Addr() }

func (l *Listener) run() {
	delay := time.Duration(0)
	for {
		c, err := l.inner.Accept()
		if err != nil {
			if l.ctx.Err() != nil {
				return
			}
			if errors.Is(err, net.ErrClosed) {
				// Close may be ending ctx at this moment, so err is
				// shared under mu.
				l.mu.Lock()
				l.err = err
				l.mu.Unlock()
				l.stop()
				return
			}
			// Out of files, or the like: wait a little, as net/http does.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			select {
			case <-time.After(delay):
			case <-l.ctx.Done():
				return
			}
			continue
		}
		delay = 0
		g := l.admit(c)
		if g == nil {
			c.Close()
			continue
		}
		if l.tls == nil {
			l.deliver(g, g)
			continue
		}
		l.wg.Go(func() { l.handshake(g) })
	}
}

// admit counts a new connection, making room for it if its network or the
// gateway has as many as it may. It returns nil if there is no room.
func (l *Listener) admit(c net.Conn) *guardedConn {
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		host = c.RemoteAddr().String()
	}
	keys := tierKeys(peerKey(host), 32)
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, k := range keys {
		if lst := l.nets[k]; lst != nil && lst.Len() >= l.lim.MaxNetConns*tierFactor[i] {
			l.evictLocked(lst.Front().Value.(*guardedConn))
		}
	}
	if l.total >= l.lim.MaxConns {
		if v := l.victimLocked(); v != nil {
			l.evictLocked(v)
		} else if t := l.mostTrustedLocked(); t != nil {
			// Only with a very small MaxConns: trusted connections are
			// at most half of them.
			l.evictLocked(t.conns.Front().Value.(*guardedConn))
		} else {
			return nil
		}
	}
	g := &guardedConn{Conn: c, l: l, keys: keys, site: siteKey(keys)}
	g.kept = l.keptSites[g.site] > 0
	g.ctx, g.cancel = context.WithCancel(l.ctx)
	l.distrustLocked(g)
	l.total++
	return g
}

// spreadConns: when no network holds more untrusted connections than this,
// a full gateway closes the oldest untrusted connection of any network.
const spreadConns = 2

// victimLocked returns the untrusted connection a full gateway closes, or
// nil: the oldest of the network (IPv4 address or IPv6 /48) holding the
// most, the one that came to that many first, so that connections churned
// from a few networks close their own; in an IPv6 /48, the oldest of its
// /64 holding the most, so that a neighbour crowding the /48 from another
// /64 closes its own too. When connections are spread over many networks,
// a few or one each, as a botnet's are, it is the oldest of all: a new
// connection then lasts until as many have come after it as the gateway
// holds connections not kept, wherever they come from, and two
// connections behind one address are not singled out.
func (l *Listener) victimLocked() *guardedConn {
	site, n := l.bySite.first(0)
	switch {
	case site == nil:
		return nil
	case n <= spreadConns:
		return l.untrusted.Front().Value.(*guardedConn)
	}
	lst := l.nets[site.(string)]
	if len(lst.Front().Value.(*guardedConn).keys) == 1 {
		return lst.Front().Value.(*guardedConn) // an IPv4 address
	}
	// Of the /64s of the /48, the one holding the most, of those holding
	// as many the one with the oldest connection. This goes through the
	// /48's connections, at most 4*MaxNetConns (256 at the defaults), on
	// each eviction from a /48: cheap at the defaults, but linear in
	// MaxNetConns.
	var busiest *list.List
	for e := lst.Front(); e != nil; e = e.Next() {
		if sub := l.nets[e.Value.(*guardedConn).keys[0]]; busiest == nil || sub.Len() > busiest.Len() {
			busiest = sub
		}
	}
	return busiest.Front().Value.(*guardedConn)
}

// siteKey is the network of keys that the gateway's limits share in turn:
// an IPv4 address or an IPv6 /48, as for handshakes.
func siteKey(keys []string) string {
	if len(keys) > 1 {
		return keys[1]
	}
	return keys[0]
}

// distrustLocked puts g among the untrusted connections, the newest.
func (l *Listener) distrustLocked(g *guardedConn) {
	site := siteKey(g.keys)
	before := l.netLenLocked(site)
	g.elem = l.untrusted.PushBack(g)
	for _, k := range g.keys {
		lst := l.nets[k]
		if lst == nil {
			lst = list.New()
			l.nets[k] = lst
		}
		g.elems = append(g.elems, lst.PushBack(g))
	}
	l.reindexSiteLocked(site, before)
}

func (l *Listener) netLenLocked(k string) int {
	if lst := l.nets[k]; lst != nil {
		return lst.Len()
	}
	return 0
}

// reindexSiteLocked moves site in bySite after its untrusted connections
// changed from before.
func (l *Listener) reindexSiteLocked(site string, before int) {
	l.bySite.remove(0, before, l.sites[site])
	delete(l.sites, site)
	if n := l.netLenLocked(site); n > 0 {
		l.sites[site] = l.bySite.add(0, n, site)
	}
}

// mostTrustedLocked returns the registrable domain with the most trusted
// connections, a new one if as many, or nil.
func (l *Listener) mostTrustedLocked() *trustGroup {
	est, ce := l.byTrusted.max(0)
	young, cy := l.byTrusted.max(1)
	switch {
	case young != nil && cy >= ce:
		return young.(*trustGroup)
	case est != nil:
		return est.(*trustGroup)
	}
	return nil
}

// evictLocked closes a connection to make room; l.mu is held.
func (l *Listener) evictLocked(g *guardedConn) {
	l.releaseLocked(g)
	g.cancel()
	g.Conn.Close()
}

// releaseLocked stops counting g; l.mu is held.
func (l *Listener) releaseLocked(g *guardedConn) {
	if g.gone {
		return
	}
	g.gone = true
	l.total--
	if g.group != nil {
		l.dropTrustLocked(g)
		return
	}
	l.untrustLocked(g)
}

// dropTrustLocked takes the trusted connection g out of its registrable
// domain's.
func (l *Listener) dropTrustLocked(g *guardedConn) {
	t := g.group
	l.byTrusted.remove(t.ring(), t.conns.Len(), t.idx)
	t.conns.Remove(g.telem)
	t.idx = l.byTrusted.add(t.ring(), t.conns.Len(), t)
	g.group, g.telem = nil, nil
	l.nTrusted--
	if t.isNew {
		l.nNewTrusted--
	} else {
		l.keptSiteLocked(g, -1)
	}
	if t.conns.Len() == 0 {
		delete(l.groups, t.name)
		if t.isNew {
			l.newGroups--
		}
	}
}

// untrustLocked takes g out of the lists of untrusted connections.
func (l *Listener) untrustLocked(g *guardedConn) {
	site := siteKey(g.keys)
	defer l.reindexSiteLocked(site, l.netLenLocked(site))
	l.untrusted.Remove(g.elem)
	for i, k := range g.keys {
		lst := l.nets[k]
		lst.Remove(g.elems[i])
		if lst.Len() == 0 {
			delete(l.nets, k)
		}
	}
	g.elem, g.elems = nil, nil
}

func (g *guardedConn) Close() error {
	g.l.mu.Lock()
	g.l.releaseLocked(g)
	g.l.mu.Unlock()
	g.cancel()
	return g.Conn.Close()
}

// handshake does the TLS handshake of g within the handshake limits and
// hands the connection to Accept.
func (l *Listener) handshake(g *guardedConn) {
	ctx, cancel := context.WithTimeout(g.ctx, l.lim.HandshakeTimeout)
	defer cancel()
	site, siteShare := g.keys[0], l.lim.MaxNetHandshakes
	if len(g.keys) > 1 {
		site, siteShare = g.keys[1], l.lim.MaxNetHandshakes*tierFactor[1]
	}
	releaseNet, ok := l.hsNet.acquire(ctx, g.keys[0], l.lim.MaxNetHandshakes, false, l.lim.HandshakeTimeout)
	if !ok {
		g.Close()
		return
	}
	releaseSite, ok := l.hsSite.acquire(ctx, site, siteShare, false, l.lim.HandshakeTimeout)
	if !ok {
		releaseNet()
		g.Close()
		return
	}
	// Only this goroutine reads and writes g until the handshake ends,
	// and Accept hands it on after: the gate's fields need no lock.
	g.gate, g.hs, g.hsCtx = l.gate, l.gate.begin(g.site, g.kept), ctx
	tc := tls.Server(g, l.tls)
	err := tc.HandshakeContext(ctx)
	g.yield()
	l.gate.end(g.hs)
	g.gate, g.hs = nil, nil
	releaseSite()
	releaseNet()
	if err != nil {
		tc.Close()
		return
	}
	l.deliver(tc, g)
}

// yieldingCertificates returns a copy of cfg whose GetCertificate holds
// no place to compute (Listener.gate) while it runs: autocert's may wait
// for a certificate authority. The handshake resumes first (cpuGate).
func yieldingCertificates(cfg *tls.Config) *tls.Config {
	cfg = cfg.Clone()
	get := cfg.GetCertificate
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		g, ok := hello.Conn.(*guardedConn)
		if !ok || g.gate == nil {
			return get(hello)
		}
		g.yield()
		c, err := get(hello)
		g.hs.resume = true
		werr := g.compute()
		g.hs.resume = false
		if werr != nil && err == nil {
			return nil, werr
		}
		return c, err
	}
	return cfg
}

// Read, during the TLS handshake, gives up the connection's place to
// compute while it waits for the client, and takes one again for what it
// read: so the handshakes computing at once are bounded (MaxHandshakeCPU,
// shared fairly among networks by cpuGate), and a client that stalls
// holds none.
//
// Write gives the place up as well, since a client that does not read can
// keep a write waiting: what a handshake does after a write is another
// write, a read, or end.
func (g *guardedConn) Write(p []byte) (int, error) {
	if g.gate != nil {
		g.yield()
	}
	return g.Conn.Write(p)
}

func (g *guardedConn) Read(p []byte) (int, error) {
	if g.gate == nil {
		return g.Conn.Read(p)
	}
	g.yield()
	n, err := g.Conn.Read(p)
	if n > 0 {
		if werr := g.compute(); werr != nil {
			return 0, werr // the handshake ended
		}
	}
	return n, err
}

// compute takes a place to compute for the handshake of g, waiting until
// the handshake ends.
func (g *guardedConn) compute() error {
	if g.release != nil {
		return nil
	}
	release, ok := g.gate.take(g.hsCtx, g.hs)
	if !ok {
		return context.Cause(g.hsCtx)
	}
	g.release = release
	return nil
}

// yield gives up the place of g, if it holds one.
func (g *guardedConn) yield() {
	if g.release != nil {
		g.release()
		g.release = nil
	}
}

// deliver hands c, the connection of g, to Accept.
func (l *Listener) deliver(c net.Conn, g *guardedConn) {
	select {
	case l.ready <- c:
	case <-g.ctx.Done():
		c.Close()
	}
}

// ConnContext is for http.Server.ConnContext: it lets the gateway mark the
// connection of a request it authenticated.
func (l *Listener) ConnContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if g, ok := c.(*guardedConn); ok && g.l == l {
		return context.WithValue(ctx, connKey{}, g)
	}
	return ctx
}

type connKey struct{}

// trustConn takes the connection of a request that a post office of the
// registrable domain group authenticated out of the limits of its network,
// within the bounds of trusted connections (Listener). established: the
// domain is established (Gateway). A trusted connection that carries
// another request of its domain becomes its most recently used.
func trustConn(ctx context.Context, group string, established bool) {
	g, ok := ctx.Value(connKey{}).(*guardedConn)
	if !ok {
		return
	}
	l := g.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if g.gone {
		return
	}
	t := l.groups[group]
	if t != nil {
		l.restatusLocked(t, !established)
	}
	if g.group != nil {
		if g.group == t {
			t.conns.MoveToBack(g.telem)
		}
		return
	}
	held, holders := 0, len(l.groups)-l.newGroups
	if t != nil {
		held = t.conns.Len()
	}
	if t == nil || t.isNew {
		holders++
	}
	trustCap := max(1, l.lim.MaxConns/2)
	share := newTrustedShare
	if established {
		share = min(max(trustCap/holders, minTrustedShare), maxTrustedShare)
	}
	if held >= share {
		return
	}
	if !established && l.nNewTrusted >= max(1, trustCap/4) && !l.yieldLocked(held, true) {
		return
	}
	if l.nTrusted >= trustCap && !l.yieldLocked(held, !established) {
		return
	}
	if t == nil {
		t = &trustGroup{name: group, isNew: !established}
		l.groups[group] = t
		if t.isNew {
			l.newGroups++
		}
	}
	l.untrustLocked(g)
	l.byTrusted.remove(t.ring(), t.conns.Len(), t.idx)
	g.group, g.telem = t, t.conns.PushBack(g)
	t.idx = l.byTrusted.add(t.ring(), t.conns.Len(), t)
	l.nTrusted++
	if t.isNew {
		l.nNewTrusted++
	} else {
		l.keptSiteLocked(g, 1)
	}
}

// keptSiteLocked counts d more kept connections of an established domain
// at the site of g.
func (l *Listener) keptSiteLocked(g *guardedConn, d int) {
	site := siteKey(g.keys)
	if l.keptSites[site] += d; l.keptSites[site] <= 0 {
		delete(l.keptSites, site)
	}
}

// yieldLocked makes room for a trusted connection of a domain that holds
// held: the domain holding the most gives back its least recently used one
// (Listener). onlyNew: only a new domain may give one. It reports whether
// one was given back.
func (l *Listener) yieldLocked(held int, onlyNew bool) bool {
	var v *trustGroup
	young, cy := l.byTrusted.max(1)
	if young != nil && (cy > held+1 || !onlyNew && cy > held) {
		v = young.(*trustGroup)
	}
	if est, ce := l.byTrusted.max(0); !onlyNew && est != nil && ce > held+1 && (v == nil || ce > cy) {
		v = est.(*trustGroup)
	}
	if v == nil {
		return false
	}
	c := v.conns.Front().Value.(*guardedConn)
	l.dropTrustLocked(c)
	l.distrustLocked(c)
	return true
}

// restatusLocked sets whether the domain of t is new, moving its counts.
func (l *Listener) restatusLocked(t *trustGroup, isNew bool) {
	if t.isNew == isNew {
		return
	}
	l.byTrusted.remove(t.ring(), t.conns.Len(), t.idx)
	d := 1
	if isNew {
		l.nNewTrusted += t.conns.Len()
		l.newGroups++
		d = -1
	} else {
		l.nNewTrusted -= t.conns.Len()
		l.newGroups--
	}
	for e := t.conns.Front(); e != nil; e = e.Next() {
		l.keptSiteLocked(e.Value.(*guardedConn), d)
	}
	t.isNew = isNew
	t.idx = l.byTrusted.add(t.ring(), t.conns.Len(), t)
}

// counts returns the connections counted, and the untrusted ones.
func (l *Listener) counts() (total, untrusted int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total, l.untrusted.Len()
}
