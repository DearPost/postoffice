package smtpd

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/panics"
)

// Budget is a limit on the bytes that all sessions together may hold in
// message buffers. Messages are kept in memory only, never on disk, so this
// is what bounds the memory a flood of large messages can take.
type Budget struct {
	mu    sync.Mutex
	avail int64
	total int64
}

// NewBudget returns a budget of total bytes.
func NewBudget(total int64) *Budget { return &Budget{avail: total, total: total} }

// TryAcquire takes n bytes if they are available.
func (b *Budget) TryAcquire(n int64) bool {
	if n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.avail {
		return false
	}
	b.avail -= n
	return true
}

// Release gives n bytes back.
func (b *Budget) Release(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.avail = min(b.total, b.avail+n)
	b.mu.Unlock()
}

// Total returns the size of the budget.
func (b *Budget) Total() int64 { return b.total }

// Available returns the bytes not taken.
func (b *Budget) Available() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.avail
}

// Acquire takes n bytes, waiting until they are available or ctx is done.
// It reports whether it took them.
func (b *Budget) Acquire(ctx context.Context, n int64) bool {
	if n > b.total {
		return false
	}
	wait := time.Millisecond
	for !b.TryAcquire(n) {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
		wait = min(2*wait, 100*time.Millisecond)
	}
	return true
}

// listener runs the accept loop shared by the SMTP, LMTP, policy and
// socketmap servers: a cap on connections, an optional cap per client
// network, an optional list of trusted client networks, and an orderly
// shutdown. Client addresses are kept in memory only while a connection is
// open, and never logged.
type listener struct {
	maxConns   int
	perIP      int            // 0: no limit per client network
	restricted bool           // only trusted networks and unix sockets may connect
	trusted    []netip.Prefix // the trusted networks of a restricted listener
	busy       func(net.Conn) // answers a connection over the cap; may be nil

	mu        sync.Mutex
	closing   bool
	lns       map[net.Listener]struct{}
	conns     map[net.Conn]func() // conn -> interrupt an idle read
	perClient map[netip.Prefix]int
	rejecting int
	wg        sync.WaitGroup
}

const maxBusyAnswers = 16

func newListener(maxConns, perIP int, restricted bool, trusted []netip.Prefix, busy func(net.Conn)) *listener {
	return &listener{
		maxConns:   maxConns,
		perIP:      perIP,
		restricted: restricted,
		trusted:    trusted,
		busy:       busy,
		lns:        map[net.Listener]struct{}{},
		conns:      map[net.Conn]func(){},
		perClient:  map[netip.Prefix]int{},
	}
}

// ErrServerClosed is returned by Serve after Shutdown.
var ErrServerClosed = errors.New("smtpd: server closed")

// clientIP returns the client address of a TCP connection; zero for unix
// sockets and other local transports.
func clientIP(c net.Conn) netip.Addr {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(a.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// clientNetwork groups addresses that one client controls: the address
// itself for IPv4, the /64 for IPv6.
func clientNetwork(ip netip.Addr) netip.Prefix {
	if !ip.IsValid() {
		return netip.Prefix{}
	}
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}

// clientSite is the IPv6 /48 around a client, which one site usually
// holds whole; for IPv4 it is invalid.
func clientSite(ip netip.Addr) netip.Prefix {
	if !ip.IsValid() || !ip.Is6() {
		return netip.Prefix{}
	}
	p, _ := ip.Prefix(48)
	return p
}

// siteFactor is how many more connections an IPv6 /48 may hold than one
// of its /64 networks.
const siteFactor = 4

// ClientNetwork is clientNetwork for callers that rate-limit by client.
func ClientNetwork(ip netip.Addr) netip.Prefix { return clientNetwork(ip) }

// ClientSite is the widest network one client may hold whole: the address
// itself for IPv4, the /48 for IPv6.
func ClientSite(ip netip.Addr) netip.Prefix {
	if p := clientSite(ip); p.IsValid() {
		return p
	}
	return clientNetwork(ip)
}

func (l *listener) isTrusted(ip netip.Addr) bool {
	if !ip.IsValid() || !l.restricted {
		return true // a unix socket, or a listener open to everyone
	}
	for _, p := range l.trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// serve accepts connections until the listener fails or shutdown starts.
// handle runs in its own goroutine and must return when the connection is
// done; register lets it publish a function that interrupts an idle read.
func (l *listener) serve(ln net.Listener, handle func(c net.Conn, ip netip.Addr, register func(interrupt func()))) error {
	l.mu.Lock()
	if l.closing {
		l.mu.Unlock()
		return ErrServerClosed
	}
	l.lns[ln] = struct{}{}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.lns, ln)
		l.mu.Unlock()
	}()
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			l.mu.Lock()
			closing := l.closing
			l.mu.Unlock()
			if closing {
				return ErrServerClosed
			}
			if isTemporary(err) {
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				time.Sleep(backoff)
				continue
			}
			return err
		}
		backoff = 0
		ip := clientIP(c)
		if !l.isTrusted(ip) {
			c.Close()
			continue
		}
		netw, site := clientNetwork(ip), clientSite(ip)
		l.mu.Lock()
		if !l.admitLocked(netw, site) {
			answer := l.busy != nil && l.rejecting < maxBusyAnswers && !l.closing
			if answer {
				l.rejecting++
			}
			l.mu.Unlock()
			if !answer {
				c.Close()
				continue
			}
			go func() {
				l.busy(c)
				c.Close()
				l.mu.Lock()
				l.rejecting--
				l.mu.Unlock()
			}()
			continue
		}
		l.conns[c] = nil
		l.wg.Add(1)
		l.mu.Unlock()
		go func() {
			defer l.wg.Done()
			defer func() {
				c.Close()
				l.mu.Lock()
				delete(l.conns, c)
				l.releaseLocked(netw, site)
				l.mu.Unlock()
			}()
			// A failure in one connection, such as a backend panic, must not
			// take the whole post office down. Neither the client address
			// nor the value of the panic, which may quote the message, is
			// logged.
			defer func() {
				if v := recover(); v != nil {
					slog.Error("smtpd: connection handler failed", "panic", panics.Kind(v), "stack", string(debug.Stack()))
				}
			}()
			handle(c, ip, func(interrupt func()) {
				l.mu.Lock()
				if _, ok := l.conns[c]; ok {
					l.conns[c] = interrupt
				}
				closing := l.closing
				l.mu.Unlock()
				if closing && interrupt != nil {
					interrupt()
				}
			})
		}()
	}
}

// admitLocked decides on a new connection from a client network and, for
// IPv6, its site, and counts it if it is admitted.
func (l *listener) admitLocked(netw, site netip.Prefix) bool {
	if len(l.conns) >= l.maxConns || l.closing ||
		(l.perIP > 0 && netw.IsValid() && l.perClient[netw] >= l.perIP) ||
		(l.perIP > 0 && site.IsValid() && l.perClient[site] >= siteFactor*l.perIP) {
		return false
	}
	for _, p := range []netip.Prefix{netw, site} {
		if p.IsValid() {
			l.perClient[p]++
		}
	}
	return true
}

func (l *listener) releaseLocked(netw, site netip.Prefix) {
	for _, p := range []netip.Prefix{netw, site} {
		if !p.IsValid() {
			continue
		}
		if l.perClient[p]--; l.perClient[p] <= 0 {
			delete(l.perClient, p)
		}
	}
}

// isTemporary reports accept errors worth a retry, such as running out of
// file descriptors for a moment.
func isTemporary(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var t interface{ Temporary() bool }
	return errors.As(err, &t) && t.Temporary()
}

// active returns the number of open connections.
func (l *listener) active() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.conns)
}

// isClosing reports whether shutdown has started.
func (l *listener) isClosing() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closing
}

// shutdown stops accepting, interrupts idle connections, waits for the
// others until ctx is done and then closes what is left.
func (l *listener) shutdown(ctx context.Context) error {
	l.mu.Lock()
	l.closing = true
	for ln := range l.lns {
		ln.Close()
	}
	for _, interrupt := range l.conns {
		if interrupt != nil {
			interrupt()
		}
	}
	l.mu.Unlock()
	done := make(chan struct{})
	go func() {
		l.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		l.mu.Lock()
		for c := range l.conns {
			c.Close()
		}
		l.mu.Unlock()
		<-done
		return ctx.Err()
	}
}
