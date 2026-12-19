package pushgw

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// serveGuarded serves a handler on a Listener that marks the connection of
// a request for /trust as trusted for "office.example", of /trust/D for the
// established domain D, and of /new/D for the new domain D.
func serveGuarded(t *testing.T, tlsConfig *tls.Config, lim ListenerLimits) (*Listener, *http.Server) {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(inner, tlsConfig, lim)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch p := r.URL.Path; {
			case p == "/trust":
				trustConn(r.Context(), "office.example", true)
			case strings.HasPrefix(p, "/trust/"):
				trustConn(r.Context(), strings.TrimPrefix(p, "/trust/"), true)
			case strings.HasPrefix(p, "/new/"):
				trustConn(r.Context(), strings.TrimPrefix(p, "/new/"), false)
			}
			fmt.Fprint(w, "ok")
		}),
		ConnContext:       l.ConnContext,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         tlsConfig,
	}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close(); l.Close() })
	return l, srv
}

// rawConn opens a connection that sends nothing.
func rawConn(t *testing.T, l *Listener) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// closed reports whether the server closed c within a second.
func closed(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

// get sends a request on c and reads the answer.
func get(c net.Conn, path string) error {
	c.SetDeadline(time.Now().Add(2 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func waitCounts(t *testing.T, l *Listener, total, untrusted int) {
	t.Helper()
	for range 2000 {
		if tt, u := l.counts(); tt == total && u == untrusted {
			return
		}
		time.Sleep(time.Millisecond)
	}
	tt, u := l.counts()
	t.Fatalf("counts %d %d, want %d %d", tt, u, total, untrusted)
}

// A network with as many connections as it may loses its oldest one that
// carried no authenticated request; a post office's connection stays.
func TestListenerNetworkLimit(t *testing.T) {
	l, _ := serveGuarded(t, nil, ListenerLimits{MaxNetConns: 2})
	office := rawConn(t, l)
	if err := get(office, "/trust"); err != nil {
		t.Fatal(err)
	}
	waitCounts(t, l, 1, 0)
	a := rawConn(t, l)
	b := rawConn(t, l)
	waitCounts(t, l, 3, 2)
	c := rawConn(t, l)
	if !closed(a) {
		t.Fatal("the oldest untrusted connection stayed")
	}
	waitCounts(t, l, 3, 2)
	if err := get(b, "/"); err != nil {
		t.Fatalf("a newer connection: %v", err)
	}
	if err := get(office, "/"); err != nil {
		t.Fatalf("the post office's connection: %v", err)
	}
	c.Close()
	b.Close()
	office.Close()
	waitCounts(t, l, 0, 0)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.nets) != 0 || len(l.groups) != 0 || l.nTrusted != 0 || !l.byTrusted.empty() {
		t.Fatal("state left")
	}
}

// A post office of one registrable domain takes at most maxTrustedShare
// connections out of the limits. When the gateway has as many connections
// as it may, a new one takes the place of the oldest untrusted one, and of
// a trusted one only if there is none: it is never refused.
func TestListenerTotalLimit(t *testing.T) {
	l, _ := serveGuarded(t, nil, ListenerLimits{MaxNetConns: 1000})
	for range maxTrustedShare + 2 {
		if err := get(rawConn(t, l), "/trust"); err != nil {
			t.Fatal(err)
		}
	}
	waitCounts(t, l, maxTrustedShare+2, 2)

	l1, _ := serveGuarded(t, nil, ListenerLimits{MaxConns: 1, MaxNetConns: 100})
	office := rawConn(t, l1)
	if err := get(office, "/trust"); err != nil {
		t.Fatal(err)
	}
	waitCounts(t, l1, 1, 0)
	c := rawConn(t, l1)
	if !closed(office) {
		t.Fatal("no room made")
	}
	if err := get(c, "/"); err != nil {
		t.Fatalf("the new connection: %v", err)
	}
}

// trusting opens n connections and has each carry a request for path.
func trusting(t *testing.T, l *Listener, path string, n int) []net.Conn {
	t.Helper()
	var cs []net.Conn
	for range n {
		c := rawConn(t, l)
		if err := get(c, path); err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	return cs
}

func (l *Listener) trustedOf(group string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if t := l.groups[group]; t != nil {
		return t.conns.Len()
	}
	return 0
}

// The review attack on trusted connections: they were bounded per
// registrable domain only, so a few domains filled the gateway with them
// and every new connection was refused. Now they are at most half of
// MaxConns, and new connections always find room.
func TestListenerTrustedConnectionsCannotFillIt(t *testing.T) {
	for _, path := range []string{"/trust/sybil%d.example", "/new/sybil%d.example"} {
		l, _ := serveGuarded(t, nil, ListenerLimits{MaxConns: 64, MaxNetConns: 64})
		for i := range 64 {
			trusting(t, l, fmt.Sprintf(path, i%8), 1)
		}
		l.mu.Lock()
		trusted := l.nTrusted
		l.mu.Unlock()
		if trusted > 32 {
			t.Fatalf("%s: %d trusted of 64", path, trusted)
		}
		waitCounts(t, l, 64, 64-trusted)
		honest := rawConn(t, l)
		if err := get(honest, "/"); err != nil {
			t.Fatalf("%s: a new connection: %v", path, err)
		}
	}
}

// Trusted connections are shared max-min fairly: a domain that comes when
// they are all taken gets one, from the domain holding the most, which
// gives back its least recently used. New domains hold two each, and a
// quarter of them together.
func TestListenerTrustedShares(t *testing.T) {
	l, _ := serveGuarded(t, nil, ListenerLimits{MaxConns: 64, MaxNetConns: 64})
	a := trusting(t, l, "/trust/a.example", 32)
	if n := l.trustedOf("a.example"); n != 32 {
		t.Fatalf("alone: %d", n)
	}
	if err := get(a[0], "/trust/a.example"); err != nil { // used again
		t.Fatal(err)
	}
	trusting(t, l, "/trust/b.example", 1)
	if a, b := l.trustedOf("a.example"), l.trustedOf("b.example"); a != 31 || b != 1 {
		t.Fatalf("a %d, b %d", a, b)
	}
	l.mu.Lock()
	demoted := l.untrusted.Back().Value.(*guardedConn).RemoteAddr().String()
	l.mu.Unlock()
	if demoted != a[1].LocalAddr().String() {
		t.Fatal("not the least recently used connection given back")
	}
	// Two domains: 16 each at most, the second takes them from the first.
	trusting(t, l, "/trust/b.example", 20)
	if a, b := l.trustedOf("a.example"), l.trustedOf("b.example"); a != 16 || b != 16 {
		t.Fatalf("a %d, b %d", a, b)
	}

	// New domains: two each, eight together, shared max-min fairly.
	l2, _ := serveGuarded(t, nil, ListenerLimits{MaxConns: 64, MaxNetConns: 64})
	for i := range 5 {
		trusting(t, l2, fmt.Sprintf("/new/n%d.example", i), 2)
	}
	got := []int{}
	for i := range 5 {
		got = append(got, l2.trustedOf(fmt.Sprintf("n%d.example", i)))
	}
	if fmt.Sprint(got) != "[2 2 2 1 1]" {
		t.Fatalf("new domains hold %v", got)
	}
	// New domains do not shrink the share of an established one, which
	// takes the rest; it takes from a new one only what that holds more.
	trusting(t, l2, "/trust/e.example", 30)
	l2.mu.Lock()
	nt, nn := l2.nTrusted, l2.nNewTrusted
	l2.mu.Unlock()
	if nt != 32 || l2.trustedOf("e.example") != 24 || nn != 8 {
		t.Fatalf("trusted %d, new %d, established %d", nt, nn, l2.trustedOf("e.example"))
	}
	f := trusting(t, l2, "/trust/f.example", 1)
	if l2.trustedOf("f.example") != 1 || l2.trustedOf("e.example") != 23 {
		t.Fatalf("e %d, f %d", l2.trustedOf("e.example"), l2.trustedOf("f.example"))
	}
	// A domain that becomes established moves its connections along.
	if err := get(f[0], "/new/f.example"); err != nil {
		t.Fatal(err)
	}
	l2.mu.Lock()
	defer l2.mu.Unlock()
	if l2.nNewTrusted != 9 || l2.newGroups != 6 {
		t.Fatalf("new %d in %d domains", l2.nNewTrusted, l2.newGroups)
	}
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "gateway.test"},
		DNSNames:     []string{"gateway.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// The Listener does the TLS handshakes, a few at once per network: a
// stalled one holds its slot only until the handshake timeout. HTTP/2 is
// served as with ListenAndServeTLS.
func TestListenerHandshakes(t *testing.T) {
	cert := testCert(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}
	l, _ := serveGuarded(t, cfg, ListenerLimits{MaxNetHandshakes: 1, HandshakeTimeout: 400 * time.Millisecond})
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "gateway.test"},
		ForceAttemptHTTP2: true,
	}}
	defer client.CloseIdleConnections()
	url := "https://" + l.Addr().String() + "/"

	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("HTTP/%d", resp.ProtoMajor)
	}
	client.CloseIdleConnections()

	stalled := rawConn(t, l) // takes the network's one handshake slot
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	resp, err = client.Get(url)
	if err != nil {
		t.Fatalf("after a stalled handshake: %v", err)
	}
	resp.Body.Close()
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("did not wait for the stalled handshake: %v", d)
	}
	if !closed(stalled) {
		t.Fatal("the stalled handshake was not ended")
	}
	if n := l.hsNet.size() + l.hsSite.size(); n != 0 {
		t.Fatalf("%d handshake keys left", n)
	}
}

func TestListenerClose(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{testCert(t)}}
	l := NewListener(inner, cfg, ListenerLimits{})
	stalled, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	done := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	l.Close() // also ends the stalled handshake
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept after close: %v", err)
	}
	if !closed(stalled) {
		t.Fatal("the handshake under way was not ended")
	}
	if _, err := l.Accept(); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("accept: %v", err)
	}
}

// The gateway marks the connection of a request it authenticated: someone
// on the post office's network who opens connections does not close it.
func TestListenerKeepsAuthenticatedOfficeConnections(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("main.example")
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(inner, nil, ListenerLimits{MaxNetConns: 2})
	srv := &http.Server{Handler: x.gw.Handler(), ConnContext: l.ConnContext, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(l)
	defer func() { srv.Close(); l.Close() }()
	client := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1}}
	defer client.CloseIdleConnections()
	call := func() int {
		req := x.signed(wh, "/v0/signal", someSignal())
		req.URL.Host = l.Addr().String()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := call(); s != http.StatusOK {
		t.Fatal(s)
	}
	waitCounts(t, l, 1, 0)
	for range 5 {
		rawConn(t, l)
	}
	waitCounts(t, l, 3, 2)
	if s := call(); s != http.StatusOK {
		t.Fatalf("on its connection: %d", s)
	}
	waitCounts(t, l, 3, 2) // the same connection
}

// addrConn is a connection from a given address, for Listener.admit.
type addrConn struct {
	net.Conn
	addr net.Addr
}

func (a addrConn) RemoteAddr() net.Addr { return a.addr }

func connFrom(t *testing.T, ip string) net.Conn {
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return addrConn{Conn: a, addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 1234}}
}

// The review attack on a full gateway: connections churned from a few
// networks evicted the oldest untrusted connection of any network, so the
// one new connection of a post office elsewhere was closed before its
// first request. A full gateway now closes the oldest connection of the
// network (IPv4 address or IPv6 /48) holding the most.
func TestListenerFullEvictsFromTheBusiestNetwork(t *testing.T) {
	for _, c := range []struct {
		honest string
		flood  func(i int) string
	}{
		{"198.51.100.1", func(i int) string { return fmt.Sprintf("203.0.113.%d", i%4) }},
		{"2001:db8:1::1", func(i int) string { return fmt.Sprintf("2001:db8:%d:%d::1", 2+i%2, i) }},
	} {
		inner, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l := NewListener(inner, nil, ListenerLimits{MaxConns: 64, MaxNetConns: 64})
		honest := l.admit(connFrom(t, c.honest))
		var flood []*guardedConn
		for i := range 200 {
			g := l.admit(connFrom(t, c.flood(i)))
			if g == nil {
				t.Fatal("refused")
			}
			flood = append(flood, g)
		}
		l.mu.Lock()
		gone, total := honest.gone, l.total
		l.mu.Unlock()
		if gone || total != 64 {
			t.Fatalf("%s: honest connection evicted %v, %d connections", c.honest, gone, total)
		}
		if !flood[0].gone || flood[len(flood)-1].gone {
			t.Fatalf("%s: not the oldest of the flood closed", c.honest)
		}
		l.Close()
	}
}

// The review attack on the eviction above: with connections spread one per
// network, every network held as many, and the one that came to that
// count last was closed, so a post office's new connection went at the
// next connection of the flood. Spread over networks of one or two
// connections each, a full gateway closes the oldest of all: a new
// connection lasts until as many have come after it as the gateway holds.
func TestListenerFullOfSpreadConnections(t *testing.T) {
	for _, c := range []struct {
		name   string
		honest []string
		flood  func(i int) string
	}{
		{"IPv4, one per address", []string{"198.51.100.1"}, func(i int) string { return fmt.Sprintf("10.0.%d.%d", i>>8, i&255) }},
		{"IPv6, one per /48", []string{"2001:db8:ffff::1"}, func(i int) string { return fmt.Sprintf("2001:db8:%x::1", i+1) }},
		{"IPv4, two behind the post office's address", []string{"198.51.100.1", "198.51.100.1"}, func(i int) string { return fmt.Sprintf("10.0.%d.%d", i>>8, i&255) }},
		{"IPv6, two per /48", []string{"2001:db8:ffff::1"}, func(i int) string { return fmt.Sprintf("2001:db8:%x::%x", i/2+1, i%2+1) }},
	} {
		inner, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		const max = 64
		l := NewListener(inner, nil, ListenerLimits{MaxConns: max, MaxNetConns: 64})
		n := 0
		for range max {
			l.admit(connFrom(t, c.flood(n)))
			n++
		}
		var honest []*guardedConn
		for _, a := range c.honest {
			honest = append(honest, l.admit(connFrom(t, a)))
		}
		survived := 0
		for range 2 * max {
			if l.admit(connFrom(t, c.flood(n))) == nil {
				t.Fatalf("%s: refused", c.name)
			}
			n++
			l.mu.Lock()
			gone := honest[len(honest)-1].gone
			l.mu.Unlock()
			if gone {
				break
			}
			survived++
		}
		if want := max - len(c.honest); survived < want {
			t.Fatalf("%s: the post office's newest connection survived %d connections of the flood, want %d", c.name, survived, want)
		}
		l.Close()
	}
}

// chanListener hands out the connections sent on ch.
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (c *chanListener) Accept() (net.Conn, error) {
	select {
	case x := <-c.ch:
		return x, nil
	case <-c.done:
		return nil, net.ErrClosed
	}
}
func (c *chanListener) Close() error   { c.once.Do(func() { close(c.done) }); return nil }
func (c *chanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

// counting reports whether l counts the connection c.
func (l *Listener) counting(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for e := l.untrusted.Front(); e != nil; e = e.Next() {
		if e.Value.(*guardedConn).Conn == c {
			return true
		}
	}
	return false
}

// settleHandshakes waits until the gateway holds want untrusted
// connections, each holding or waiting for a handshake slot.
func settleHandshakes(t *testing.T, l *Listener, want int) {
	t.Helper()
	state := func() (int, int) {
		l.hsSite.mu.Lock()
		hs := l.hsSite.held + l.hsSite.waiting
		l.hsSite.mu.Unlock()
		_, u := l.counts()
		return hs, u
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Microsecond) {
		if hs, u := state(); u == want && hs == u {
			time.Sleep(200 * time.Microsecond)
			if hs2, u2 := state(); hs2 == hs && u2 == u {
				return
			}
		}
	}
	hs, u := state()
	t.Fatalf("handshakes %d, untrusted connections %d, want %d", hs, u, want)
}

// The review attack on the eviction of a full gateway: handshake slots
// were fewer than connections, so a post office's new connection behind
// a flood of stalled handshakes got its slot just before it was closed,
// with a few arrivals for its TLS handshake and first request. There are
// as many handshake slots as connections now: it has its slot at once and
// keeps it until as many connections have come after it as the gateway
// holds.
func TestListenerHandshakeWindow(t *testing.T) {
	cert := testCert(t)
	tcfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	const maxConns = 300 // more than the handshake slots were by default
	for _, c := range []struct {
		honest, site string
		flood        func(i int) string
	}{
		{"198.51.100.1", "198.51.100.1", func(i int) string { return fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255) }},
		{"2001:db8:ffff::1", "2001:db8:ffff::/48", func(i int) string { return fmt.Sprintf("2001:db8:%x::1", i+1) }},
	} {
		cl := newChanListener()
		l := NewListener(cl, tcfg, ListenerLimits{MaxConns: maxConns, HandshakeTimeout: time.Hour})
		var clients []net.Conn
		// push hands a connection from ip to the listener and returns once
		// the listener counts it.
		push := func(ip string) {
			a, b := net.Pipe()
			clients = append(clients, b)
			c := addrConn{Conn: a, addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 1234}}
			cl.ch <- c
			for deadline := time.Now().Add(10 * time.Second); !l.counting(c); time.Sleep(50 * time.Microsecond) {
				if time.Now().After(deadline) {
					t.Fatal("a connection is not counted")
				}
			}
		}
		n := 0
		for range maxConns {
			push(c.flood(n))
			n++
		}
		settleHandshakes(t, l, maxConns)
		push(c.honest)
		var honest *guardedConn
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Microsecond) {
			l.mu.Lock()
			if lst := l.nets[c.site]; lst != nil {
				honest = lst.Front().Value.(*guardedConn)
			}
			l.mu.Unlock()
			l.hsSite.mu.Lock()
			k := l.hsSite.keys[c.site]
			holding := k != nil && k.held == 1
			l.hsSite.mu.Unlock()
			if honest != nil && holding {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: the post office's connection has no handshake slot", c.honest)
			}
		}
		settleHandshakes(t, l, maxConns)
		survived := 0
		for ; survived < 2*maxConns; survived++ {
			push(c.flood(n))
			n++
			settleHandshakes(t, l, maxConns)
			l.mu.Lock()
			gone := honest.gone
			l.mu.Unlock()
			if gone {
				break
			}
		}
		if survived != maxConns-1 {
			t.Fatalf("%s: its handshake slot lasted %d arrivals, want %d", c.honest, survived, maxConns-1)
		}
		l.Close()
		cl.Close()
		for _, b := range clients {
			b.Close()
		}
	}
}

// countingSigner signs slowly and records how many signatures run at once.
type countingSigner struct {
	crypto.Signer
	mu       sync.Mutex
	now, max int
}

func (c *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.mu.Lock()
	c.now++
	c.max = max(c.max, c.now)
	c.mu.Unlock()
	time.Sleep(3 * time.Millisecond)
	defer func() {
		c.mu.Lock()
		c.now--
		c.mu.Unlock()
	}()
	return c.Signer.Sign(r, digest, opts)
}

// A flood of handshakes computes at most MaxHandshakeCPU at once: from
// the client's hello, through the key exchange, to the signature, a
// handshake holds a place, with certificates given or from GetCertificate
// (as autocert's, which holds none while it runs); a client that stalls
// after its hello holds none.
func TestListenerBoundsHandshakeCPU(t *testing.T) {
	cert := testCert(t)
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	clientCfg := &tls.Config{RootCAs: pool, ServerName: "gateway.test"}
	for _, getCert := range []bool{false, true} {
		cs := &countingSigner{Signer: cert.PrivateKey.(crypto.Signer)}
		c := cert
		c.PrivateKey = cs
		var mu sync.Mutex
		var hellos, unplaced int
		cfg := &tls.Config{MinVersion: tls.VersionTLS13}
		// Called after the hello is read, before the key exchange.
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			defer mu.Unlock()
			hellos++
			if g, ok := hello.Conn.(*guardedConn); !ok || g.release == nil {
				unplaced++
			}
			return nil, nil
		}
		if getCert {
			cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if g, ok := hello.Conn.(*guardedConn); !ok || g.release != nil {
					t.Error("GetCertificate holds a place")
				}
				return &c, nil
			}
		} else {
			cfg.Certificates = []tls.Certificate{c}
		}
		l, _ := serveGuarded(t, cfg, ListenerLimits{MaxHandshakeCPU: 2, MaxNetHandshakes: 64, HandshakeTimeout: 10 * time.Second})
		dial := func() error {
			conn, err := tls.Dial("tcp", l.Addr().String(), clientCfg)
			if err == nil {
				err = conn.Close()
			}
			return err
		}
		var wg sync.WaitGroup
		errs := make(chan error, 24)
		for range 24 {
			wg.Go(func() { errs <- dial() })
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("GetCertificate %v: %v", getCert, err)
			}
		}
		if cs.max < 1 || cs.max > 2 || hellos != 24 || unplaced != 0 {
			t.Fatalf("GetCertificate %v: %d signatures at once, want at most 2; %d of %d hellos without a place", getCert, cs.max, unplaced, hellos)
		}

		// A client that sends its hello and stalls: the gateway answers,
		// and waits for it without a place.
		hello := clientHello(t, clientCfg)
		stalled, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer stalled.Close()
		if _, err := stalled.Write(hello); err != nil {
			t.Fatal(err)
		}
		stalled.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := stalled.Read(make([]byte, 1)); err != nil {
			t.Fatalf("no answer to the hello: %v", err)
		}
		// The server may still be finishing the handshakes whose clients
		// are done.
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			held, _ := l.hsSite.inUse()
			if held == 1 && l.placesHeld() == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d handshakes under way, want the stalled one; %d places held, want none", held, l.placesHeld())
			}
		}
		if err := dial(); err != nil {
			t.Fatal(err)
		}
	}
}

// A client that sends its hello and then reads nothing keeps the gateway's
// answer from being written (a net.Pipe takes a write only as the other
// end reads, like a TCP connection whose peer's window stays closed): the
// handshake waits holding no place to compute, and another one completes.
func TestListenerHandshakeWriteHoldsNoPlace(t *testing.T) {
	cert := testCert(t)
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	clientCfg := &tls.Config{RootCAs: pool, ServerName: "gateway.test"}
	inner := newChanListener()
	l := NewListener(inner, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ListenerLimits{MaxHandshakeCPU: 1, HandshakeTimeout: 5 * time.Second})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	t.Cleanup(func() { l.Close() })

	hello := clientHello(t, clientCfg)
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	inner.ch <- addrConn{Conn: a, addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}}
	go b.Write(hello) // and never reads
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		if held, _ := l.hsSite.inUse(); held == 1 && l.placesHeld() == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the handshake whose answer is not read holds a place to compute")
		}
	}

	c, s := net.Pipe()
	t.Cleanup(func() { c.Close(); s.Close() })
	inner.ch <- addrConn{Conn: s, addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 1}}
	tc := tls.Client(c, clientCfg)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := tc.HandshakeContext(ctx); err != nil {
		t.Fatalf("another handshake: %v", err)
	}
}

// clientHello returns the first flight of a TLS client with cfg.
func clientHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go tls.Client(a, cfg).Handshake()
	buf := make([]byte, 16<<10)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// The review attack on the eviction of a full gateway by a neighbour: in
// the post office's IPv6 /48, three connections of another /64 kept open
// while a spread flood fills the gateway made the /48 the busiest network,
// whose oldest connection, the post office's, went at once. A /48 now
// gives the oldest connection of its /64 holding the most.
func TestListenerFullEvictsTheNeighboursSubnet(t *testing.T) {
	const max = 256
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(inner, nil, ListenerLimits{MaxConns: max, MaxNetConns: 64})
	t.Cleanup(func() { l.Close() })
	flood := func(i int) string { return fmt.Sprintf("2001:db8:%x::1", i+1) }
	n, m := 0, 0
	neighbour := func() *guardedConn {
		m++
		return l.admit(connFrom(t, fmt.Sprintf("2001:db8:ffff:2::%x", m)))
	}
	for range max - 3 {
		l.admit(connFrom(t, flood(n)))
		n++
	}
	var nb []*guardedConn
	for range 3 {
		nb = append(nb, neighbour())
	}
	honest := l.admit(connFrom(t, "2001:db8:ffff:1::1"))
	for range 3 {
		nb = append(nb, neighbour())
	}
	survived := 0
	for ; survived < 2*max; survived++ {
		l.admit(connFrom(t, flood(n)))
		n++
		l.mu.Lock()
		gone, live := honest.gone, 0
		for _, g := range nb {
			if !g.gone {
				live++
			}
		}
		l.mu.Unlock()
		for ; live < 3; live++ { // the neighbour keeps three open
			nb = append(nb, neighbour())
		}
		if gone {
			break
		}
	}
	if survived < max-4 {
		t.Fatalf("the post office's new connection survived %d arrivals beside a neighbour in its /48, want %d", survived, max-4)
	}
}

// placesHeld returns the places to compute that handshakes hold.
func (l *Listener) placesHeld() int {
	held, _ := l.gate.inUse()
	return held
}
