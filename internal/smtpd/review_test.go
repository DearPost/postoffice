package smtpd

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Idle clients that declare the largest SIZE and stop after DATA must not
// hold the memory budget: the first reservation is capped and the buffer
// grows only with data that really arrives.
func TestDeclaredSizeDoesNotHoldBudget(t *testing.T) {
	budget := NewBudget(256 << 20)
	ts := startServer(t, func(c *Config) {
		c.Memory = budget
		c.MaxMessageBytes = 25 << 20
		c.MaxSessionsPerIP = 20
	})
	for i := 0; i < 10; i++ {
		c := dial(t, ts.addr)
		c.cmd("EHLO a.example", "250")
		c.cmd(fmt.Sprintf("MAIL FROM:<x@a.example> SIZE=%d", 25<<20), "250")
		c.cmd("RCPT TO:<y@b.example>", "250")
		c.cmd("DATA", "354")
	}
	deadline := time.Now().Add(2 * time.Second)
	for budget.Available() > 256<<20-10*(maxFirstReserve+4096) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond) // the last session may still be reserving
	}
	if used := 256<<20 - budget.Available(); used > 10*(maxFirstReserve+4096) {
		t.Fatalf("10 stalled sessions hold %d MiB", used>>20)
	}
	c := dial(t, ts.addr)
	c.cmd("EHLO h.example", "250")
	c.cmd("MAIL FROM:<h@h.example> SIZE=100000", "250")
}

// A large message still arrives whole: the buffer grows past the first
// reservation.
func TestLargeMessageGrowsBuffer(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.MaxMessageBytes = 8 << 20 })
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250")
	c.cmd(fmt.Sprintf("MAIL FROM:<x@a.example> SIZE=%d", 3<<20), "250")
	c.cmd("RCPT TO:<y@b.example>", "250")
	c.cmd("DATA", "354")
	line := strings.Repeat("x", 998) + "\r\n"
	body := strings.Repeat(line, (3<<20)/len(line))
	c.send("Subject: big\r\n\r\n" + body + ".\r\n")
	c.expect("250")
	m, _ := ts.be.last()
	if len(m.Data) != len("Subject: big\r\n\r\n")+len(body) {
		t.Fatalf("got %d bytes", len(m.Data))
	}
}

// NOOP and friends cannot keep a connection open forever.
func TestJunkCommandsClose(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.MaxJunk = 5; c.MaxErrors = 3 })
	c := dial(t, ts.addr)
	for i := 0; i < 5; i++ {
		c.cmd("NOOP", "250")
	}
	c.cmd("NOOP", "250")
	c.cmd("RSET", "250")
	c.send("VRFY x\r\n")
	c.expect("252")
	c.expect("421")
	// A delivered message starts the count again.
	c = dial(t, ts.addr)
	c.cmd("EHLO a.example", "250")
	for i := 0; i < 4; i++ {
		c.cmd("NOOP", "250")
	}
	c.cmd("MAIL FROM:<x@a.example>", "250")
	c.cmd("RCPT TO:<y@b.example>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: x\r\n\r\nhi\r\n.\r\n")
	c.expect("250")
	for i := 0; i < 5; i++ {
		c.cmd("NOOP", "250")
	}
}

// The trusted front server of LMTP is never cut off for rejected
// recipients or errors, and DATA without recipients is 503 (RFC 2033,
// section 4.2).
func TestLMTPFrontServerNotCutOff(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.Mode = LMTP; c.MaxRejected = 2; c.MaxErrors = 2 })
	ts.be.rcpt["nobody"] = Reply{550, "5.1.1", "No such address here"}
	c := dial(t, ts.addr)
	c.cmd("LHLO front.example", "250")
	c.cmd("MAIL FROM:<x@a.example>", "250")
	for i := 0; i < 5; i++ {
		c.cmd("RCPT TO:<nobody@b.example>", "550")
	}
	c.cmd("DATA", "503 5.5.1")
	for i := 0; i < 5; i++ {
		c.cmd("BOGUS", "500")
	}
	c.cmd("RSET", "250")
	c.cmd("MAIL FROM:<x@a.example>", "250")
	c.cmd("RCPT TO:<anna@b.example>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: x\r\n\r\nhi\r\n.\r\n")
	c.expect("250")
}

// Parameters belong to ESMTP: after a plain HELO they are refused.
func TestNoParametersAfterHELO(t *testing.T) {
	ts := startServer(t, nil)
	c := dial(t, ts.addr)
	c.cmd("HELO a.example", "250")
	c.cmd("MAIL FROM:<x@a.example> SIZE=100", "555")
	c.cmd("MAIL FROM:<x@a.example> BODY=8BITMIME", "555")
	c.cmd("MAIL FROM:<x@a.example>", "250")
}

// Greetings with underscores, common for Windows machines, are accepted.
func TestHeloWithUnderscore(t *testing.T) {
	ts := startServer(t, nil)
	c := dial(t, ts.addr)
	c.cmd("EHLO DESKTOP_42.corp.example", "250")
	c.cmd("HELO my_host", "250")
	c.cmd("EHLO bad..name", "501")
}

// Return-Path fields from the client are removed; only the one added at
// final delivery remains (RFC 5321, section 4.4).
func TestReturnPathRemoved(t *testing.T) {
	ts := startServer(t, nil)
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250")
	c.cmd("MAIL FROM:<real@a.example>", "250")
	c.cmd("RCPT TO:<y@b.example>", "250")
	c.cmd("DATA", "354")
	c.send("Return-Path: <forged@bank.example>\r\nSubject: hi\r\nreturn-path:\r\n <x@y.example>\r\nX-Note: Return-Path: stays in a value\r\n\r\nReturn-Path: in the body stays\r\n.\r\n")
	c.expect("250")
	m, _ := ts.be.last()
	want := "Subject: hi\r\nX-Note: Return-Path: stays in a value\r\n\r\nReturn-Path: in the body stays\r\n"
	if string(m.Data) != want {
		t.Fatalf("data %q", m.Data)
	}
	if n := strings.Count(strings.ToLower(string(m.Raw)), "return-path:"); n != 3 {
		t.Fatalf("raw has %d Return-Path mentions: %q", n, m.Raw)
	}
	if !strings.HasPrefix(string(m.Raw), "Return-Path: <real@a.example>\r\n") {
		t.Fatalf("raw %q", m.Raw)
	}
}

type panicBackend struct{ fakeBackend }

func (b *panicBackend) Data(context.Context, *Transaction, Message) []Reply { panic("backend bug") }

// A panic in the backend ends one connection, gives its memory back and
// leaves the server running.
func TestBackendPanicIsContained(t *testing.T) {
	budget := NewBudget(8 << 20)
	be := &panicBackend{fakeBackend{rcpt: map[string]Reply{}}}
	srv, err := NewServer(Config{Mode: SMTP, Hostname: "mx.b.test", Backend: be, Memory: budget})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(ln)
	defer srv.Shutdown(context.Background())
	for i := 0; i < 2; i++ {
		c := dial(t, ln.Addr().String())
		c.cmd("EHLO a.example", "250")
		c.cmd("MAIL FROM:<x@a.example>", "250")
		c.cmd("RCPT TO:<y@b.example>", "250")
		c.cmd("DATA", "354")
		c.send("Subject: x\r\n\r\nhi\r\n.\r\n")
		if _, err := c.r.ReadString('\n'); err == nil {
			t.Fatal("connection stayed open after a panic")
		}
	}
	deadline := time.Now().Add(time.Second)
	for budget.Available() != 8<<20 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if budget.Available() != 8<<20 {
		t.Fatalf("budget not returned: %d", budget.Available())
	}
}

// An LMTP, policy or socketmap listener with no trusted networks serves
// unix sockets only.
func TestEmptyTrustedMeansUnixOnly(t *testing.T) {
	srv, err := NewServer(Config{Mode: LMTP, Hostname: "x.test", Backend: &fakeBackend{rcpt: map[string]Reply{}}, Memory: NewBudget(1 << 20), Trusted: []netip.Prefix{}})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(ln)
	defer srv.Shutdown(context.Background())
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := bufio.NewReader(c).ReadString('\n'); err == nil {
		t.Fatal("TCP client served without a trusted network")
	}
	c.Close()

	dir, err := os.MkdirTemp("", "smtpd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "lmtp.sock")
	uln, err := net.Listen("unix", path)
	if err != nil {
		t.Skip("no unix sockets:", err)
	}
	go srv.Serve(uln)
	uc, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.SetDeadline(time.Now().Add(2 * time.Second))
	if l, err := bufio.NewReader(uc).ReadString('\n'); err != nil || !strings.HasPrefix(l, "220") {
		t.Fatalf("unix socket: %q %v", l, err)
	}

	pol, _ := NewPolicyServer(PolicyConfig{Handler: func(context.Context, map[string]string) string { return PolicyDunno }})
	pln, _ := net.Listen("tcp", "127.0.0.1:0")
	go pol.Serve(pln)
	defer pol.Shutdown(context.Background())
	pc, _ := net.Dial("tcp", pln.Addr().String())
	defer pc.Close()
	pc.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(pc, "request=smtpd_access_policy\nprotocol_state=RCPT\n\n")
	if _, err := bufio.NewReader(pc).ReadString('\n'); err == nil {
		t.Fatal("policy served a TCP client without a trusted network")
	}
}

// Connections are counted per client network and, for IPv6, also per
// /48, so a client with a whole site cannot take every slot.
func TestConnectionsPerSite(t *testing.T) {
	l := newListener(1000, 2, false, nil, nil)
	l.mu.Lock()
	defer l.mu.Unlock()
	admitted := 0
	for i := 0; i < 100; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:%x::1", i))
		if l.admitLocked(clientNetwork(ip), clientSite(ip)) {
			admitted++
		}
	}
	if admitted != siteFactor*2 {
		t.Fatalf("one /48 got %d connections", admitted)
	}
	ip := netip.MustParseAddr("2001:db8:2::1")
	if !l.admitLocked(clientNetwork(ip), clientSite(ip)) {
		t.Fatal("another site refused")
	}
	v4 := netip.MustParseAddr("192.0.2.1")
	if !l.admitLocked(clientNetwork(v4), clientSite(v4)) || !l.admitLocked(clientNetwork(v4), clientSite(v4)) || l.admitLocked(clientNetwork(v4), clientSite(v4)) {
		t.Fatal("IPv4 limit per address")
	}
	l.releaseLocked(clientNetwork(v4), clientSite(v4))
	if !l.admitLocked(clientNetwork(v4), clientSite(v4)) {
		t.Fatal("slot not released")
	}
}

// Regression (P5): over LMTP the front server has accepted the message
// already: a message too big or with bare line ends is dropped with its
// reason, never refused, so the front server writes no notice.
func TestLMTPDropsInsteadOfRefusing(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.Mode = LMTP; c.MaxMessageBytes = 1000 })
	c := dial(t, ts.addr)
	c.cmd("LHLO front.b.test", "250")
	c.cmd("MAIL FROM:<a@example.org> SIZE=5000", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("RCPT TO:<y@b.test>", "250")
	c.cmd("DATA", "354")
	c.send(strings.Repeat("y", 5000) + "\r\n.\r\n")
	for range 2 {
		c.expect("250 2.0.0 Not delivered: Message size exceeds")
	}
	c.cmd("MAIL FROM:<a@example.org>", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: x\r\n\r\nbare\nline\r\n.\r\n")
	c.expect("250 2.0.0 Not delivered: Message contains a bare CR or LF")
	// Over SMTP the sender's server is on the line and is refused.
	s := startServer(t, func(c *Config) { c.MaxMessageBytes = 1000 })
	sc := dial(t, s.addr)
	sc.cmd("EHLO mx.example.org", "250")
	sc.cmd("MAIL FROM:<a@example.org> SIZE=5000", "552")
}

type endBackend struct {
	fakeBackend
	mu    sync.Mutex
	ended int
}

func (b *endBackend) Rcpt(ctx context.Context, t *Transaction, to Path) Reply {
	if t.State == nil {
		t.State = true
		t.OnEnd(func() { b.mu.Lock(); b.ended++; b.mu.Unlock() })
	}
	return b.fakeBackend.Rcpt(ctx, t, to)
}

func (b *endBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ended
}

// What a backend reserves for a transaction is given back however the
// transaction ends.
func TestTransactionEnd(t *testing.T) {
	be := &endBackend{fakeBackend: fakeBackend{rcpt: map[string]Reply{}}}
	ts := startServer(t, func(c *Config) { c.Backend = be })
	c := dial(t, ts.addr)
	c.cmd("EHLO mx.example.org", "250")
	c.cmd("MAIL FROM:<a@example.org>", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("RCPT TO:<y@b.test>", "250")
	c.cmd("RSET", "250")
	c.cmd("MAIL FROM:<a@example.org>", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: x\r\n\r\nhi\r\n.\r\n")
	c.expect("250")
	c.cmd("MAIL FROM:<a@example.org>", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("EHLO mx.example.org", "250")
	c.cmd("MAIL FROM:<a@example.org>", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for be.count() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := be.count(); n != 4 {
		t.Fatalf("%d transactions ended, want 4", n)
	}
}
