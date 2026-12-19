package smtpd

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBackend records what it is given and answers from tables.
type fakeBackend struct {
	mu       sync.Mutex
	rcpt     map[string]Reply // local part -> reply; default 250
	data     []Reply          // replies for Data; default 250 for every recipient
	messages []Message
	txs      []Transaction
	mailFrom []Path
}

func (b *fakeBackend) Mail(_ context.Context, _ *Session, from Path, _ bool) *Reply {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mailFrom = append(b.mailFrom, from)
	if strings.HasPrefix(from.Local, "refused") {
		return &Reply{550, "5.7.1", "Sender refused"}
	}
	return nil
}

func (b *fakeBackend) Rcpt(_ context.Context, _ *Transaction, to Path) Reply {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r, ok := b.rcpt[strings.ToLower(to.Local)]; ok {
		return r
	}
	return replyRecipientOK
}

func (b *fakeBackend) Data(_ context.Context, t *Transaction, m Message) []Reply {
	b.mu.Lock()
	defer b.mu.Unlock()
	// Keep copies: the server wipes its buffers after Data returns.
	b.messages = append(b.messages, Message{Raw: append([]byte(nil), m.Raw...), Data: append([]byte(nil), m.Data...)})
	b.txs = append(b.txs, *t)
	if b.data != nil {
		return b.data
	}
	return repeat(replyDelivered, len(t.Rcpts))
}

func (b *fakeBackend) last() (Message, Transaction) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.messages[len(b.messages)-1], b.txs[len(b.txs)-1]
}

type testServer struct {
	srv  *Server
	addr string
	be   *fakeBackend
}

func startServer(t *testing.T, mutate func(*Config)) *testServer {
	t.Helper()
	be := &fakeBackend{rcpt: map[string]Reply{}}
	cfg := Config{
		Mode:     SMTP,
		Hostname: "mx.b.test",
		Backend:  be,
		Memory:   NewBudget(64 << 20),
		Now:      func() time.Time { return time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC) },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if cfg.Mode == LMTP && cfg.Trusted == nil {
		cfg.Trusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})
	return &testServer{srv: srv, addr: ln.Addr().String(), be: be}
}

type conn struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dial(t *testing.T, addr string) *conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	cc := &conn{t: t, c: c, r: bufio.NewReader(c)}
	cc.expect("220 ")
	return cc
}

func (c *conn) send(s string) {
	c.t.Helper()
	if _, err := c.c.Write([]byte(s)); err != nil {
		c.t.Fatal(err)
	}
}

// reply reads one complete (possibly multi-line) reply.
func (c *conn) reply() string {
	c.t.Helper()
	var all []string
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("read reply: %v (got %q)", err, all)
		}
		all = append(all, strings.TrimRight(line, "\r\n"))
		if len(line) < 4 || line[3] != '-' {
			return strings.Join(all, "\n")
		}
	}
}

func (c *conn) expect(prefix string) string {
	c.t.Helper()
	r := c.reply()
	if !strings.HasPrefix(r, prefix) {
		c.t.Fatalf("want %q, got %q", prefix, r)
	}
	return r
}

func (c *conn) cmd(line, prefix string) string {
	c.t.Helper()
	c.send(line + "\r\n")
	return c.expect(prefix)
}

func TestSMTPConversation(t *testing.T) {
	ts := startServer(t, nil)
	c := dial(t, ts.addr)
	ehlo := c.cmd("EHLO mail.example.org", "250-mx.b.test")
	for _, ext := range []string{"PIPELINING", "SIZE 26214400", "8BITMIME", "SMTPUTF8", "ENHANCEDSTATUSCODES"} {
		if !strings.Contains(ehlo, ext) {
			t.Errorf("EHLO lacks %s: %q", ext, ehlo)
		}
	}
	if strings.Contains(ehlo, "STARTTLS") {
		t.Error("STARTTLS offered without certificates")
	}
	c.cmd("MAIL FROM:<friend@example.org> SIZE=100 BODY=8BITMIME", "250 2.1.0")
	c.cmd("RCPT TO:<anna@b.test>", "250 2.1.5")
	c.cmd("DATA", "354 ")
	c.send("From: Friend <friend@example.org>\r\nSubject: hi\r\n\r\nHello Anna\r\n..dot line\r\n.\r\n")
	c.expect("250 2.0.0")
	m, tx := ts.be.last()
	want := "From: Friend <friend@example.org>\r\nSubject: hi\r\n\r\nHello Anna\r\n.dot line\r\n"
	if string(m.Data) != want {
		t.Fatalf("data %q", m.Data)
	}
	trace := string(m.Raw[:len(m.Raw)-len(m.Data)])
	if !strings.HasPrefix(trace, "Return-Path: <friend@example.org>\r\nReceived: from mail.example.org by mx.b.test with ESMTP;\r\n\tThu, 17 Dec 2026 10:00:00 +0000\r\n") {
		t.Fatalf("trace %q", trace)
	}
	if strings.Contains(trace, "127.0.0.1") {
		t.Fatal("trace contains the client IP")
	}
	if tx.From.Address() != "friend@example.org" || len(tx.Rcpts) != 1 || tx.Size != 100 {
		t.Fatalf("tx %+v", tx)
	}
	// A second transaction on the same connection, with the null sender.
	c.cmd("MAIL FROM:<>", "250 ")
	c.cmd("RCPT TO:<Postmaster>", "250 ")
	c.cmd("DATA", "354 ")
	c.send("Subject: x\r\n\r\nbody\r\n.\r\n")
	c.expect("250 ")
	m, tx = ts.be.last()
	if !tx.From.Null || !tx.Rcpts[0].Postmaster || !strings.HasPrefix(string(m.Raw), "Return-Path: <>\r\n") {
		t.Fatalf("null sender tx %+v", tx)
	}
	c.cmd("RSET", "250 ")
	c.cmd("NOOP", "250 ")
	c.cmd("VRFY anna", "252 ")
	// A greeting with an address literal does not put the IP into the trace.
	c.cmd("EHLO [192.0.2.7]", "250-")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	c.cmd("RCPT TO:<anna@b.test>", "250 ")
	c.cmd("DATA", "354 ")
	c.send("\r\nx\r\n.\r\n")
	c.expect("250 ")
	if m, _ = ts.be.last(); strings.Contains(string(m.Raw), "192.0.2.7") || !strings.Contains(string(m.Raw), "from unknown by") {
		t.Fatalf("trace %q", m.Raw)
	}
	c.cmd("QUIT", "221 ")
}

func TestPipelining(t *testing.T) {
	ts := startServer(t, nil)
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250-")
	c.send("MAIL FROM:<a@example.org>\r\nRCPT TO:<x@b.test>\r\nRCPT TO:<y@b.test>\r\nDATA\r\n")
	c.expect("250 2.1.0")
	c.expect("250 2.1.5")
	c.expect("250 2.1.5")
	c.expect("354 ")
	c.send("\r\nbody\r\n.\r\nQUIT\r\n")
	c.expect("250 ")
	c.expect("221 ")
	_, tx := ts.be.last()
	if len(tx.Rcpts) != 2 {
		t.Fatalf("rcpts %d", len(tx.Rcpts))
	}
}

func TestLMTPRepliesPerRecipient(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.Mode = LMTP })
	ts.be.data = []Reply{replyDelivered, {452, "4.3.1", "Cache full"}, {550, "5.7.1", "No"}}
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "500 ") // LMTP knows only LHLO (RFC 2033, section 4.1)
	lhlo := c.cmd("LHLO front.b.test", "250-")
	if strings.Contains(lhlo, "STARTTLS") {
		t.Fatal("LMTP offers STARTTLS")
	}
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	for _, r := range []string{"x", "y", "z"} {
		c.cmd("RCPT TO:<"+r+"@b.test>", "250 ")
	}
	c.cmd("DATA", "354 ")
	c.send("Subject: s\r\n\r\nb\r\n.\r\n")
	c.expect("250 2.0.0")
	c.expect("452 4.3.1")
	c.expect("550 5.7.1")
	m, _ := ts.be.last()
	if !strings.Contains(string(m.Raw), "with LMTP;") {
		t.Fatalf("trace %q", m.Raw)
	}
}

func TestSMTPAggregate(t *testing.T) {
	ok, temp, perm := replyDelivered, Reply{452, "4.3.1", "full"}, Reply{550, "5.7.1", "no"}
	for _, tc := range []struct {
		in   []Reply
		code int
	}{
		{[]Reply{ok, ok}, 250},
		{[]Reply{ok, temp}, 452},
		{[]Reply{perm, temp}, 452},
		{[]Reply{ok, perm}, 451},
		{[]Reply{perm, perm}, 550},
	} {
		if got := aggregate(tc.in); got.Code != tc.code {
			t.Errorf("%v: got %v", tc.in, got)
		}
	}
	ts := startServer(t, nil)
	ts.be.data = []Reply{ok, perm}
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250-")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	c.cmd("RCPT TO:<x@b.test>", "250 ")
	c.cmd("RCPT TO:<y@b.test>", "250 ")
	c.cmd("DATA", "354 ")
	c.send("\r\nb\r\n.\r\n")
	c.expect("451 4.3.0")
}

func TestBareNewlinesAndSmuggling(t *testing.T) {
	ts := startServer(t, nil)
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250-")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	c.cmd("RCPT TO:<x@b.test>", "250 ")
	c.cmd("DATA", "354 ")
	// "\n.\r\n" and "\r.\r\n" are not the end of data: the smuggled
	// transaction stays inside the (refused) message.
	c.send("Subject: s\r\n\r\nhi\n.\r\nMAIL FROM:<evil@example.org>\r\nRCPT TO:<victim@b.test>\r\nDATA\r\nforged\r.\r\nmore\r\n.\r\n")
	c.expect("550 5.5.2")
	c.cmd("NOOP", "250 ")
	ts.be.mu.Lock()
	n := len(ts.be.messages)
	for _, p := range ts.be.mailFrom {
		if p.Local == "evil" {
			t.Error("smuggled MAIL command was executed")
		}
	}
	ts.be.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d messages delivered", n)
	}
}

func TestSizeLimits(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.MaxMessageBytes = 1000 })
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250-")
	c.cmd("MAIL FROM:<a@example.org> SIZE=1001", "552 5.3.4")
	c.cmd("MAIL FROM:<a@example.org> SIZE=10", "250 ")
	c.cmd("RCPT TO:<x@b.test>", "250 ")
	c.cmd("DATA", "354 ")
	c.send("\r\n" + strings.Repeat("x", 2000) + "\r\n.\r\n")
	c.expect("552 5.3.4")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
}

func TestMemoryBudget(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.Memory = NewBudget(100) })
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250-")
	c.cmd("MAIL FROM:<a@example.org> SIZE=5000", "452 4.3.1")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	c.cmd("RCPT TO:<x@b.test>", "250 ")
	c.cmd("DATA", "354 ")
	c.send("\r\nbody\r\n.\r\n")
	c.expect("452 4.3.1")
	if got := ts.srv.cfg.Memory.Available(); got != 100 {
		t.Fatalf("budget not returned: %d", got)
	}
}

func TestBudgetReturnedAfterMessages(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.Memory = NewBudget(4 << 20) })
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250-")
	for i := 0; i < 3; i++ {
		c.cmd("MAIL FROM:<a@example.org>", "250 ")
		c.cmd("RCPT TO:<x@b.test>", "250 ")
		c.cmd("DATA", "354 ")
		c.send("\r\n" + strings.Repeat("y", 1<<20) + "\r\n.\r\n")
		c.expect("250 ")
	}
	if got := ts.srv.cfg.Memory.Available(); got != 4<<20 {
		t.Fatalf("budget leaks: %d", got)
	}
}

func TestCommandErrors(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.MaxErrors = 30 })
	ts.be.rcpt["nobody"] = Reply{550, "5.1.1", "No such address"}
	c := dial(t, ts.addr)
	c.cmd("MAIL FROM:<a@example.org>", "503 Send") // no enhanced codes before EHLO (RFC 2034)
	c.cmd("HELO", "501 ")
	c.cmd("EHLO bad_name!", "501 ")
	c.cmd("HELO a.example", "250 mx.b.test")
	c.cmd("MAIL FROM:<a@example.org>", "250 Sender") // no enhanced codes after HELO
	c.cmd("EHLO a.example", "250-")
	c.cmd("RCPT TO:<x@b.test>", "503 5.5.1")
	c.cmd("DATA", "503 5.5.1")
	c.cmd("MAIL FROM:a@example.org", "501 5.1.3")
	c.cmd("MAIL FROM:<a@example.org> FOO=1", "555 5.5.4")
	c.cmd("MAIL FROM:<a@example.org> BODY=BINARYMIME", "555 5.5.4")
	c.cmd("MAIL FROM:<анна@example.org>", "550 5.6.7")
	c.cmd("MAIL FROM:<refused@example.org>", "550 5.7.1")
	c.cmd("MAIL FROM:<анна@example.org> SMTPUTF8", "250 ")
	c.cmd("MAIL FROM:<a@example.org>", "503 5.5.1")
	c.cmd("RCPT TO:<nobody@b.test>", "550 5.1.1")
	c.cmd("RCPT TO:<x@b.test> NOTIFY=NEVER", "555 5.5.4")
	c.cmd("RCPT TO:<>", "501 5.1.3")
	c.cmd("DATA", "554 5.5.1")
	c.cmd("RCPT TO:<юля@b.test>", "250 ")
	c.cmd("RSET", "250 ")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	c.cmd("RCPT TO:<юля@b.test>", "553 5.6.7")
	c.cmd("STARTTLS", "502 5.5.1")
	c.cmd("BDAT 10 LAST", "502 5.5.1")
	c.cmd("XYZZY", "500 5.5.2")
	c.cmd("DATA now", "501 5.5.4")
	c.send(strings.Repeat("A", 5000) + "\r\n")
	c.expect("500 5.5.2")
	c.cmd("NOOP", "250 ")
}

func TestTooManyErrorsCloses(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.MaxErrors = 3 })
	c := dial(t, ts.addr)
	c.cmd("FOO", "500 ")
	c.cmd("BAR", "500 ")
	c.send("BAZ\r\n")
	c.expect("500 ")
	c.expect("421 Too many errors")
	if _, err := c.r.ReadByte(); err == nil {
		t.Fatal("connection still open")
	}
}

func TestRecipientLimits(t *testing.T) {
	ts := startServer(t, nil)
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250-")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	for i := 0; i < 100; i++ {
		c.cmd("RCPT TO:<u"+string(rune('a'+i%26))+"@b.test>", "250 ")
	}
	c.cmd("RCPT TO:<more@b.test>", "452 4.5.3")

	ts.be.rcpt["nobody"] = Reply{550, "5.1.1", "No such address"}
	c2 := dial(t, ts.addr)
	c2.cmd("EHLO a.example", "250-")
	c2.cmd("MAIL FROM:<a@example.org>", "250 ")
	for i := 0; i < 19; i++ {
		c2.cmd("RCPT TO:<nobody@b.test>", "550 ")
	}
	c2.send("RCPT TO:<nobody@b.test>\r\n")
	c2.expect("550 ")
	c2.expect("421 4.7.0")
}

func TestTimeoutAndShutdown(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.CommandTimeout = 200 * time.Millisecond })
	c := dial(t, ts.addr)
	c.expect("421 Timeout")

	ts2 := startServer(t, nil)
	c2 := dial(t, ts2.addr)
	c2.cmd("EHLO a.example", "250-")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go ts2.srv.Shutdown(ctx)
	c2.expect("421 4.3.2")
}

func TestShutdownLetsDataFinish(t *testing.T) {
	ts := startServer(t, nil)
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250-")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	c.cmd("RCPT TO:<x@b.test>", "250 ")
	c.cmd("DATA", "354 ")
	c.send("Subject: s\r\n")
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- ts.srv.Shutdown(ctx)
	}()
	time.Sleep(100 * time.Millisecond)
	c.send("\r\nbody\r\n.\r\n")
	c.expect("250 ")
	c.send("NOOP\r\n")
	c.expect("421 4.3.2")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestConnectionLimits(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.MaxSessionsPerIP = 2 })
	dial(t, ts.addr)
	dial(t, ts.addr)
	c, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.HasPrefix(line, "421 4.3.2") {
		t.Fatalf("third connection got %q", line)
	}
}

func TestTrustedNetworks(t *testing.T) {
	ts := startServer(t, func(c *Config) {
		c.Mode = LMTP
		c.Trusted = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	})
	c, err := net.Dial("tcp", ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := bufio.NewReader(c).ReadByte(); err == nil {
		t.Fatal("untrusted client got a greeting")
	}
	// Unix sockets are always local.
	be := &fakeBackend{rcpt: map[string]Reply{}}
	srv, _ := NewServer(Config{Mode: LMTP, Hostname: "x.test", Backend: be, Memory: NewBudget(1 << 20), Trusted: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	path := t.TempDir() + "/lmtp.sock"
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Shutdown(context.Background())
	uc, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.SetDeadline(time.Now().Add(5 * time.Second))
	if line, _ := bufio.NewReader(uc).ReadString('\n'); !strings.HasPrefix(line, "220 x.test LMTP") {
		t.Fatalf("unix greeting %q", line)
	}
}

func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mx.b.test"},
		DNSNames:     []string{"mx.b.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

func TestSTARTTLS(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.TLS = selfSigned(t) })
	c := dial(t, ts.addr)
	if ehlo := c.cmd("EHLO a.example", "250-"); !strings.Contains(ehlo, "STARTTLS") {
		t.Fatal("STARTTLS not offered")
	}
	c.cmd("STARTTLS now", "501 ")
	// The pipelined NOOP arrived in plain text and must be ignored.
	c.send("STARTTLS\r\nNOOP\r\n")
	c.expect("220 2.0.0")
	tc := tls.Client(c.c, &tls.Config{ServerName: "mx.b.test", InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	c.c, c.r = tc, bufio.NewReader(tc)
	c.cmd("MAIL FROM:<a@example.org>", "503 ") // EHLO again first
	if ehlo := c.cmd("EHLO a.example", "250-"); strings.Contains(ehlo, "STARTTLS") {
		t.Fatal("STARTTLS offered inside TLS")
	}
	c.cmd("STARTTLS", "503 5.5.1")
	c.cmd("MAIL FROM:<a@example.org>", "250 ")
	c.cmd("RCPT TO:<x@b.test>", "250 ")
	c.cmd("DATA", "354 ")
	c.send("\r\nsecret\r\n.\r\n")
	c.expect("250 ")
	m, tx := ts.be.last()
	if !tx.Session.TLS || !strings.Contains(string(m.Raw), "with ESMTPS;") {
		t.Fatalf("trace %q", m.Raw)
	}
}

func TestReplyFormat(t *testing.T) {
	r := Reply{550, "5.7.1", "Привет anna@b.test\nsecond line"}
	got := string(r.format(true))
	want := "550-5.7.1 ?????? anna@b.test\r\n550 5.7.1 second line\r\n"
	if got != want {
		t.Fatalf("got %q", got)
	}
	long := Reply{550, "5.7.1", strings.Repeat("word ", 300)}
	for _, l := range strings.Split(strings.TrimSuffix(string(long.format(true)), "\r\n"), "\r\n") {
		if len(l)+2 > maxReplyLine || !strings.HasPrefix(l, "550") {
			t.Fatalf("bad line %q", l)
		}
	}
	if s := (Reply{450, "4.7.1", "Try\nlater"}).String(); s != "450 4.7.1 Try later" {
		t.Fatalf("String %q", s)
	}
	if PolicyReply(replyRecipientOK) != "DUNNO" || PolicyReply(Reply{550, "5.1.1", "No"}) != "550 5.1.1 No" {
		t.Fatal("PolicyReply")
	}
}
