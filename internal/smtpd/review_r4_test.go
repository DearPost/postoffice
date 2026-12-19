package smtpd

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// Regression (S5): senders Postfix accepts with strict_rfc821_envelopes=no
// did not parse, and a parse failure at LMTP MAIL is a refusal and so a
// bounce. ParseSender never fails: what does not parse is kept opaque,
// with the domain after its last "@".
func TestParseSender(t *testing.T) {
	for _, c := range []struct{ in, addr, domain string }{
		{"user@example.org", "user@example.org", "example.org"},
		{"user@exa_mple.com", "user@exa_mple.com", "exa_mple.com"},
		{"user@domain.", "user@domain.", "domain."},
		{"a..b@x.com", "a..b@x.com", "x.com"},
		{".a@x.com", ".a@x.com", "x.com"},
		{"user@-x.com", "user@-x.com", "-x.com"},
		{`"a b"@x.com`, `"a b"@x.com`, "x.com"},
		{"a@b@c.org", "a@b@c.org", "c.org"},
		{"noat", "noat", ""},
		{"bad\x01ctl@x.org", "badctl@x.org", "x.org"},
	} {
		p := ParseSender(c.in)
		if p.Null || p.Address() != c.addr || p.Domain != c.domain {
			t.Errorf("%q: %+v", c.in, p)
		}
	}
	// The senders of the review probe: none fails, and each keeps the
	// domain after its last "@".
	for _, s := range []string{
		"user@exa_mple.com", "user@domain.", "user@localhost", `"a b"@x.com`, `"a..b"@x.com`,
		"user@[IPv6:2001:db8::1]", "user@[192.0.2.1]", "user+tag@x.com", "a..b@x.com", ".a@x.com", "a.@x.com",
		"user@-x.com", "user@x-.com", "user@xn--bcher-kva.example", "#!$%&'*+-/=?^_`{}|~@x.com", "user@1.2.3.4",
	} {
		p := ParseSender(s)
		if p.Null || p.Address() == "" || !strings.EqualFold(p.Domain, s[strings.LastIndex(s, "@")+1:]) {
			t.Errorf("%q: %+v", s, p)
		}
	}
	if p := ParseSender(""); !p.Null {
		t.Error("empty sender is not null")
	}
	if p := ParseSender(strings.Repeat("a", 1000) + "@x.org"); len(p.Address()) > MaxPath {
		t.Errorf("unbounded sender of %d bytes", len(p.Address()))
	}
}

// Regression (S4, S5): over LMTP a bare CR is read as Postfix reads it,
// not refused, and a sender Postfix accepted is never refused at MAIL. A bare LF, which Postfix never sends, still drops the
// message; over SMTP both are refused as before.
func TestLMTPTakesWhatTheFrontAccepted(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.Mode = LMTP })
	c := dial(t, ts.addr)
	c.cmd("LHLO front.b.test", "250")
	c.cmd("MAIL FROM:<friend@mail_host.example.org> SIZE=junk BODY=BINARYMIME XFOO=1", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: one\rtwo\r\nX: y\r\r\n\r\nbody\rmore\r\n..dot\rx\r\n.\r\n")
	c.expect("250 2.0.0")
	m, tx := ts.be.last()
	if tx.From.Address() != "friend@mail_host.example.org" || tx.From.Domain != "mail_host.example.org" {
		t.Fatalf("sender %+v", tx.From)
	}
	if want := "Subject: one two\r\nX: y\r\n\r\nbody more\r\n.dot x\r\n"; string(m.Data) != want {
		t.Fatalf("data %q, want %q", m.Data, want)
	}
	c.cmd("MAIL FROM:not-even-brackets", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: x\r\n\r\nbare\nline\r\n.\r\n")
	c.expect("250 2.0.0 Not delivered: Message contains a bare CR or LF")
	// A CR at the end of a read, before the next part of the line.
	long := strings.Repeat("z", 70000)
	c.cmd("MAIL FROM:<a@example.org>", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("DATA", "354")
	c.send("Subject: x\r\n\r\n" + long + "\r" + "after\r\n.\r\n")
	c.expect("250 2.0.0")
	if m, _ := ts.be.last(); !bytes.HasSuffix(m.Data, []byte(long+" after\r\n")) {
		t.Fatalf("CR across reads: %q", m.Data[len(m.Data)-20:])
	}
	// SMTP refuses both.
	s := startServer(t, nil)
	sc := dial(t, s.addr)
	sc.cmd("EHLO mx.example.org", "250")
	sc.cmd("MAIL FROM:<friend@mail_host.example.org>", "501")
	sc.cmd("MAIL FROM:<a@example.org>", "250")
	sc.cmd("RCPT TO:<x@b.test>", "250")
	sc.cmd("DATA", "354")
	sc.send("Subject: one\rtwo\r\n\r\nbody\r\n.\r\n")
	sc.expect("550 5.5.2 Message contains a bare CR")
}

type unkeptBackend struct {
	fakeBackend
	mu   sync.Mutex
	head []byte
}

func (b *unkeptBackend) Unkept(_ context.Context, t *Transaction, head []byte, why Reply) []Reply {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.head = append([]byte(nil), head...)
	return repeat(Discarded(why), len(t.Rcpts))
}

// Regression (N5): over LMTP a message the server could not keep in memory
// was deferred forever. A backend that implements UnkeptBackend decides on
// it from the start of the message.
func TestLMTPUnkept(t *testing.T) {
	be := &unkeptBackend{fakeBackend: fakeBackend{rcpt: map[string]Reply{}}}
	ts := startServer(t, func(c *Config) { c.Mode = LMTP; c.Backend = be; c.Memory = NewBudget(1) })
	c := dial(t, ts.addr)
	c.cmd("LHLO front.b.test", "250")
	c.cmd("MAIL FROM:<a@example.org> SIZE=100000000", "250") // no refusal at MAIL for memory
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("RCPT TO:<y@b.test>", "250")
	c.cmd("DATA", "354")
	head := "Received: by front.b.test id Q1; Thu, 17 Dec 2026 10:00:00 +0000\r\nSubject: s\r\n\r\n"
	c.send(head + strings.Repeat("b", 200<<10) + "\r\n.\r\n")
	for range 2 {
		c.expect("250 2.0.0 Not delivered: Insufficient system resources")
	}
	be.mu.Lock()
	defer be.mu.Unlock()
	if len(be.head) != headCapture || !strings.HasPrefix(string(be.head), head) {
		t.Fatalf("head of %d bytes: %q", len(be.head), be.head[:min(len(be.head), 80)])
	}
}

// Regression (N6): milter packets were read into memory outside the
// budget; body chunks need none, and other large packets take it from the
// budget or are skipped, leaving the message undecided.
func TestMilterPacketsWithinBudget(t *testing.T) {
	h := &recordingMilter{resp: Reply{550, "5.7.1", "no"}}
	mem := NewBudget(32 << 10)
	addr := startMilter(t, h, mem)
	m, _ := dialMilter(t, addr, 6, postfixOffer)
	m.send(milterMail, cstr("<a@example.org>"))
	m.send(milterRcpt, cstr("<c@b.test>"))
	m.send(milterHeader, cstr("Subject", " x")) // with the space, as Postfix sends it
	for range 4 {
		m.send(milterBody, []byte(strings.Repeat("b", 1<<20-1)))
	}
	m.send(milterEOB)
	if cmd, _ := m.read(); cmd != milterReplyCode {
		t.Fatalf("large body: %q", cmd)
	}
	if got := h.got[0].Size; got != int64(len("Subject: x\r\n"))+2+4*(1<<20-1) {
		t.Fatalf("size %d", got)
	}
	// A header packet larger than the budget leaves the message undecided.
	m.send(milterMail, cstr("<a@example.org>"))
	m.send(milterRcpt, cstr("<c@b.test>"))
	m.send(milterHeader, cstr("X-Big", strings.Repeat("y", 40<<10)))
	m.send(milterEOB)
	if cmd, _ := m.read(); cmd != milterContinue {
		t.Fatalf("header over the budget: %q", cmd)
	}
	if mem.Available() != 32<<10 {
		t.Fatalf("budget not given back: %d", mem.Available())
	}
}

// The milter passes the queue id to the handler, and reports a message
// aborted before its end, and only such a message.
func TestMilterQueueIDAndAbort(t *testing.T) {
	h := &recordingMilter{}
	var mu sync.Mutex
	var aborted []string
	srv, err := NewMilterServer(MilterConfig{Handler: h.handle, Memory: NewBudget(1 << 20),
		Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Abort:   func(id string) { mu.Lock(); aborted = append(aborted, id); mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	m, _ := dialMilter(t, ln.Addr().String(), 6, postfixOffer)
	m.send(milterMail, cstr("<a@example.org>"))
	m.send(milterRcpt, cstr("<c@b.test>"))
	m.send(milterMacro, []byte{'E'}, cstr("i", "4Q1"))
	m.send(milterEOB)
	m.read()
	if h.got[0].QueueID != "4Q1" {
		t.Fatalf("queue id %q", h.got[0].QueueID)
	}
	m.send(milterAbort) // after the end of a message: nothing to give back
	m.send(milterMail, cstr("<a@example.org>"))
	m.send(milterMacro, []byte{'R'}, cstr("{i}", "4Q2", "{rcpt_addr}", "c@b.test"))
	m.send(milterRcpt, cstr("<c@b.test>"))
	m.send(milterAbort)
	m.send(milterMail, cstr("<a@example.org>"))
	m.send(milterMacro, []byte{'R'}, cstr("i", "4Q3"))
	m.send(milterRcpt, cstr("<c@b.test>"))
	m.c.Close() // cut off: not queued either
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(aborted)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(aborted, ",") != "4Q2,4Q3" {
		t.Fatalf("aborted %v", aborted)
	}
}
