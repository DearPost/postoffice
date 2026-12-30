package smtpd

import (
	"bytes"
	"context"
	stdlog "log"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Old email listeners log no client address: not for a failed STARTTLS
// handshake, garbage, an unknown command or a panic of the backend, the
// one thing they log.
func TestSessionsLogNoAddress(t *testing.T) {
	def, out, flags := slog.Default(), stdlog.Writer(), stdlog.Flags()
	defer func() { slog.SetDefault(def); stdlog.SetOutput(out); stdlog.SetFlags(flags) }()
	var buf lockedBuffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	stdlog.SetOutput(&buf)

	ts := startServer(t, func(c *Config) { c.TLS = selfSigned(t) })
	c := dial(t, ts.addr)
	c.cmd("EHLO a.example", "250")
	c.send("\x00\xffgarbage\r\n")
	c.expect("5")
	c.send("STARTTLS\r\n")
	c.expect("220 ")
	c.send("hello there, not a TLS hello\r\n")
	if _, err := c.r.ReadString('\n'); err == nil {
		t.Fatal("the session went on after a failed handshake")
	}

	be := &panicBackend{fakeBackend{rcpt: map[string]Reply{}}}
	srv, err := NewServer(Config{Mode: SMTP, Hostname: "mx.b.test", Backend: be, Memory: NewBudget(8 << 20)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	defer srv.Shutdown(context.Background())
	p := dial(t, ln.Addr().String())
	p.cmd("EHLO a.example", "250")
	p.cmd("MAIL FROM:<x@a.example>", "250")
	p.cmd("RCPT TO:<y@b.example>", "250")
	p.cmd("DATA", "354")
	p.send("Subject: x\r\n\r\nhi\r\n.\r\n")
	if _, err := p.r.ReadString('\n'); err == nil {
		t.Fatal("the connection stayed open after a panic")
	}

	got := buf.String()
	if !strings.Contains(got, "connection handler failed") || !strings.Contains(got, "panic=string") {
		t.Fatalf("the panic was not logged: %q", got)
	}
	if strings.Contains(got, "127.0.0.1") || strings.Contains(got, "backend bug") {
		t.Fatalf("a client address or the value of the panic was logged: %q", got)
	}
}
