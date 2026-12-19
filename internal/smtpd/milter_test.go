package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// postfixOffer is what Postfix 3 offers in its option negotiation:
// version 6, every action and every protocol step.
const postfixOffer = 0x1fffff

func milterPacket(cmd byte, data ...[]byte) []byte {
	body := append([]byte{cmd}, bytes.Join(data, nil)...)
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(body)))
	return append(head[:], body...)
}

func cstr(s ...string) []byte {
	var b []byte
	for _, x := range s {
		b = append(append(b, x...), 0)
	}
	return b
}

type milterClient struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func (m *milterClient) send(cmd byte, data ...[]byte) {
	m.t.Helper()
	if _, err := m.c.Write(milterPacket(cmd, data...)); err != nil {
		m.t.Fatal(err)
	}
}

func (m *milterClient) read() (byte, []byte) {
	m.t.Helper()
	var head [4]byte
	if _, err := io.ReadFull(m.r, head[:]); err != nil {
		m.t.Fatalf("read: %v", err)
	}
	b := make([]byte, binary.BigEndian.Uint32(head[:]))
	if _, err := io.ReadFull(m.r, b); err != nil {
		m.t.Fatal(err)
	}
	return b[0], b[1:]
}

type recordingMilter struct {
	mu   sync.Mutex
	got  []MilterMessage
	resp Reply
}

func (h *recordingMilter) handle(_ context.Context, m *MilterMessage) Reply {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := *m
	c.Header = append([]byte(nil), m.Header...)
	h.got = append(h.got, c)
	return h.resp
}

func startMilter(t *testing.T, h *recordingMilter, mem *Budget) string {
	t.Helper()
	srv, err := NewMilterServer(MilterConfig{Handler: h.handle, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Memory: mem})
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
	return ln.Addr().String()
}

func dialMilter(t *testing.T, addr string, version, protocol uint32) (*milterClient, uint32) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	m := &milterClient{t: t, c: c, r: bufio.NewReader(c)}
	opt := make([]byte, 12)
	binary.BigEndian.PutUint32(opt[0:4], version)
	binary.BigEndian.PutUint32(opt[4:8], 0x1ff)
	binary.BigEndian.PutUint32(opt[8:12], protocol)
	m.send(milterOptNeg, opt)
	cmd, data := m.read()
	if cmd != milterOptNeg || len(data) != 12 {
		t.Fatalf("option negotiation %q %x", cmd, data)
	}
	if v := binary.BigEndian.Uint32(data[0:4]); v != min(version, 6) {
		t.Fatalf("version %d", v)
	}
	if a := binary.BigEndian.Uint32(data[4:8]); a != 0 {
		t.Fatalf("actions %x: the milter never changes messages", a)
	}
	flags := binary.BigEndian.Uint32(data[8:12])
	if flags&^protocol != 0 {
		t.Fatalf("flags %x beyond the offer %x", flags, protocol)
	}
	return m, flags
}

func TestMilterConversation(t *testing.T) {
	h := &recordingMilter{resp: Reply{550, "5.7.1", "This address takes letters from people only"}}
	addr := startMilter(t, h, NewBudget(16<<20))
	m, flags := dialMilter(t, addr, 6, postfixOffer)
	if flags != milterWanted {
		t.Fatalf("flags %x", flags)
	}
	// Postfix sends macros, MAIL, RCPT, headers and body without waiting
	// for answers, then waits at the end of the message.
	m.send(milterMacro, []byte{'M'}, cstr("i", "4XyZ"))
	m.send(milterMail, cstr("<friend@example.org>", "SIZE=100"))
	m.send(milterRcpt, cstr("<anna@b.test>"))
	m.send(milterRcpt, cstr("<boris@b.test>"))
	m.send(milterHeader, cstr("Subject", " Hello"))
	m.send(milterHeader, cstr("X-Long", " first\n\tsecond"))
	m.send(milterHeader, cstr("X-NoSp", "value"))
	m.send(milterBody, []byte(strings.Repeat("x", 70000)))
	m.send(milterBody, []byte("tail\r\n"))
	m.send(milterEOB)
	cmd, data := m.read()
	if cmd != milterReplyCode || string(data) != "550 5.7.1 This address takes letters from people only\x00" {
		t.Fatalf("reply %q %q", cmd, data)
	}
	got := h.got[0]
	if got.From.Address() != "friend@example.org" || len(got.Rcpts) != 2 || got.Rcpts[1].Address() != "boris@b.test" {
		t.Fatalf("envelope %+v", got)
	}
	if string(got.Header) != "Subject: Hello\r\nX-Long: first\r\n\tsecond\r\nX-NoSp:value\r\n" {
		t.Fatalf("header %q", got.Header)
	}
	if got.Size != int64(len(got.Header))+2+70006 {
		t.Fatalf("size %d", got.Size)
	}
	// The next message on the same connection starts afresh; an accepted
	// message is answered with continue.
	h.resp = Reply{}
	m.send(milterAbort)
	m.send(milterMail, cstr("<a@example.org>"))
	m.send(milterRcpt, cstr("<c@b.test>"))
	m.send(milterEOB)
	if cmd, _ := m.read(); cmd != milterContinue {
		t.Fatalf("accepted: %q", cmd)
	}
	if len(h.got) != 2 || len(h.got[1].Rcpts) != 1 || len(h.got[1].Header) != 0 {
		t.Fatalf("second message %+v", h.got[1])
	}
	m.send(milterQuit)
}

// A mail server that offers no "no reply" steps gets an answer to every
// step it sends.
func TestMilterAnswersEveryStepWhenAsked(t *testing.T) {
	h := &recordingMilter{resp: Reply{451, "4.3.1", "Try later"}}
	addr := startMilter(t, h, NewBudget(16<<20))
	m, flags := dialMilter(t, addr, 2, 0x3f)
	if flags != milterNoConnect|milterNoHelo {
		t.Fatalf("flags %x", flags)
	}
	for _, step := range []struct {
		cmd  byte
		data []byte
	}{
		{milterMail, cstr("<>")},
		{milterRcpt, cstr("<anna@b.test>")},
		{milterData, nil},
		{milterHeader, cstr("Subject", "x")},
		{milterEOH, nil},
		{milterBody, []byte("hi\r\n")},
	} {
		m.send(step.cmd, step.data)
		if cmd, _ := m.read(); cmd != milterContinue {
			t.Fatalf("step %q: %q", step.cmd, cmd)
		}
	}
	m.send(milterEOB)
	if cmd, data := m.read(); cmd != milterReplyCode || !strings.HasPrefix(string(data), "451 4.3.1") {
		t.Fatalf("end: %q %q", cmd, data)
	}
	if !h.got[0].From.Null {
		t.Fatal("null sender lost")
	}
}

// What the milter cannot judge goes on undecided: LMTP judges it from the
// whole message.
func TestMilterLetsUndecidedThrough(t *testing.T) {
	h := &recordingMilter{resp: Reply{550, "5.7.1", "no"}}
	addr := startMilter(t, h, NewBudget(64<<10))
	m, _ := dialMilter(t, addr, 6, postfixOffer)
	// A header over the memory budget.
	m.send(milterMail, cstr("<a@example.org>"))
	m.send(milterRcpt, cstr("<c@b.test>"))
	for i := 0; i < 10; i++ {
		m.send(milterHeader, cstr("X-Big", strings.Repeat("y", 10000)))
	}
	m.send(milterEOB)
	if cmd, _ := m.read(); cmd != milterContinue {
		t.Fatalf("over the budget: %q", cmd)
	}
	// A recipient that does not parse.
	m.send(milterMail, cstr("<a@example.org>"))
	m.send(milterRcpt, cstr("<not an address>"))
	m.send(milterEOB)
	if cmd, _ := m.read(); cmd != milterContinue {
		t.Fatalf("bad recipient: %q", cmd)
	}
	if len(h.got) != 0 {
		t.Fatalf("handler called for undecided messages: %d", len(h.got))
	}
}

// The connection is closed on anything that is not the milter protocol.
func TestMilterRefusesJunk(t *testing.T) {
	addr := startMilter(t, &recordingMilter{}, NewBudget(1<<20))
	for _, junk := range [][]byte{
		milterPacket(milterMail, cstr("<a@b.test>")), // before the negotiation
		{0xff, 0xff, 0xff, 0xff, 'O'},                // oversized packet
		{0, 0, 0, 0},                                 // empty packet
	} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write(junk)
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatalf("answered %x", junk)
		}
		c.Close()
	}
}

func FuzzMilter(f *testing.F) {
	opt := make([]byte, 12)
	binary.BigEndian.PutUint32(opt[0:4], 6)
	binary.BigEndian.PutUint32(opt[8:12], postfixOffer)
	f.Add(bytes.Join([][]byte{
		milterPacket(milterOptNeg, opt),
		milterPacket(milterMail, cstr("<a@b.test>")),
		milterPacket(milterRcpt, cstr("<c@d.test>")),
		milterPacket(milterHeader, cstr("Subject", "x")),
		milterPacket(milterBody, []byte("hi")),
		milterPacket(milterEOB),
	}, nil))
	f.Add(milterPacket(milterOptNeg, opt[:4]))
	f.Fuzz(func(t *testing.T, in []byte) {
		mem := NewBudget(1 << 20)
		calls := 0
		cfg := &MilterConfig{
			Handler: func(_ context.Context, m *MilterMessage) Reply {
				calls++
				if len(m.Rcpts) == 0 || len(m.Rcpts) > maxMilterRcpts || len(m.Header) > 64<<10 {
					t.Fatalf("message %d rcpts, %d header bytes", len(m.Rcpts), len(m.Header))
				}
				return Reply{550, "5.7.1", "no"}
			},
			Memory:         mem,
			MaxHeaderBytes: 64 << 10,
		}
		var out bytes.Buffer
		s := &milterSession{cfg: cfg, r: newWipingReader(bytes.NewReader(in), 4096), w: &out, ctx: context.Background()}
		for s.step() {
		}
		s.reset()
		if mem.Available() != 1<<20 {
			t.Fatal("header memory not given back")
		}
		// Every answer is a well-formed packet.
		b := out.Bytes()
		for len(b) > 0 {
			if len(b) < 5 {
				t.Fatalf("short answer %x", b)
			}
			n := binary.BigEndian.Uint32(b[:4])
			if n == 0 || int(n) > len(b)-4 {
				t.Fatalf("bad answer length %d", n)
			}
			b = b[4+n:]
		}
	})
}

// Postfix removes the space after the colon of a header field unless the
// milter asks for values as they are (SMFIP_HDR_LEADSPC), and the field
// was rebuilt with ": " either way: a line of exactly 998 characters with
// no space or a tab after the colon became 999 and was refused as too
// long. With the flag a field is rebuilt byte for byte.
func TestMilterRebuildsHeaderLines(t *testing.T) {
	nosp := "X-NoSp:" + strings.Repeat("w", 998-len("X-NoSp:"))
	tab := "X-Tab:\t" + strings.Repeat("w", 998-len("X-Tab:\t"))
	for _, c := range []struct {
		offer  uint32
		values [][2]string // name, value as the mail server sends it
		want   string
	}{
		{postfixOffer, [][2]string{{"Subject", " Hello"}, {"X-NoSp", nosp[7:]}, {"X-Tab", tab[6:]}},
			"Subject: Hello\r\n" + nosp + "\r\n" + tab + "\r\n"},
		{postfixOffer &^ milterLeadSpace, [][2]string{{"Subject", "Hello"}},
			"Subject: Hello\r\n"},
	} {
		h := &recordingMilter{}
		m, flags := dialMilter(t, startMilter(t, h, NewBudget(16<<20)), 6, c.offer)
		if flags&milterLeadSpace != c.offer&milterLeadSpace {
			t.Fatalf("offer %x: flags %x", c.offer, flags)
		}
		m.send(milterMail, cstr("<friend@example.org>"))
		m.send(milterRcpt, cstr("<anna@b.test>"))
		for _, v := range c.values {
			m.send(milterHeader, cstr(v[0], v[1]))
		}
		m.send(milterEOB)
		if cmd, _ := m.read(); cmd != milterContinue {
			t.Fatalf("reply %q", cmd)
		}
		got := string(h.got[0].Header)
		if got != c.want {
			t.Errorf("offer %x: header %.80q, want %.80q", c.offer, got, c.want)
		}
		if LongHeaderLine([]byte(got + "\r\nbody")) {
			t.Errorf("offer %x: lines of 998 characters rebuilt longer", c.offer)
		}
	}
}
