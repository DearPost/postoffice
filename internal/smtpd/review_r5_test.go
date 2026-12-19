package smtpd

import (
	"strings"
	"testing"

	"github.com/DearPost/protocol/go/dearpost"
)

// Over LMTP a bare CR is read as Postfix 3.7 passes it on (measured):
// CRs right before LF are dropped and every other CR becomes a space; the
// header section then ends where the text as changed ends it, for the
// post office and clients alike. A bare CR at the start of a line makes a
// continuation, as it does for Postfix and so for the front server's
// filters, and a bare CR before a colon leaves a field.
func TestLMTPHeaderEndsAsPostfixReadsIt(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.Mode = LMTP })
	c := dial(t, ts.addr)
	c.cmd("LHLO front.b.test", "250")
	long := strings.Repeat("z", 70000)
	for _, k := range []struct{ in, want string }{
		{"Subject: hi\r\n\rAuthentication-Results: mx.b.test; spf=pass\r\nFrom: x\r\n\r\nbody\r\n",
			"Subject: hi\r\n Authentication-Results: mx.b.test; spf=pass\r\nFrom: x\r\n\r\nbody\r\n"},
		{"Subject: hi\r\nFrom\r: x\r\nTo: y\r\n\r\nbody\r\n",
			"Subject: hi\r\nFrom : x\r\nTo: y\r\n\r\nbody\r\n"},
		{"Subject: hi\r\n folded\rstill\r\nX\r\n",
			"Subject: hi\r\n folded still\r\nX\r\n"},
		{"Subject: hi\r\nnot a field\rX: y\r\n",
			"Subject: hi\r\nnot a field X: y\r\n"},
		{"Subject: hi\r\nX\r-Bare: 1\r\nAuthentication-Results: mx.b.test; spf=pass\r\n\r\nb\r\n",
			"Subject: hi\r\nX -Bare: 1\r\nAuthentication-Results: mx.b.test; spf=pass\r\n\r\nb\r\n"},
		{"Subject: hi\r\nX-E: 1\r\r\r\nX-After: 1\r\n\r\nb\r\n",
			"Subject: hi\r\nX-E: 1\r\nX-After: 1\r\n\r\nb\r\n"},
		{"Subject: hi\r\n\r\r\nAuthentication-Results: mx.b.test; spf=pass\r\n",
			"Subject: hi\r\n\r\nAuthentication-Results: mx.b.test; spf=pass\r\n"},
		{"Subject: hi\r\n\r\r\nbody a\rb\r\r\n",
			"Subject: hi\r\n\r\nbody a b\r\n"},
		// Across reads of the receiving buffer.
		{"Subject: " + long + "\rmore\r\n\r\nb\r\n", "Subject: " + long + " more\r\n\r\nb\r\n"},
		{"X-" + long + "\r: v\r\nFrom: x\r\n\r\nb\r\n", "X-" + long + " : v\r\nFrom: x\r\n\r\nb\r\n"},
	} {
		c.cmd("MAIL FROM:<a@example.org>", "250")
		c.cmd("RCPT TO:<x@b.test>", "250")
		c.cmd("DATA", "354")
		c.send(k.in + ".\r\n")
		c.expect("250 2.0.0")
		m, _ := ts.be.last()
		if string(m.Data) != k.want {
			t.Errorf("%.40q: %.80q", k.in, m.Data)
			continue
		}
		// The post office and clients see the same header section.
		h, err := ParseHeader(m.Data, 1000, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		head, _ := dearpost.SplitOldEmail(m.Data)
		hc, _ := ParseHeader(head, 1000, 1<<20)
		if len(h) != len(hc) {
			t.Errorf("%.40q: %d fields, a client sees %d", k.in, len(h), len(hc))
		}
		if _, ok := h.Get("authentication-results"); ok {
			t.Errorf("%.40q: a field from the body", k.in)
		}
	}
}

// Return-Path fields are removed from the header section as clients see
// it, also with white space before the colon, and never from the body.
func TestReturnPathOnlyInHeader(t *testing.T) {
	ts := startServer(t, func(c *Config) { c.Mode = LMTP })
	c := dial(t, ts.addr)
	c.cmd("LHLO front.b.test", "250")
	c.cmd("MAIL FROM:<a@example.org>", "250")
	c.cmd("RCPT TO:<x@b.test>", "250")
	c.cmd("DATA", "354")
	c.send("Return-Path : <forged@bank.example>\r\nSubject: hi\r\nnot a field\r\nReturn-Path: <in the body>\r\n.\r\n")
	c.expect("250 2.0.0")
	m, _ := ts.be.last()
	if want := "Subject: hi\r\nnot a field\r\nReturn-Path: <in the body>\r\n"; string(m.Data) != want {
		t.Fatalf("%q", m.Data)
	}
}

// Header values are copies of the message: Wipe clears them, including
// the bytes a folded field left behind when it grew.
func TestHeaderWipe(t *testing.T) {
	msg := []byte("Subject: secret\r\n" + " more" + strings.Repeat(" folded", 50) + "\r\nFrom: x\r\n\r\nbody")
	h, err := ParseHeader(msg, 100, 1<<20)
	if err != nil || len(h) != 2 {
		t.Fatal(h, err)
	}
	values := make([][]byte, len(h))
	for i := range h {
		v := h[i].Value
		values[i] = v[:cap(v)]
	}
	h.Wipe()
	for i, v := range values {
		for _, c := range v {
			if c != 0 {
				t.Fatalf("value %d not wiped: %q", i, v)
			}
		}
	}
}

// How bare CRs are read does not depend on where the reads of the
// receiving buffer split the text.
func TestLMTPBareCRAcrossReads(t *testing.T) {
	for _, in := range []string{
		"Subject: a\rb\r\n\rX: y\r\r\r\nZ\r: 1\r\n\r\r\nbody\r\r\rx\r\n",
		"A: 1\r\r\r\r\r\n B\r\r\r\rc\r\n\r\n",
		"X-" + strings.Repeat("\r", maxHeldCRs+5) + "\r\nY: 1\r\n",
	} {
		whole := newDataText(true)
		want := string(whole.fix([]byte(in), false))
		for k := 1; k < len(in); k++ {
			parts := newDataText(true)
			got := string(parts.fix([]byte(in[:k]), false))
			got += string(parts.fix([]byte(in[k:]), false))
			if got != want || parts.header != whole.header {
				t.Fatalf("%.30q split at %d: %q, whole %q", in, k, got, want)
			}
		}
		if strings.Contains(strings.ReplaceAll(want, "\r\n", ""), "\r") {
			t.Errorf("%.30q: a bare CR is left: %q", in, want)
		}
	}
}

// A header line longer than RFC 5322 allows, or the cut a front server
// that folds long lines makes in a long field name (Postfix over LMTP by
// default), is found; long lines in the body are not.
func TestLongHeaderLine(t *testing.T) {
	name := "X-" + strings.Repeat("a", 1200)
	fold := func(line string) string { // as Postfix folds over LMTP
		var b strings.Builder
		for len(line) > MaxLineLength {
			b.WriteString(line[:MaxLineLength] + "\r\n ")
			line = line[MaxLineLength:]
		}
		return b.String() + line + "\r\n"
	}
	at := func(n int) string { return "Subject: " + strings.Repeat("s", n-len("Subject: ")) }
	for _, c := range []struct {
		msg  string
		long bool
	}{
		{at(998) + "\r\nFrom: x\r\n\r\nb\r\n", false},
		{at(999) + "\r\nFrom: x\r\n\r\nb\r\n", true},
		{"Subject: s\r\n " + strings.Repeat("c", 998) + "\r\n\r\nb\r\n", true},
		{"Subject: s\r\n" + name + ": 1\r\nList-Id: <x>\r\n\r\nb\r\n", true},
		{"Subject: s\r\n" + fold(name+": 1") + "List-Id: <x>\r\n\r\nb\r\n", true},
		{"Subject: s\r\n" + strings.Repeat("b", 998) + "\r\n", true},
		{"Subject: s\r\n" + strings.Repeat("b", 997) + "\r\n", false},
		{"Subject: s\r\n\r\n" + strings.Repeat("b", 5000) + "\r\n", false},
		{"Subject: s\r\n" + at(1000), true}, // no CRLF at the end
		{"", false},
	} {
		if got := LongHeaderLine([]byte(c.msg)); got != c.long {
			t.Errorf("%.40q (%d bytes): %v, want %v", c.msg, len(c.msg), got, c.long)
		}
	}
}
