package smtpd

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DearPost/protocol/go/dearpost"
)

func FuzzParsePath(f *testing.F) {
	for _, s := range []string{"<a@b.test>", "<>", "<Postmaster>", `<"a b"@c.test> SIZE=1`, "<@x.test:a@b.test>", "<a@[1.2.3.4]>", "<юля@почта.рф>", "<a@b"} {
		f.Add(s, true, true)
	}
	f.Fuzz(func(t *testing.T, s string, allowNull, allowUTF8 bool) {
		// The lenient readings of a sender behind a front mail server
		// never fail and stay bounded and printable.
		for _, q := range []Path{ParseSender(s), func() Path { p, _ := lenientReversePath(s); return p }()} {
			if a := q.Address(); len(a) > MaxPath || strings.ContainsAny(a, "\r\n\x00") || !utf8.ValidString(a) {
				t.Fatalf("lenient sender %q from %q", a, s)
			}
			if !q.Null && len(q.Domain) > len(q.Address()) {
				t.Fatalf("domain %q longer than %q", q.Domain, q.Address())
			}
		}
		p, rest, err := parsePath(s, allowNull, allowUTF8)
		if err != nil {
			return
		}
		if !strings.HasSuffix(s, rest) {
			t.Fatalf("rest %q is not a suffix of %q", rest, s)
		}
		if p.Null && !allowNull {
			t.Fatal("null path without allowNull")
		}
		if p.UTF8 && !allowUTF8 {
			t.Fatal("UTF-8 path without allowUTF8")
		}
		if !p.Null && !p.Postmaster && (len(p.Local) > MaxLocalPart || len(p.Domain) > MaxDomain) {
			t.Fatalf("path over the limits: %+v", p)
		}
		if strings.ContainsAny(p.Address(), "\r\n\x00") {
			t.Fatalf("control characters in %q", p.Address())
		}
		if _, err := parseParams(rest, allowUTF8); err != nil {
			return
		}
	})
}

func FuzzParseHeader(f *testing.F) {
	for _, s := range []string{
		"From: a\r\nSubject: b\r\n\r\nbody",
		"From: a\r\n continued\r\n\r\n",
		" leading\r\n",
		"X: " + strings.Repeat("y", 300) + "\r\n",
		"no colon\r\n\r\n",
		"A:b\r\nB :c\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, msg []byte) {
		const maxFields, maxBytes = 50, 256
		h, err := ParseHeader(msg, maxFields, maxBytes)
		if err != nil {
			return
		}
		if len(h) > maxFields {
			t.Fatalf("%d fields", len(h))
		}
		for _, fld := range h {
			if name := fieldName(fld); name == "" || name != strings.ToLower(name) || strings.ContainsAny(name, ": \t\r\n") || (fld.Name == "") == (len(fld.RawName) == 0) {
				t.Fatalf("bad name %q / %q", fld.Name, fld.RawName)
			}
			if len(fld.Value) > maxBytes {
				t.Fatalf("value of %d bytes", len(fld.Value))
			}
			if bytes.Contains(fld.Value, []byte("\r\n")) {
				t.Fatalf("value not unfolded: %q", fld.Value)
			}
		}
		// The post office and clients end the header section at the same
		// line (dearpost.HeaderLine).
		head, _ := dearpost.SplitOldEmail(msg)
		all, errAll := ParseHeader(msg, 1<<16, 1<<20)
		client, errClient := ParseHeader(head, 1<<16, 1<<20)
		if errAll != nil || errClient != nil || len(all) != len(client) {
			t.Fatalf("office %d fields (%v), client %d (%v)", len(all), errAll, len(client), errClient)
		}
		for i := range all {
			if fieldName(all[i]) != fieldName(client[i]) || !bytes.Equal(all[i].Value, client[i].Value) {
				t.Fatalf("field %d: %q / %q", i, fieldName(all[i]), fieldName(client[i]))
			}
		}
	})
}

// FuzzSession runs the whole command loop, DATA included, on arbitrary
// input and checks that every reply is well formed and that the memory
// budget is returned.
func FuzzSession(f *testing.F) {
	for _, s := range []string{
		"EHLO a.test\r\nMAIL FROM:<a@b.test> SIZE=10\r\nRCPT TO:<c@d.test>\r\nDATA\r\nSubject: x\r\n\r\nhi\r\n..\r\n.\r\nQUIT\r\n",
		"HELO a\r\nMAIL FROM:<>\r\nRCPT TO:<Postmaster>\r\nDATA\r\nx\n.\r\n.\r\n",
		"EHLO a.test\r\nMAIL FROM:<юля@b.test> SMTPUTF8\r\nRCPT TO:<x@y.test>\r\nDATA\r\n\r\r\n.\r\n",
		"STARTTLS\r\nAUTH PLAIN\r\nRSET\r\nVRFY x\r\n",
		strings.Repeat("A", 5000) + "\r\nNOOP\r\n",
		"EHLO a.test\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<c@d.test>\r\nDATA\r\n" + strings.Repeat("x", 70000) + "\r\n.\r\n",
	} {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
	f.Fuzz(func(t *testing.T, input []byte, lmtp bool) {
		input = bytes.ReplaceAll(input, []byte("LHLO"), []byte("EHLO"))
		if lmtp {
			input = bytes.ReplaceAll(input, []byte("EHLO"), []byte("LHLO"))
		}
		budget := NewBudget(1 << 20)
		mode := SMTP
		if lmtp {
			mode = LMTP
		}
		be := &fakeBackend{rcpt: map[string]Reply{}}
		srv, err := NewServer(Config{Mode: mode, Hostname: "mx.b.test", Backend: be, Memory: budget, MaxMessageBytes: 4096, CommandTimeout: time.Second, DataTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		done := make(chan struct{})
		go func() {
			srv.handle(server, netip.Addr{}, func(func()) {})
			server.Close()
			close(done)
		}()
		out := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(client)
			out <- b
		}()
		client.SetWriteDeadline(time.Now().Add(5 * time.Second))
		client.Write(input)
		time.Sleep(time.Millisecond)
		client.Close()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("session did not end")
		}
		replies := <-out
		// The client closes while replies may still be on their way: what
		// follows the last CRLF was cut by that close, not sent so. Every
		// whole line ends with CRLF, so a bare LF or CR inside one fails
		// the check for control characters.
		lines := bytes.Split(replies, []byte("\r\n"))
		for _, l := range lines[:len(lines)-1] {
			line := string(l)
			if len(line) < 3 || line[0] < '2' || line[0] > '5' || len(line)+2 > maxReplyLine {
				t.Fatalf("bad reply line %q", line)
			}
			for i := 0; i < len(line); i++ {
				if line[i] >= 0x80 || line[i] < 32 && line[i] != '\t' {
					t.Fatalf("non-ASCII reply %q", line)
				}
			}
		}
		if budget.Available() != 1<<20 {
			t.Fatalf("budget leaked: %d", budget.Available())
		}
		// Every line of a delivered message ends with CRLF and no other
		// CR is left: over SMTP it was refused, over LMTP read as Postfix
		// reads it.
		be.mu.Lock()
		defer be.mu.Unlock()
		for _, m := range be.messages {
			if bytes.Contains(bytes.ReplaceAll(m.Data, []byte("\r\n"), nil), []byte("\r")) {
				t.Fatalf("bare CR delivered: %q", m.Data)
			}
		}
	})
}

func FuzzPolicyRequest(f *testing.F) {
	f.Add([]byte("request=smtpd_access_policy\nrecipient=a@b.test\n\n"))
	f.Add([]byte("a=b\r\n\r\n"))
	f.Add([]byte("x\n\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bufio.NewReader(bytes.NewReader(in))
		for i := 0; i < 100; i++ {
			attrs, err := ReadPolicyRequest(r)
			if err != nil {
				return
			}
			if len(attrs) == 0 || len(attrs) > maxPolicyAttrs {
				t.Fatalf("%d attributes", len(attrs))
			}
			for k, v := range attrs {
				if k == "" || strings.ContainsAny(k+v, "\r\n\x00") {
					t.Fatalf("bad attribute %q=%q", k, v)
				}
			}
		}
	})
}

func FuzzNetstring(f *testing.F) {
	f.Add([]byte("5:hello,"))
	f.Add([]byte("0:,"))
	f.Add([]byte("99999999999:x,"))
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := ReadNetstring(bufio.NewReader(bytes.NewReader(in)), 1000)
		if err != nil {
			return
		}
		if len(got) > 1000 || !bytes.HasPrefix(in, Netstring(string(got))) {
			t.Fatalf("%q decoded from %q", got, in)
		}
	})
}

// fieldName is the name of a field as a string, for tests only.
func fieldName(f Field) string {
	if f.Name != "" {
		return f.Name
	}
	return string(f.RawName)
}
