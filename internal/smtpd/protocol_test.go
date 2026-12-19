package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParsePath(t *testing.T) {
	good := []struct {
		in, addr, rest string
		null, utf8     bool
	}{
		{"<a@b.test>", "a@b.test", "", false, false},
		{"<a.b+c@b.test> SIZE=1", "a.b+c@b.test", " SIZE=1", false, false},
		{"<>", "", "", true, false},
		{`<"john doe"@b.test>`, `"john doe"@b.test`, "", false, false},
		{`<"a\"b"@b.test>`, `"a\"b"@b.test`, "", false, false},
		{"<@relay.test,@x.test:a@b.test>", "a@b.test", "", false, false},
		{"<a@[192.0.2.1]>", "a@[192.0.2.1]", "", false, false},
		{"<юля@почта.рф>", "юля@почта.рф", "", false, true},
	}
	for _, g := range good {
		p, rest, err := parsePath(g.in, true, true)
		if err != nil || p.Address() != g.addr || rest != g.rest || p.Null != g.null || p.UTF8 != g.utf8 {
			t.Errorf("parsePath(%q) = %+v %q %v", g.in, p, rest, err)
		}
	}
	for _, in := range []string{"", "a@b.test", "<a@b.test", "<a@>", "<@b.test>", "<a..b@b.test>", "<.a@b.test>", "<a@b..test>", "<a@-b.test>", "<a b@b.test>",
		"<a@b.test\x00>", "<" + strings.Repeat("a", 65) + "@b.test>", "<a@" + strings.Repeat("b", 64) + ".test>", `<"a@b.test>`, "<@x.test a@b.test>", "<a@[]>", "<\xff@b.test>"} {
		if p, _, err := parsePath(in, true, true); err == nil {
			t.Errorf("parsePath(%q) accepted: %+v", in, p)
		}
	}
	if _, _, err := parsePath("<>", false, true); err == nil {
		t.Error("null forward-path accepted")
	}
	if p, _, err := parsePath("<Postmaster>", false, false); err != nil || !p.Postmaster {
		t.Errorf("<Postmaster>: %+v %v", p, err)
	}
	if _, _, err := parsePath("<юля@b.test>", true, false); err == nil {
		t.Error("UTF-8 accepted without SMTPUTF8")
	}
}

func TestParseParams(t *testing.T) {
	p, err := parseParams(" SIZE=10 body=8BITMIME SMTPUTF8", false)
	if err != nil || p["SIZE"] != "10" || p["BODY"] != "8BITMIME" || len(p) != 3 {
		t.Fatalf("%v %v", p, err)
	}
	for _, in := range []string{" SIZE=1 size=2", " =1", " -X=1", " X=", " X=a=b", " X=\x01", " X=ю"} {
		if _, err := parseParams(in, false); err == nil {
			t.Errorf("parseParams(%q) accepted", in)
		}
	}
}

func TestParseHeader(t *testing.T) {
	msg := []byte("From: Friend\r\n <friend@example.org>\r\nList-Unsubscribe : <mailto:x>\r\nX-Empty:\r\n\r\nBody: not a header\r\n")
	h, err := ParseHeader(msg, 100, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := h.Get("from"); string(v) != "Friend <friend@example.org>" {
		t.Fatalf("from %q", v)
	}
	if !h.Has("list-unsubscribe") || !h.Has("x-empty") || h.Has("body") {
		t.Fatalf("fields %+v", h)
	}
	// A message without a header section starts with its body.
	if h, err := ParseHeader([]byte("hello world\r\n"), 100, 1000); err != nil || len(h) != 0 {
		t.Fatalf("%+v %v", h, err)
	}
	if _, err := ParseHeader(bytes.Repeat([]byte("X-A: b\r\n"), 101), 100, 1<<20); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("field count: %v", err)
	}
	if _, err := ParseHeader([]byte("X-A: "+strings.Repeat("b", 2000)+"\r\n\r\n"), 100, 1000); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("long field: %v", err)
	}
	if _, err := ParseHeader([]byte("X-A: b\r\n"+strings.Repeat(" c\r\n", 500)+"\r\n"), 100, 1000); !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("long folded field: %v", err)
	}
}

func TestPolicyProtocol(t *testing.T) {
	var seen []map[string]string
	srv, err := NewPolicyServer(PolicyConfig{Handler: func(_ context.Context, a map[string]string) string {
		seen = append(seen, a)
		if a["recipient"] == "off@b.test" {
			return "550 5.7.1 Write through DearPost:\nhttps://dearpost.app/invite#x"
		}
		return PolicyDunno
	}, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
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
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	ask := func(req, want string) {
		t.Helper()
		c.Write([]byte(req))
		var got []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if line == "\n" {
				break
			}
			got = append(got, line)
		}
		if strings.Join(got, "") != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	ask("request=smtpd_access_policy\nprotocol_state=RCPT\nsender=a@example.org\nrecipient=off@b.test\nclient_address=192.0.2.1\n\n",
		"action=550 5.7.1 Write through DearPost: https://dearpost.app/invite#x\n")
	ask("request=smtpd_access_policy\nrecipient=on@b.test\n\n", "action=DUNNO\n")
	ask("request=junk\nrecipient=off@b.test\n\n", "action=DUNNO\n")
	if len(seen) != 2 || seen[0]["client_address"] != "192.0.2.1" {
		t.Fatalf("handler saw %+v", seen)
	}
	// A malformed line ends the connection.
	c.Write([]byte("no equals sign\n\n"))
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("connection open after a malformed request")
	}
}

func TestReadPolicyRequest(t *testing.T) {
	a, err := ReadPolicyRequest(bufio.NewReader(strings.NewReader("request=smtpd_access_policy\r\nsender=\nx=a=b\n\n")))
	if err != nil || a["sender"] != "" || a["x"] != "a=b" {
		t.Fatalf("%v %v", a, err)
	}
	if _, err := ReadPolicyRequest(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, io.EOF) {
		t.Fatalf("empty input: %v", err)
	}
	for _, in := range []string{"\n", "a=b\n", "a=b", "=b\n\n", "a=" + strings.Repeat("x", 9000) + "\n\n", strings.Repeat("a=b\n", 300) + "\n", "a=b\rc\n\n"} {
		if _, err := ReadPolicyRequest(bufio.NewReader(strings.NewReader(in))); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	if got := string(FormatPolicyAction("550 5.7.1 a\nb\x00ю")); got != "action=550 5.7.1 a b?\n\n" {
		t.Fatalf("FormatPolicyAction %q", got)
	}
}

func TestSocketmap(t *testing.T) {
	srv, err := NewSocketmapServer(SocketmapConfig{
		Handler: func(_ context.Context, name, key string) (string, string) {
			if name == "transport" && key == "anna@b.test" {
				return SocketmapOK, "lmtp:inet:127.0.0.1:2424"
			}
			if key == "broken@b.test" {
				return SocketmapTemp, "database busy"
			}
			return SocketmapNotFound, ""
		},
		Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	})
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
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	for _, tc := range []struct{ req, want string }{
		{"transport anna@b.test", "OK lmtp:inet:127.0.0.1:2424"},
		{"transport bob@b.test", "NOTFOUND "},
		{"recipient broken@b.test", "TEMP database busy"},
		{"nokey", "PERM malformed request"},
	} {
		c.Write(Netstring(tc.req))
		got, err := ReadNetstring(r, maxNetstring)
		if err != nil || string(got) != tc.want {
			t.Fatalf("%q: got %q %v", tc.req, got, err)
		}
	}
}

func TestNetstring(t *testing.T) {
	got, err := ReadNetstring(bufio.NewReader(strings.NewReader("5:hello,0:,")), 100)
	if err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}
	for _, in := range []string{"5:hell", "5:hello;", "05:hello,", ":x,", "x:,", "101:" + strings.Repeat("a", 101) + ",", "3hello"} {
		if _, err := ReadNetstring(bufio.NewReader(strings.NewReader(in)), 100); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	if _, err := ReadNetstring(bufio.NewReader(strings.NewReader("")), 100); !errors.Is(err, io.EOF) {
		t.Fatalf("empty: %v", err)
	}
}
