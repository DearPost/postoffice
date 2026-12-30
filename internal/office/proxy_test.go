package office

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Behind Apache (-trusted-proxy 127.0.0.1) the client address is the last
// X-Forwarded-For entry, the one Apache appended to whatever the client
// sent; from anyone else the header means nothing.
func TestClientAddrBehindApache(t *testing.T) {
	o := &Office{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}}
	for _, c := range []struct {
		remote string
		xff    []string
		want   string
	}{
		{"127.0.0.1:41000", []string{"198.51.100.9"}, "198.51.100.9"},
		{"127.0.0.1:41000", []string{"203.0.113.66, 198.51.100.9"}, "198.51.100.9"},   // the client sent a header, Apache appended
		{"127.0.0.1:41000", []string{"203.0.113.66", "198.51.100.9"}, "198.51.100.9"}, // or as a second line
		{"127.0.0.1:41000", []string{"2001:db8::9"}, "2001:db8::9"},
		{"127.0.0.1:41000", nil, "127.0.0.1"},                         // not through the proxy's forwarding
		{"127.0.0.1:41000", []string{"203.0.113.66, x"}, "127.0.0.1"}, // malformed: the proxy itself
		{"198.51.100.9:5", []string{"203.0.113.66"}, "198.51.100.9"},  // a direct client names nobody
		{"127.0.0.2:5", []string{"203.0.113.66"}, "127.0.0.2"},        // nor does another local host
	} {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		for _, x := range c.xff {
			r.Header.Add("X-Forwarded-For", x)
		}
		if got := o.clientAddr(r).String(); got != c.want {
			t.Errorf("%s %q: %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}

// On the proxy's own socket (ProxyListener) the client address is taken
// from X-Forwarded-For exactly as on a connection from -trusted-proxy.
// Where that would count the proxy itself, for a header that is missing or
// malformed, all such requests are one network, which every limit counts.
func TestClientAddrOnTheProxySocket(t *testing.T) {
	for _, trusted := range [][]netip.Prefix{nil, {netip.MustParsePrefix("127.0.0.1/32")}} {
		o := &Office{cfg: Config{TrustedProxies: trusted}}
		for _, c := range []struct {
			xff  []string
			want string
		}{
			{[]string{"198.51.100.9"}, "198.51.100.9"},
			{[]string{"203.0.113.66, 198.51.100.9"}, "198.51.100.9"},
			{[]string{"203.0.113.66", "198.51.100.9"}, "198.51.100.9"},
			{[]string{"2001:db8::9"}, "2001:db8::9"},
			{[]string{"::ffff:198.51.100.9"}, "198.51.100.9"},
			{nil, "invalid IP"},
			{[]string{""}, "invalid IP"},
			{[]string{"203.0.113.66, x"}, "invalid IP"},
			{[]string{"203.0.113.66,"}, "invalid IP"},
			{[]string{"unix:"}, "invalid IP"},
			{[]string{"198.51.100.9:443"}, "invalid IP"},
			{[]string{"proxy"}, "invalid IP"},
		} {
			r, _ := http.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = proxyPeer.String()
			for _, x := range c.xff {
				r.Header.Add("X-Forwarded-For", x)
			}
			got := o.clientAddr(r)
			if got.String() != c.want {
				t.Errorf("%q: %s, want %s", c.xff, got, c.want)
			}
			if narrow, wide := networkKeys(got, false); !got.IsValid() && (narrow != "invalid" || wide != "invalid") {
				t.Errorf("%q counts as %s and %s", c.xff, narrow, wide)
			}
		}
	}
	// Such requests share one budget of every kind of limiter, and none
	// goes without.
	now := time.Now()
	for name, l := range map[string]*netLimiter{"narrow": newNarrowLimiter(1, 3, 10), "wide": newNetLimiter(1, 3, 1, 3, 10)} {
		n := 0
		for range 10 {
			if ok, _ := l.allow(netip.Addr{}, now); ok {
				n++
			}
		}
		if n != 3 {
			t.Errorf("%s: %d of 10 requests passed a budget of 3", name, n)
		}
	}
}

// The whole office on the proxy's socket: clients are told apart by the
// header, requests that name none share the caps of one network, and a
// stream works as on any other connection.
func TestServedOnTheProxySocket(t *testing.T) {
	w := newWorldCfg(t, func(c *Config) { c.NetworkRequests = 2 }, "a.test")
	a := w.offices["a.test"]
	dir, err := os.MkdirTemp("", "p") // short: a socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: a.Handler()}
	go srv.Serve(ProxyListener(ln))
	defer srv.Close()

	var conns []net.Conn
	defer func() { closeAll(conns) }()
	// request sends a registration whose body does not come and returns
	// the connection.
	request := func(xff string) net.Conn {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		fmt.Fprintf(c, "POST /v0/register HTTP/1.1\r\nHost: x\r\n%sContent-Type: application/cbor\r\nContent-Length: 4096\r\n\r\n", xff)
		return c
	}
	refused := func(xff string) bool {
		c := request(xff)
		c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		line, _ := bufio.NewReader(c).ReadString('\n')
		return strings.Contains(line, "429")
	}
	for _, c := range []struct{ header, key string }{
		{"X-Forwarded-For: 203.0.113.1, 198.51.100.9\r\n", "198.51.100.9/32"},
		{"", "invalid"},
	} {
		for range 2 {
			request(c.header)
		}
		eventually(t, c.key+" full", func() bool { return a.requests.get(c.key) == 2 })
		if !refused(c.header) {
			t.Errorf("a third request of %q was taken", c.key)
		}
	}
	if !refused("X-Forwarded-For: 192.0.2.1, nonsense\r\n") {
		t.Error("a malformed header does not count with a missing one")
	}
	if refused("X-Forwarded-For: 198.51.100.77\r\n") {
		t.Error("another client was refused")
	}

	bob := w.user("bob@a.test")
	ws := dialStream(t, bob, func() net.Conn {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	})
	if v := nextRecord(t, ws); v != 1 {
		t.Fatalf("the stream told version %d", v)
	}
}

// Behind a proxy every connection comes from the proxy. With the proxy
// named, each client counts against its own network, and a header the
// client sent itself does not change which; without it, all clients
// share the proxy's limits.
func TestBehindAProxyEachClientCountsAlone(t *testing.T) {
	for _, named := range []bool{true, false} {
		w := newWorldCfg(t, func(c *Config) {
			c.NetworkRequests = 2
			if named {
				c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			}
		}, "a.test")
		a := w.offices["a.test"]
		var conns []net.Conn
		// Two requests from one client hold its network's slots with
		// bodies that do not come.
		for range 2 {
			conns = append(conns, rawPost(t, a, "/v0/register", 64<<10, http.Header{"X-Forwarded-For": {"198.51.100.9"}}))
		}
		held := "127.0.0.1"
		if named {
			held = "198.51.100.9"
		}
		narrow, _ := networkKeys(netip.MustParseAddr(held), false)
		eventually(t, "network full", func() bool { return a.requests.get(narrow) == 2 })
		status := func(xff string) string {
			c := rawPost(t, a, "/v0/register", 10, http.Header{"X-Forwarded-For": {xff}})
			conns = append(conns, c)
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			if f := strings.Fields(line); len(f) > 1 {
				return f[1]
			}
			return line
		}
		// The same client, claiming another address in front of the
		// one the proxy appends: still its own network, which is full.
		if got := status("203.0.113.7, 198.51.100.9"); got != "429" {
			t.Errorf("named %v: the full client with a header of its own got %s", named, got)
		}
		// Another client.
		got := status("203.0.113.7")
		if named && got == "429" || !named && got != "429" {
			t.Errorf("named %v: another client behind the proxy got %s", named, got)
		}
		closeAll(conns)
	}
}
