package office

import (
	"bufio"
	"net"
	"net/http"
	"net/netip"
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
