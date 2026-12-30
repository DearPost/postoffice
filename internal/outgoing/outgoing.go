// Package outgoing makes the HTTP clients of the post office, the push
// gateway and the watcher. Whoever answers them is not trusted, so what an
// answer can cost is bounded here, for all of them at once; and a client
// for hosts that strangers name reaches only public addresses.
package outgoing

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// MaxHeader bounds the header section of an answer. The standard library
// takes up to 10 MiB, which unpacks to many times that in memory; honest
// answers have a few hundred bytes.
const MaxHeader = 64 << 10

// Transport returns a transport of its own with the timeouts, the
// connections kept and the proxy of the standard one, which gives up on a
// host that sends no answer headers within answer of the request.
func Transport(answer time.Duration) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = answer
	t.MaxResponseHeaderBytes = MaxHeader
	return t
}

// Client returns a client for hosts the operator or this code names. A
// request and its answer take at most timeout.
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Transport: Transport(timeout), Timeout: timeout}
}

// ErrNotPublic is why a client of Public did not connect.
var ErrNotPublic = errors.New("not a public address")

// Public returns a client for hosts that strangers name: anyone can make
// the caller look up a domain by signing a request with it, and the domain
// names what host it likes. It connects only to public addresses, checked
// on the address it connects to, and follows no redirect. The hosts of the
// URLs in named, which the operator set, are exempt, and so is a proxy the
// operator set in the environment, which then decides where it connects.
// It gives up on a connection after dial and on the answer's headers after
// answer, and has no overall timeout.
func Public(dial, answer time.Duration, named ...string) *http.Client {
	open := &net.Dialer{Timeout: dial, KeepAlive: 30 * time.Second}
	guarded := &net.Dialer{Timeout: dial, KeepAlive: 30 * time.Second, Control: publicOnly}
	exempt := map[string]bool{}
	for _, u := range slices.Concat(named, proxies()) {
		if hp := hostPort(u); hp != "" {
			exempt[hp] = true
		}
	}
	t := Transport(answer)
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if exempt[addr] {
			return open.DialContext(ctx, network, addr)
		}
		return guarded.DialContext(ctx, network, addr)
	}
	return &http.Client{Transport: t, CheckRedirect: NoRedirect}
}

// NoRedirect is the CheckRedirect of a client that takes a redirect as the
// answer: a redirect would change the signed path, or the host.
func NoRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// proxies returns the proxies set in the environment.
func proxies() []string {
	var out []string
	for _, scheme := range []string{"http", "https"} {
		if p, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: scheme, Host: "proxied.invalid"}}); err == nil && p != nil {
			out = append(out, p.String())
		}
	}
	return out
}

// hostPort returns the host:port a URL is dialled at.
func hostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		switch {
		case u.Scheme == "http":
			port = "80"
		case strings.HasPrefix(u.Scheme, "socks5"):
			port = "1080"
		default:
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// publicOnly refuses connections to addresses that are not public.
func publicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !publicAddr(ap.Addr().Unmap()) {
		return ErrNotPublic
	}
	return nil
}

// ACME returns the client with which autocert asks Let's Encrypt for
// certificates.
func ACME() *acme.Client {
	return &acme.Client{DirectoryURL: autocert.DefaultACMEDirectory, HTTPClient: Client(time.Minute)}
}
