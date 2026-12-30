package outgoing

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A client for hosts that strangers name reaches nothing on a private
// address, whatever name or redirect leads there, except the hosts the
// operator named.
func TestPublicOnly(t *testing.T) {
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	named, other := httptest.NewServer(ok), httptest.NewServer(ok)
	defer named.Close()
	defer other.Close()
	leads := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer leads.Close()
	c := Public(5*time.Second, 5*time.Second, named.URL, leads.URL)
	get := func(u string) (int, error) {
		resp, err := c.Get(u)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if code, err := get(named.URL); err != nil || code != http.StatusOK {
		t.Errorf("a host the operator named: %d, %v", code, err)
	}
	if code, err := get(leads.URL); err != nil || code != http.StatusFound {
		t.Errorf("a redirect: %d, %v, want the redirect itself", code, err)
	}
	_, port, _ := strings.Cut(strings.TrimPrefix(other.URL, "http://"), ":")
	for _, u := range []string{other.URL, "http://localhost:" + port, "http://[::1]:" + port, "http://[::ffff:127.0.0.1]:" + port, "http://10.1.2.3:" + port} {
		if _, err := get(u); !errors.Is(err, ErrNotPublic) {
			t.Errorf("%s: %v, want ErrNotPublic", u, err)
		}
	}
}

// A proxy the operator set in the environment is reached wherever it is.
func TestPublicThroughProxy(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "a.test" {
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer proxy.Close()
	c := Public(5*time.Second, 5*time.Second, proxy.URL)
	c.Transport.(*http.Transport).Proxy = func(*http.Request) (*url.URL, error) { return url.Parse(proxy.URL) }
	resp, err := c.Get("http://a.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot {
		t.Fatalf("answer %d did not come through the proxy", resp.StatusCode)
	}
}

func TestPublicAddr(t *testing.T) {
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"93.184.215.14", true},
		{"8.8.8.8", true},
		{"2606:2800:21f::1", true},
		{"2a00:1450:4001::1", true},
		{"::ffff:8.8.8.8", true},
		{"64:ff9b::808:808", true}, // 8.8.8.8 through NAT64

		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"10.1.2.3", false},
		{"100.64.0.1", false},
		{"100.127.255.255", false},
		{"127.0.0.1", false},
		{"169.254.169.254", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		{"192.0.0.1", false},
		{"192.0.0.170", false},
		{"192.0.2.1", false},
		{"192.88.99.1", false},
		{"192.168.1.1", false},
		{"198.18.0.1", false},
		{"198.19.255.255", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"224.0.0.1", false},
		{"239.255.255.250", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"::ffff:10.0.0.1", false},
		{"64:ff9b::a00:1", false},  // 10.0.0.1 through NAT64
		{"64:ff9b::c612:1", false}, // 198.18.0.1 through NAT64

		{"::", false},
		{"::1", false},
		{"::10.0.0.1", false}, // IPv4-compatible
		{"::8.8.8.8", false},
		{"64:ff9b:1::1", false},
		{"100::1", false},
		{"2001::1", false},       // Teredo
		{"2001:2::1", false},     // benchmarking
		{"2001:10::1", false},    // ORCHID
		{"2001:db8::1", false},   // documentation
		{"2002:a00:1::1", false}, // 6to4 for 10.0.0.1
		{"2002:808:808::1", false},
		{"3fff::1", false},
		{"5f00::1", false},
		{"fc00::1", false},
		{"fd00::1", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"4000::1", false}, // outside 2000::/3: not allocated
		{"1::1", false},
	} {
		if got := publicAddr(netip.MustParseAddr(c.addr).Unmap()); got != c.want {
			t.Errorf("%s: %v, want %v", c.addr, got, c.want)
		}
	}
}

func TestHostPort(t *testing.T) {
	for in, want := range map[string]string{
		"https://office.test":     "office.test:443",
		"http://127.0.0.1:8080/x": "127.0.0.1:8080",
		"http://office.test":      "office.test:80",
		"https://[::1]:8443":      "[::1]:8443",
		"socks5://proxy.test":     "proxy.test:1080",
		"not a url\x00":           "",
	} {
		if got := hostPort(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// An answer whose headers are larger than any honest one is refused, over
// HTTP/1.1 and HTTP/2; one with ordinary headers is not.
func TestAnswerHeadersBounded(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := 8 << 10
			if r.URL.Path == "/large" {
				n = 4 * MaxHeader
			}
			for i := 0; i*1000 < n; i++ {
				w.Header().Set("X-"+strconv.Itoa(i), strings.Repeat("a", 1000))
			}
		}))
		srv.EnableHTTP2 = h2
		srv.StartTLS()
		defer srv.Close()
		c := Client(5 * time.Second)
		c.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatalf("HTTP/2 %v: ordinary answer: %v", h2, err)
		}
		resp.Body.Close()
		if (resp.ProtoMajor == 2) != h2 {
			t.Fatalf("spoke %s, HTTP/2 wanted: %v", resp.Proto, h2)
		}
		if resp, err := c.Get(srv.URL + "/large"); err == nil {
			resp.Body.Close()
			t.Fatalf("HTTP/2 %v: took %d header fields", h2, len(resp.Header))
		}
	}
}

// A host that takes the request and says nothing holds it no longer than
// the client allows.
func TestSilentHost(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer srv.Close()
	defer close(stop)
	start := time.Now()
	if resp, err := Client(50 * time.Millisecond).Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("an answer from a host that sends none")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("gave up after %v", d)
	}
}

// Every HTTP client of the module comes from this package, so that none is
// left with the limits of the standard library.
func TestOnlyClientsFromHere(t *testing.T) {
	root := filepath.Join("..", "..")
	var files int
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if path == filepath.Join(root, "internal", "outgoing") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, bad := range ownClients(f) {
			t.Errorf("%s: %s: take the client from internal/outgoing", fset.Position(bad.Pos()), bad.Sel.Name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("looked at %d files only", files)
	}
}

// ownClients returns where a file makes a client or transport of its own or
// uses the standard ones.
func ownClients(f *ast.File) []*ast.SelectorExpr {
	name := ""
	for _, i := range f.Imports {
		if i.Path.Value == `"net/http"` {
			if name = "http"; i.Name != nil {
				name = i.Name.Name
			}
		}
	}
	if name == "" {
		return nil
	}
	var out []*ast.SelectorExpr
	is := func(e ast.Expr, names ...string) {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return
		}
		if x, ok := s.X.(*ast.Ident); !ok || x.Name != name {
			return
		}
		for _, n := range names {
			if s.Sel.Name == n {
				out = append(out, s)
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			is(n.Type, "Client", "Transport")
			// autocert asks its certificate authority with the standard
			// client unless it gets one.
			if s, ok := n.Type.(*ast.SelectorExpr); ok && s.Sel.Name == "Manager" && !hasKey(n, "Client") {
				if x, ok := s.X.(*ast.Ident); ok && x.Name == "autocert" {
					out = append(out, s)
				}
			}
		case *ast.CallExpr:
			if fn, ok := n.Fun.(*ast.Ident); ok && fn.Name == "new" && len(n.Args) == 1 {
				is(n.Args[0], "Client", "Transport")
			}
		case *ast.ValueSpec:
			is(n.Type, "Client", "Transport")
		case *ast.SelectorExpr:
			is(n, "DefaultClient", "DefaultTransport", "Get", "Head", "Post", "PostForm")
		}
		return true
	})
	return out
}

func hasKey(c *ast.CompositeLit, name string) bool {
	for _, e := range c.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == name {
				return true
			}
		}
	}
	return false
}
