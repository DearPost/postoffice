package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	stdlog "log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer collects log output written from the server's goroutines.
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

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "post.a.test"},
		DNSNames: []string{"post.a.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// probe makes srv write what net/http logs with a client's address: a
// failed TLS handshake and a panicking handler. Each returns only once
// the server has closed the connection, after it logged.
func probe(t *testing.T, srv *http.Server) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("a bug") })
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{testCert(t)}}
	go srv.ServeTLS(l, "", "")
	defer srv.Close()

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "hello there\r\n") // not a TLS hello
	io.Copy(io.Discard, c)
	c.Close()

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if resp, err := client.Get("https://" + l.Addr().String() + "/"); err == nil {
		resp.Body.Close()
		t.Fatal("a panicking handler answered")
	}
}

// The servers of the office log no client address: neither the error log
// they are given nor the standard log package they would fall back to
// gets a line naming one.
func TestQuietServersLogNoAddress(t *testing.T) {
	out := stdlog.Writer()
	flags := stdlog.Flags()
	defer func() { stdlog.SetOutput(out); stdlog.SetFlags(flags) }()
	var buf lockedBuffer
	stdlog.SetOutput(&buf)

	// Without the quiet error log, net/http names the client.
	probe(t, &http.Server{ReadHeaderTimeout: 10 * time.Second})
	for _, want := range []string{"TLS handshake error from 127.0.0.1:", "panic serving 127.0.0.1:"} {
		if got := buf.String(); !strings.Contains(got, want) {
			t.Fatalf("the probe did not make net/http log %q: %q", want, got)
		}
	}

	buf.mu.Lock()
	buf.b.Reset()
	buf.mu.Unlock()
	probe(t, quietServer(&http.Server{ReadHeaderTimeout: 10 * time.Second}))
	if got := buf.String(); got != "" {
		t.Fatalf("a quiet server logged %q", got)
	}
}

// Every HTTP server the office starts gets the quiet error log: each
// http.Server literal of this command is made through quietServer.
func TestEveryServerIsQuiet(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	servers := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		quiet := map[ast.Expr]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "quietServer" && len(call.Args) == 1 {
					if u, ok := call.Args[0].(*ast.UnaryExpr); ok {
						quiet[u.X] = true
					}
				}
			}
			return true
		})
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if sel, ok := lit.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Server" {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "http" {
					servers++
					if !quiet[lit] {
						t.Errorf("%s: an http.Server not made through quietServer", fset.Position(lit.Pos()))
					}
				}
			}
			return true
		})
	}
	if servers < 3 { // the office, the -acme redirect on :80 and -metrics-listen
		t.Fatalf("found %d http.Server literals", servers)
	}
}
