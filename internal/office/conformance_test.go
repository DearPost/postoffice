package office

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/pushgw"
	"github.com/DearPost/postoffice/internal/pushgw/pushtest"
	"github.com/DearPost/protocol/go/conformance"
	"github.com/DearPost/protocol/go/dearpost"
)

// tlsWorld runs post offices and a push gateway over HTTPS at their own
// names, as on the Internet: the conformance suite finds them through
// discovery and checks their TLS. Every host under .test goes to its own
// loopback listener, and a test certificate authority signs them all.
type tlsWorld struct {
	t     *testing.T
	addrs map[string]string // host -> listener address
	cert  tls.Certificate
	pool  *x509.CertPool
}

func newTLSWorld(t *testing.T, hosts ...string) *tlsWorld {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "conformance test"},
		DNSNames:              hosts,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	w := &tlsWorld{t: t, addrs: map[string]string{}, pool: x509.NewCertPool()}
	w.pool.AddCert(leaf)
	w.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	return w
}

// serve starts the HTTPS server of a host.
func (w *tlsWorld) serve(host string, h http.Handler) {
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{w.cert}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	w.t.Cleanup(srv.Close)
	w.addrs[host] = srv.Listener.Addr().String()
}

// client returns an HTTP client that reaches the hosts of the world at
// port 443 and nothing else.
func (w *tlsWorld) client() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, _ := net.SplitHostPort(addr)
				to, ok := w.addrs[host]
				if !ok || port != "443" {
					return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
				}
				return (&net.Dialer{}).DialContext(ctx, network, to)
			},
			TLSClientConfig:       &tls.Config{RootCAs: w.pool},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// office starts a post office for a domain at https://domain, whose
// handler is installed when its listener exists.
func (w *tlsWorld) office(domain string, adjust func(*Config)) *Office {
	w.t.Helper()
	var h http.Handler
	w.serve(domain, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { h.ServeHTTP(rw, r) }))
	peers := map[string]string{}
	for host := range w.addrs {
		peers[host] = "https://" + host
	}
	conf := Config{
		Domains:      []string{domain},
		APIBase:      "https://" + domain,
		DataDir:      w.t.TempDir(),
		CacheBytes:   64 << 20,
		Registration: RegistrationOpen,
		Peers:        peers,
		HTTPClient:   w.client(),
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		noFullFsync:  true,
		answerStep:   -1,
	}
	if adjust != nil {
		adjust(&conf)
	}
	o, err := New(conf)
	if err != nil {
		w.t.Fatal(err)
	}
	// Every request comes from the same loopback address.
	o.registerLimit = newNetLimiter(1e6, 1000, 1e6, 1000, 1e6)
	o.challengeLimit = newNarrowLimiter(1e6, 1000, 1e6)
	o.sendLimit = newLimiter(1e6, 10000)
	h = o.Handler()
	w.t.Cleanup(func() { o.Close() })
	return o
}

// pushGateway starts a push gateway at https://host.
func (w *tlsWorld) pushGateway(host string) {
	w.t.Helper()
	sign, err := dearpost.NewSigningKey()
	if err != nil {
		w.t.Fatal(err)
	}
	master := make([]byte, 32)
	rand.Read(master)
	keys, err := pushgw.NewKeys(sign, master)
	if err != nil {
		w.t.Fatal(err)
	}
	fcm := pushtest.NewFCM(w.t)
	provider, err := pushgw.NewFCM(pushgw.FCMConfig{CredentialsJSON: fcm.Credentials, Apps: []string{pushAndroidApp}, Endpoint: fcm.URL, Now: time.Now})
	if err != nil {
		w.t.Fatal(err)
	}
	gw, err := pushgw.New(pushgw.Config{
		URL:       "https://" + host,
		Keys:      keys,
		Resolver:  &Resolver{Client: w.client(), CacheFor: time.Hour, Now: time.Now},
		Providers: map[string]pushgw.Provider{dearpost.PushPlatformFCM: provider},
		Now:       time.Now,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		w.t.Fatal(err)
	}
	w.serve(host, gw.Handler())
}

// srvResolver gives a.test an SRV record at its own host, as an office
// behind a record does, and leaves the other domains without one.
type srvResolver struct{}

func (srvResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	if service == "dearpost" && proto == "tcp" && name == "a.test." {
		return "", []*net.SRV{{Target: "a.test.", Port: 443}}, nil
	}
	return "", nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// TestConformance runs the conformance suite of the protocol module
// (PROTOCOL.md, section 17) against the reference post office: a.test
// with a push gateway and two names kept for the operator, granted to the
// suite, b.test with open registration as the reference office, and
// c.test, closed. Every check passes, or is skipped with its reason.
func TestConformance(t *testing.T) {
	w := newTLSWorld(t, "a.test", "b.test", "c.test", "push.test")
	w.pushGateway("push.test")
	reserved := filepath.Join(t.TempDir(), "reserved")
	if err := os.WriteFile(reserved, []byte("conformance.one\nconformance.two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := w.office("a.test", func(c *Config) {
		c.ReservedFile = reserved
		c.PushGateways = []string{"https://push.test"}
	})
	w.office("b.test", nil)
	c := w.office("c.test", func(c *Config) {
		c.Registration = RegistrationClosed
		c.PushGateways = []string{"https://push.test"}
	})

	ctx := context.Background()
	grant := func(t *testing.T, o *Office, addr string) *conformance.Grant {
		t.Helper()
		code, err := GrantName(ctx, o.cfg.DataDir, addr, false, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		g, err := conformance.ParseGrant(fmt.Sprintf("https://dearpost.app/register#name=%s&grant=%s", addr, dearpost.B64(code)))
		if err != nil {
			t.Fatal(err)
		}
		return &g
	}
	run := func(t *testing.T, opt conformance.Options) conformance.Report {
		t.Helper()
		opt.HTTP, opt.Resolver, opt.Timeout, opt.Wait = w.client(), srvResolver{}, 10*time.Second, 20*time.Second
		rep, err := conformance.Run(ctx, opt)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rep.Results {
			switch {
			case r.Status == conformance.Fail || r.Status == conformance.Warn:
				t.Errorf("%s %s: %s %s", rep.Domain, r.ID, r.Status, r.Detail)
			case r.Status == conformance.Skip && r.Detail == "":
				t.Errorf("%s %s: skipped without a reason", rep.Domain, r.ID)
			}
		}
		if t.Failed() {
			var b strings.Builder
			rep.WriteText(&b)
			t.Log(b.String())
		}
		return rep
	}
	status := func(t *testing.T, rep conformance.Report, id string) conformance.Status {
		for _, r := range rep.Results {
			if r.ID == id {
				return r.Status
			}
		}
		t.Fatalf("no result %s", id)
		return ""
	}

	t.Run("read-only", func(t *testing.T) {
		rep := run(t, conformance.Options{Domain: "a.test"})
		for _, id := range []string{"discovery.srv", "descriptor.signature", "tls.certificate", "tls.hybrid", "push.gateway", "unsigned.lookup", "headers.time"} {
			if st := status(t, rep, id); st != conformance.Pass {
				t.Errorf("%s: %s", id, st)
			}
		}
	})

	t.Run("write", func(t *testing.T) {
		rep := run(t, conformance.Options{
			Domain:    "a.test",
			Write:     true,
			GrantA:    grant(t, a, "conformance.one@a.test"),
			GrantB:    grant(t, a, "conformance.two@a.test"),
			Reference: "b.test",
		})
		for _, id := range []string{"register.a", "lookup.missing", "prekeys.claim", "letter.reply", "federation.receive", "delete.a", "delete.b", "delete.reference", "unsigned.federation.cosign"} {
			if st := status(t, rep, id); st != conformance.Pass {
				t.Errorf("%s: %s", id, st)
			}
		}
	})

	// A closed office: the write checks pass with the operator's grants
	// if it takes them, or are skipped with the reason if it does not,
	// and the requests with a body are sent without a signature either
	// way.
	t.Run("closed", func(t *testing.T) {
		rep := run(t, conformance.Options{
			Domain: "c.test",
			Write:  true,
			GrantA: grant(t, c, "conformance.one@c.test"),
			GrantB: grant(t, c, "conformance.two@c.test"),
		})
		if st := status(t, rep, "unsigned.envelopes"); st != conformance.Pass {
			t.Errorf("unsigned.envelopes: %s", st)
		}
	})
}
