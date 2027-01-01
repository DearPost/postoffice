package watch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/office"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/conformance"
	"github.com/DearPost/protocol/go/dearpost"
)

// world is a small internet of this process: post offices from the code of
// this repository, hosts outside, names, certificates, and a clock.
type world struct {
	t     testing.TB
	ahead atomic.Int64 // of the real clock, in nanoseconds
	http  *http.Client
	dns   *net.Resolver

	mu    sync.Mutex
	hosts map[string]http.Handler
	down  map[string]bool
	asked map[string]int // requests by host

	writes map[string][]string // requests by host that are more than a question
	bytes  atomic.Int64        // that crossed the wire, both ways

	offices map[string]*testOffice
}

func (w *world) now() time.Time { return time.Now().Add(time.Duration(w.ahead.Load())) }

// testOffice is a post office with the site of its domain in front.
type testOffice struct {
	w      *world
	domain string
	dir    string
	o      *office.Office
	stop   context.CancelFunc
	done   chan struct{}

	epoch   int64 // the last one seen, and when
	epochAt time.Time

	mu     sync.Mutex
	broken bool // the web server in front answers 502
	extra  map[string]http.Handler
}

func newWorld(t testing.TB, domains ...string) *world {
	w := &world{t: t, hosts: map[string]http.Handler{}, down: map[string]bool{}, asked: map[string]int{}, writes: map[string][]string{}, offices: map[string]*testOffice{}}
	names := append([]string{"out1.test", "out2.test", "out3.test"}, domains...)
	cert, pool := testCertificate(t, append(names, "gone.test", "breaks.test", "push.test")...)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}},
		Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			host, _, _ := strings.Cut(r.Host, ":")
			w.mu.Lock()
			h := w.hosts[host]
			w.asked[host]++
			if r.Method != http.MethodGet && r.Method != http.MethodHead && !strings.HasPrefix(r.URL.Path, "/v0/federation/kt/") {
				w.writes[host] = append(w.writes[host], r.Method+" "+r.URL.Path)
			}
			w.mu.Unlock()
			rw.Header().Set("Date", w.now().UTC().Format(http.TimeFormat))
			if h == nil {
				http.NotFound(rw, r)
				return
			}
			h.ServeHTTP(rw, r)
		})}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		w.mu.Lock()
		off, known := w.down[host], w.hosts[host] != nil
		w.mu.Unlock()
		if off || !known {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		}
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			return nil, err
		}
		return &countedConn{c, &w.bytes}, nil
	}
	w.http = watchHTTP()
	tr := w.http.Transport.(*http.Transport)
	tr.DialContext, tr.TLSClientConfig, tr.Proxy = dial, &tls.Config{RootCAs: pool, Time: w.now}, nil
	w.dns = nxdomain(t)
	for _, n := range names[:3] {
		w.hosts[n] = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusNoContent) })
	}
	w.hosts["push.test"] = w.gateway()
	for _, d := range domains {
		w.open(d, domains)
	}
	return w
}

// gateway is a push gateway of which only the description is asked for.
func (w *world) gateway() http.Handler {
	key, err := dearpost.NewSigningKey()
	if err != nil {
		w.t.Fatal(err)
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		d := dearpost.PushGatewayDescriptor{V: dearpost.Version, URL: "https://push.test", KEMKey: make([]byte, dearpost.KEMPublicKeySize), ValidUntil: uint64(w.now().Add(24 * time.Hour).Unix())}
		d.Sign(key)
		rw.Header().Set("Content-Type", dearpost.ContentType)
		rw.Write(dearpost.MustMarshal(d))
	})
}

// witnessOf is the post office that cosigns the heads of another: ours do
// it for each other, and one of them for everybody else.
func witnessOf(domain string) string {
	if domain == "one.test" {
		return "two.test"
	}
	return "one.test"
}

// off switches a host off, with the connections it had.
func (w *world) off(host string, off bool) {
	w.mu.Lock()
	w.down[host] = off
	w.mu.Unlock()
	w.http.CloseIdleConnections()
}

type countedConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n.Add(int64(n))
	return n, err
}

func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.n.Add(int64(n))
	return n, err
}

func testCertificate(t testing.TB, names ...string) (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "watch test"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(72 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool
}

// nxdomain is a resolver for which no name exists: the post offices have no
// SRV records.
func nxdomain(t testing.TB) *net.Resolver {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if n > 12 {
				b[2], b[3] = 0x81, 0x83 // an answer: there is no such name
				pc.WriteTo(b[:n], from)
			}
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
}

// open starts the post office of a domain.
func (w *world) open(domain string, all []string) {
	x := &testOffice{w: w, domain: domain, dir: w.t.TempDir(), extra: map[string]http.Handler{}}
	peers, for_ := map[string]string{}, []string{}
	for _, d := range all {
		peers[d] = "https://" + d
		if witnessOf(d) == domain {
			for_ = append(for_, d)
		}
	}
	var push []string
	if domain == "good.test" {
		push = []string{"https://push.test"}
	}
	o, err := office.New(office.Config{Domains: []string{domain}, PushGateways: push, Peers: peers, APIBase: "https://" + domain, DataDir: x.dir, CacheBytes: 64 << 20, MemoryBytes: 256 << 20,
		Registration: office.RegistrationClosed, HTTPClient: &http.Client{Transport: w.http.Transport, Timeout: 20 * time.Second}, Now: w.now, KTWitnesses: []string{witnessOf(domain)}, KTWitnessFor: for_,
		Logger: officeLog()})
	if err != nil {
		w.t.Fatal(err)
	}
	x.o = o
	x.start()
	w.offices[domain] = x
	api := o.Handler()
	w.hosts[domain] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		x.mu.Lock()
		h, broken := x.extra[r.URL.Path], x.broken
		x.mu.Unlock()
		switch {
		case h != nil:
			h.ServeHTTP(rw, r)
		case !strings.HasPrefix(r.URL.Path, "/v0/") && r.URL.Path != "/.well-known/dearpost":
			io.WriteString(rw, "a site\n")
		case broken:
			rw.WriteHeader(http.StatusBadGateway)
		default:
			api.ServeHTTP(rw, r)
		}
	})
	w.t.Cleanup(func() { x.halt(); o.Close() })
}

// start and halt run and stop the work of an office beside its answers:
// without it the log stands still.
func (x *testOffice) start() {
	ctx, cancel := context.WithCancel(context.Background())
	x.stop, x.done = cancel, make(chan struct{})
	go func() { defer close(x.done); x.o.Run(ctx) }()
}

func (x *testOffice) halt() { x.stop(); <-x.done }

func (x *testOffice) set(f func()) { x.mu.Lock(); defer x.mu.Unlock(); f() }

// pass moves the clock and waits until the logs of the offices have caught
// up, but for those that stand still: a log that is due closes an epoch
// within the seconds between two looks at it, and asks its witness.
func (w *world) pass(d time.Duration, standing ...string) {
	w.ahead.Add(int64(d))
	for _, x := range w.offices {
		if slices.Contains(standing, x.domain) {
			continue
		}
		for end := time.Now().Add(40 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			m := x.o.KTMetrics(context.Background())
			if e := m["published_epoch"]; e > x.epoch {
				x.epoch, x.epochAt = e, w.now()
			}
			if !x.epochAt.IsZero() && w.now().Sub(x.epochAt) < time.Hour && m["latest_cosignatures"] > 0 {
				break
			}
			if time.Now().After(end) {
				w.t.Fatalf("the log of %s does not follow the clock: %v", x.domain, m)
			}
		}
	}
}

// descriptor is what the office of a domain says about itself.
func (w *world) descriptor(domain string) dearpost.OfficeDescriptor {
	c := client.New("", nil)
	c.HTTP, c.Now, c.Resolver = w.http, w.now, w.dns
	d, err := c.Descriptor(context.Background(), domain)
	if err != nil {
		w.t.Fatal(err)
	}
	return d
}

var directoryKeys = sync.OnceValue(func() []*dearpost.SigningKey {
	var out []*dearpost.SigningKey
	for range 2 {
		k, err := dearpost.NewSigningKey()
		if err != nil {
			panic(err)
		}
		out = append(out, k)
	}
	return out
})

// directory signs a directory of post offices, which their witnesses are to
// confirm, and returns it as a post office answers it, confirmed by nobody.
func (w *world) directory(offices map[string]dearpost.HybridPublicKey) []byte {
	d := dearpost.Directory{V: dearpost.Version, Issued: uint64(w.now().Unix()), ValidUntil: uint64(w.now().Add(dearpost.MaxDirectoryValidity).Unix())}
	var names []string
	for n := range offices {
		names = append(names, n)
	}
	slices.Sort(names)
	seen := map[string]bool{}
	for _, n := range names {
		d.Offices = append(d.Offices, dearpost.DirectoryOffice{Domains: []string{n}, DomainKeyFingerprint: offices[n].Fingerprint(), Country: "SK", Operator: "test",
			PrivacyPolicy: "https://" + n + "/privacy", Limits: "https://" + n + "/limits", AbuseContacts: []string{"abuse@" + n}, Witnesses: []string{witnessOf(n)}})
		if wn := witnessOf(n); !seen[wn] {
			seen[wn] = true
			d.Witnesses = append(d.Witnesses, dearpost.DirectoryWitness{Domain: wn, Operator: "test", Key: offices[wn]})
			d.ConfirmedBy = append(d.ConfirmedBy, wn)
		}
	}
	data, err := dearpost.BuildDirectory(d)
	for _, k := range directoryKeys() {
		if err == nil {
			data, err = dearpost.SignDirectory(data, k)
		}
	}
	if err != nil {
		w.t.Fatal(err)
	}
	return confirmed(w.t, data)
}

// confirmed is a signed directory with confirmations, as a post office
// answers it.
func confirmed(t testing.TB, data []byte, cs ...dearpost.DirectoryConfirmation) []byte {
	d, err := dearpost.ParseDirectory(data)
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.WithConfirmations(cs...)
	if err != nil {
		t.Fatal(err)
	}
	return c.Answer()
}

// watched is a watcher of the test world with its files.
type watched struct {
	*Watcher
	w    *world
	cfg  *Config
	base string
	full int // how full its disk is, in percent
}

const testSecret = "a secret of the test that is long enough"

// watcher makes a watcher of the servers one.test and two.test.
func (w *world) watcher(name string, change func(*Config)) *watched {
	base := w.t.TempDir()
	write := func(file, text string) string {
		p := filepath.Join(base, file)
		if err := os.WriteFile(p, []byte(text), 0o700); err != nil {
			w.t.Fatal(err)
		}
		return p
	}
	keys := ""
	for i, k := range directoryKeys() {
		keys += fmt.Sprintf("test-%d %s\n", i, dearpost.B64(dearpost.MustMarshal(k.Public())))
	}
	c := map[string]any{
		"server": name, "state_dir": base, "time_zone": "Europe/Bratislava",
		"outside":   []string{"https://out1.test/", "https://out2.test/", "https://out3.test/"},
		"directory": map[string]any{"url": "https://one.test/directory", "server": "one", "keys": write("keys.txt", keys)},
		"servers": []any{
			map[string]any{"name": "one", "sites": []string{"https://one.test/"}, "domains": []string{"one.test"}, "api": "https://one.test", "log": "one.test"},
			map[string]any{"name": "two", "sites": []string{"https://two.test/"}, "domains": []string{"two.test"}, "api": "https://two.test", "log": "two.test"},
		},
		"inside": map[string]any{"disks": []string{"/"}},
	}
	secret := write("secret", testSecret+"\n")
	if name == "one" {
		c["letters"], c["send_letters"] = filepath.Join(base, "letters.json"), true
		c["peer"] = map[string]any{"name": "two", "url": "https://two.test", "secret": secret}
		c["mail"] = map[string]any{"addresses": write("mail.json", `{"from": "watch@one.test", "to": ["owner@one.test"]}`),
			"sendmail": write("sendmail", "#!/bin/sh\nif [ -e "+base+"/no-mail ]; then echo 'postdrop: warning: mail system is down' >&2; exit 75; fi\nn=$(ls "+base+"/sent | wc -l)\ncat > "+base+"/sent/$(printf %03d $n)\n")}
		os.Mkdir(filepath.Join(base, "sent"), 0o700)
	} else {
		c["serve"] = map[string]any{"listen": "127.0.0.1:0", "secret": secret, "peer": "one"}
	}
	data, _ := json.Marshal(c)
	cfg, err := Parse(data)
	if err != nil {
		w.t.Fatal(err)
	}
	if change != nil {
		change(cfg)
	}
	x := &watched{w: w, cfg: cfg, base: base, full: 40}
	x.restart()
	return x
}

// restart starts the watcher anew from its files.
func (x *watched) restart() {
	log := slog.New(slog.DiscardHandler)
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil)).With("watcher", x.cfg.Server)
	}
	n, err := New(x.cfg, log)
	if err != nil {
		x.w.t.Fatal(err)
	}
	n.http, n.resolver, n.srv, n.now, n.wait, n.conformTo = x.w.http, x.w.dns, x.w.dns, x.w.now, true, 2*time.Second
	n.usage = func(string) (usage, error) { return usage{Blocks: x.full, Inodes: 3}, nil }
	if n.letters != nil {
		n.use(n.letters)
	}
	x.Watcher = n
	if x.cfg.Serve != nil {
		h := n.Handler()
		two := x.w.offices["two.test"]
		two.set(func() { two.extra[n.serveSecret.path()] = h })
	}
}

// mails returns the emails sent since the last call.
func (x *watched) mails() []string {
	x.w.t.Helper()
	dir := filepath.Join(x.base, "sent")
	es, err := os.ReadDir(dir)
	if err != nil {
		x.w.t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			x.w.t.Fatal(err)
		}
		m, err := mail.ReadMessage(f)
		if err != nil {
			x.w.t.Fatal(err)
		}
		subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
		body, err2 := io.ReadAll(quotedprintable.NewReader(m.Body))
		if err := errors.Join(err, err2); err != nil {
			x.w.t.Fatal(err)
		}
		if to := m.Header.Get("To"); to != "owner@one.test" || m.Header.Get("Auto-Submitted") != "auto-generated" {
			x.w.t.Fatalf("header: %v", m.Header)
		}
		f.Close()
		os.Rename(filepath.Join(dir, e.Name()), filepath.Join(x.base, "read-"+e.Name()+fmt.Sprint(time.Now().UnixNano())))
		out = append(out, subject+"\n\n"+string(body))
	}
	return out
}

// register gives the watcher a standing address at each office.
func (x *watched) register() {
	var gs []conformance.Grant
	for _, d := range []string{"one.test", "two.test"} {
		a := "quiet.harbour@" + d
		code, err := office.GrantName(context.Background(), x.w.offices[d].dir, a, false, x.w.now().Add(30*time.Minute))
		if err != nil {
			x.w.t.Fatal(err)
		}
		gs = append(gs, conformance.Grant{Address: a, Code: code})
	}
	if err := Register(context.Background(), x.cfg, x.Watcher, gs, io.Discard); err != nil {
		x.w.t.Fatal(err)
	}
	x.restart()
}

func officeLog() *slog.Logger {
	if os.Getenv("DEARPOST_WATCH_OFFICE_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return slog.New(slog.DiscardHandler)
}
