package resolver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// answer is what the fake resolver says to one question.
type answer struct {
	rcode     dnsmessage.RCode
	ad        bool
	truncUDP  bool // over UDP answer only the truncated header
	spoofUDP  bool // over UDP send a reply with a wrong id first
	cname     map[string]string
	txt       map[string][]string // owner -> strings of one record each
	srv       map[string][]dnsmessage.SRVResource
	unrelated bool      // add a TXT record of another name
	ttl       uint32    // of the TXT and SRV records; 60 if zero
	cnameTTL  uint32    // of the CNAME records; 60 if zero
	rootKeys  uint32    // if set, two root DNSKEY records with this TTL in the answer
	rootSOA   uint32    // if set, a root SOA record with this TTL in the answer
	negSOA    [2]uint32 // if set, an SOA record (TTL, minimum) in the authority section
	dname     [2]string // if set, a DNAME record (owner, target) before the CNAMEs
}

// zero stands for a TTL of 0 in an answer, where 0 means the default or
// no record.
const zero = math.MaxUint32

// fakeResolver serves canned answers over UDP, TCP and TLS on loopback.
type fakeResolver struct {
	t       *testing.T
	mu      sync.Mutex
	answers map[string]answer // "name type"
	queries []dnsmessage.Message
	silent  bool // answer nothing
	udp     net.PacketConn
	tcp     net.Listener
	tls     net.Listener
	roots   *x509.CertPool
}

func key(name string, typ dnsmessage.Type) string { return strings.ToLower(name) + " " + typ.String() }

func newFake(t *testing.T) *fakeResolver {
	f := &fakeResolver{t: t, answers: map[string]answer{}}
	var err error
	if f.udp, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	port := f.udp.LocalAddr().(*net.UDPAddr).Port
	if f.tcp, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(port))); err != nil {
		t.Fatal(err)
	}
	cert, roots := selfSigned(t)
	f.roots = roots
	if f.tls, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.udp.Close(); f.tcp.Close(); f.tls.Close() })
	go f.serveUDP()
	go f.serveStream(f.tcp)
	go f.serveStream(f.tls)
	return f
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

func (f *fakeResolver) set(name string, typ dnsmessage.Type, a answer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers[key(name, typ)] = a
}

func (f *fakeResolver) reply(query []byte, overUDP bool) [][]byte {
	var m dnsmessage.Message
	if err := m.Unpack(query); err != nil || len(m.Questions) != 1 {
		return nil
	}
	f.mu.Lock()
	f.queries = append(f.queries, m)
	a, ok := f.answers[key(m.Questions[0].Name.String(), m.Questions[0].Type)]
	if !ok && strings.HasPrefix(m.Questions[0].Name.String(), probeLabel) {
		// The probe's random name.
		a = f.answers[key(probeLabel+".", m.Questions[0].Type)]
	}
	silent := f.silent
	f.mu.Unlock()
	if silent {
		return nil
	}
	q := m.Questions[0]
	h := dnsmessage.Header{ID: m.ID, Response: true, RecursionDesired: true, RecursionAvailable: true, RCode: a.rcode, AuthenticData: a.ad}
	var out [][]byte
	if overUDP && a.spoofUDP {
		bad := h
		bad.ID++
		out = append(out, build(f.t, bad, q, answer{txt: map[string][]string{q.Name.String(): {"spoofed"}}}))
	}
	if overUDP && a.truncUDP {
		h.Truncated = true
		return append(out, build(f.t, h, q, answer{}))
	}
	return append(out, build(f.t, h, q, a))
}

func build(t *testing.T, h dnsmessage.Header, q dnsmessage.Question, a answer) []byte {
	b := dnsmessage.NewBuilder(nil, h)
	b.EnableCompression()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(b.StartQuestions())
	must(b.Question(q))
	must(b.StartAnswers())
	ttl := func(v uint32) uint32 {
		switch v {
		case 0:
			return 60
		case zero:
			return 0
		}
		return v
	}
	rh := func(name string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: ttl(a.ttl)}
	}
	soa := dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.test."), MBox: dnsmessage.MustNewName("hostmaster.test."), Serial: 1, Refresh: 1800, Retry: 900, Expire: 604800, MinTTL: 86400}
	if a.rootSOA != 0 {
		h := rh(".", dnsmessage.TypeSOA)
		h.TTL = ttl(a.rootSOA)
		must(b.SOAResource(h, soa))
	}
	if a.rootKeys != 0 {
		// The flags, protocol and algorithm of a key signing key and a
		// zone signing key, with stand-ins for the keys.
		for _, flags := range []uint16{257, 256} {
			h := rh(".", typeDNSKEY)
			h.TTL = ttl(a.rootKeys)
			data := append(binary.BigEndian.AppendUint16(nil, flags), 3, 8)
			must(b.UnknownResource(h, dnsmessage.UnknownResource{Type: typeDNSKEY, Data: append(data, bytes.Repeat([]byte{byte(flags)}, 32)...)}))
		}
	}
	if a.dname[0] != "" {
		// RFC 6672: the DNAME record, then the CNAME record it synthesizes
		// for the name asked, which the test puts in cname.
		var wire []byte
		for _, l := range strings.Split(strings.TrimSuffix(a.dname[1], "."), ".") {
			wire = append(append(wire, byte(len(l))), l...)
		}
		h := rh(a.dname[0], dnsmessage.Type(39))
		h.TTL = ttl(a.cnameTTL)
		must(b.UnknownResource(h, dnsmessage.UnknownResource{Type: dnsmessage.Type(39), Data: append(wire, 0)}))
	}
	for from, to := range a.cname {
		h := rh(from, dnsmessage.TypeCNAME)
		h.TTL = ttl(a.cnameTTL)
		must(b.CNAMEResource(h, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to)}))
	}
	for owner, strs := range a.txt {
		must(b.TXTResource(rh(owner, dnsmessage.TypeTXT), dnsmessage.TXTResource{TXT: strs}))
	}
	if a.unrelated {
		must(b.TXTResource(rh("elsewhere.test.", dnsmessage.TypeTXT), dnsmessage.TXTResource{TXT: []string{"not for you"}}))
	}
	for owner, srvs := range a.srv {
		for _, s := range srvs {
			must(b.SRVResource(rh(owner, dnsmessage.TypeSRV), s))
		}
	}
	if a.negSOA[0] != 0 {
		must(b.StartAuthorities())
		h := rh("test.", dnsmessage.TypeSOA)
		h.TTL = ttl(a.negSOA[0])
		s := soa
		s.MinTTL = ttl(a.negSOA[1])
		must(b.SOAResource(h, s))
	}
	out, err := b.Finish()
	must(err)
	return out
}

func (f *fakeResolver) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, from, err := f.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		for _, r := range f.reply(buf[:n], true) {
			f.udp.WriteTo(r, from)
		}
	}
}

func (f *fakeResolver) serveStream(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			var lb [2]byte
			if _, err := io.ReadFull(c, lb[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(lb[:]))
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			rs := f.reply(q, false)
			if len(rs) == 0 {
				return
			}
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(rs[0]))), rs[0]...))
		}()
	}
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "resolver test"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

func TestNew(t *testing.T) {
	for spec, want := range map[string]string{
		"127.0.0.1":           "127.0.0.1:53",
		"127.0.0.1:5353":      "127.0.0.1:5353",
		"[::1]:53":            "[::1]:53",
		"::1":                 "[::1]:53",
		"localhost:53":        "localhost:53",
		"tls://1.1.1.1":       "1.1.1.1:853",
		"tls://dns.test:8853": "dns.test:8853",
	} {
		r, err := New(spec, Options{})
		if err != nil || r.addr != want || (r.tls != nil) != strings.HasPrefix(spec, "tls://") || r.broken != DefaultBrokenName {
			t.Errorf("%s: %v %+v", spec, err, r)
		}
	}
	for _, bad := range []string{"", "tls://", "a b:53", "http://x/y"} {
		if _, err := New(bad, Options{Insecure: true}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// A plaintext resolver over the network, or Docker's embedded DNS
	// that forwards in plaintext, only when allowed.
	for _, remote := range []string{"10.0.0.53", "dns.test:53", "[2001:db8::53]:53", "127.0.0.11", "127.0.0.11:53", "[::ffff:127.0.0.11]:53",
		"::ffff:127.0.0.11", "[::ffff:7f00:b]:53", "[::ffff:127.0.0.11%lo]:53", "127.0.0.011", "0x7f.0.0.11"} {
		if _, err := New(remote, Options{}); err == nil {
			t.Errorf("plaintext %q accepted", remote)
		}
		if _, err := New(remote, Options{Insecure: true}); err != nil {
			t.Errorf("plaintext %q allowed: %v", remote, err)
		}
	}
	for _, local := range []string{"127.0.0.12", "LOCALHOST", "[::1]:5300"} {
		if _, err := New(local, Options{}); err != nil {
			t.Errorf("a resolver on this host refused: %q %v", local, err)
		}
	}
	if r, err := New("127.0.0.1", Options{BrokenName: "broken.example."}); err != nil || r.broken != "broken.example." {
		t.Errorf("probe name: %v", err)
	}
	if _, err := New("127.0.0.1", Options{BrokenName: "."}); err == nil {
		t.Error("empty probe name accepted")
	}
}

func TestLookups(t *testing.T) {
	f := newFake(t)
	r, err := New(f.udp.LocalAddr().String(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	f.set("_dearpost-owner.a.test.", dnsmessage.TypeTXT, answer{
		txt:       map[string][]string{"_dearpost-owner.a.test.": {"v=dearpost1; ", "office=x"}},
		unrelated: true,
	})
	txts, err := r.LookupTXT(ctx, "_dearpost-owner.a.test")
	if err != nil || len(txts) != 1 || txts[0] != "v=dearpost1; office=x" {
		t.Fatalf("TXT %q %v", txts, err)
	}

	f.set("_dearpost._tcp.a.test.", dnsmessage.TypeSRV, answer{srv: map[string][]dnsmessage.SRVResource{
		"_dearpost._tcp.a.test.": {
			{Priority: 10, Weight: 0, Port: 443, Target: dnsmessage.MustNewName("b.office.test.")},
			{Priority: 0, Weight: 5, Port: 443, Target: dnsmessage.MustNewName("a.office.test.")},
		},
	}})
	_, srvs, err := r.LookupSRV(ctx, "dearpost", "tcp", "a.test")
	if err != nil || len(srvs) != 2 || srvs[0].Target != "a.office.test." || srvs[1].Port != 443 {
		t.Fatalf("SRV %+v %v", srvs, err)
	}

	// A CNAME chain is followed; records of other names are not used.
	f.set("_dearpost-owner.c.test.", dnsmessage.TypeTXT, answer{
		cname: map[string]string{"_dearpost-owner.c.test.": "owner.elsewhere.test."},
		txt:   map[string][]string{"owner.elsewhere.test.": {"via cname"}},
	})
	if txts, err := r.LookupTXT(ctx, "_dearpost-owner.c.test"); err != nil || len(txts) != 1 || txts[0] != "via cname" {
		t.Fatalf("CNAME %q %v", txts, err)
	}
	f.set("_dearpost-owner.d.test.", dnsmessage.TypeTXT, answer{unrelated: true})
	if _, err := r.LookupTXT(ctx, "_dearpost-owner.d.test"); !notFound(err) {
		t.Fatalf("only another name's record: %v", err)
	}

	// Missing names and records are not found; a server failure (also
	// what a validating resolver says for a zone that does not validate)
	// is temporary.
	f.set("gone.test.", dnsmessage.TypeTXT, answer{rcode: dnsmessage.RCodeNameError})
	if _, err := r.LookupTXT(ctx, "gone.test"); !notFound(err) {
		t.Fatalf("NXDOMAIN: %v", err)
	}
	if _, err := r.LookupTXT(ctx, "empty.test"); !notFound(err) {
		t.Fatalf("NODATA: %v", err)
	}
	f.set("bogus.test.", dnsmessage.TypeTXT, answer{rcode: dnsmessage.RCodeServerFailure})
	var de *net.DNSError
	if _, err := r.LookupTXT(ctx, "bogus.test"); !errors.As(err, &de) || de.IsNotFound || !de.IsTemporary {
		t.Fatalf("SERVFAIL: %v", err)
	}

	// A truncated answer is asked again over TCP; a reply with another id
	// is ignored.
	f.set("big.test.", dnsmessage.TypeTXT, answer{truncUDP: true, spoofUDP: true, txt: map[string][]string{"big.test.": {strings.Repeat("x", 200)}}})
	if txts, err := r.LookupTXT(ctx, "big.test"); err != nil || len(txts) != 1 || len(txts[0]) != 200 {
		t.Fatalf("truncated: %v", err)
	}
	f.set("spoof.test.", dnsmessage.TypeTXT, answer{spoofUDP: true, txt: map[string][]string{"spoof.test.": {"real"}}})
	if txts, err := r.LookupTXT(ctx, "spoof.test"); err != nil || txts[0] != "real" {
		t.Fatalf("spoofed: %q %v", txts, err)
	}

	// Every query asks for recursion and DNSSEC data.
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, q := range f.queries {
		do := false
		for _, a := range q.Additionals {
			if a.Header.Type == dnsmessage.TypeOPT && a.Header.DNSSECAllowed() {
				do = true
			}
		}
		if !q.RecursionDesired || !q.AuthenticData || !do {
			t.Fatalf("query %v without RD, AD or DO", q.Questions)
		}
	}
}

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// settle waits for the probe that is running, if any.
func (r *Resolver) settle() {
	r.mu.Lock()
	w := r.probing
	r.mu.Unlock()
	if w != nil {
		<-w
	}
}

func (f *fakeResolver) setSilent(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.silent = v
}

// TestCounts: a resolver's answers count only if it validates DNSSEC and
// keeps nothing in its cache, positive or negative, and its Source reaches
// the root servers, as a probe shows; a probe that reaches no verdict
// changes nothing.
func TestCounts(t *testing.T) {
	f := newFake(t)
	roots := world()
	r, _ := New(f.udp.LocalAddr().String(), Options{BrokenName: "broken.test", Source: roots.source("192.0.2.1")})
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	r.probeQ = 300 * time.Millisecond
	ctx := context.Background()
	if r.Counts(ctx) {
		t.Fatal("a resolver that does not set AD counts")
	}
	// The root DNSKEY records have a TTL of two days: a resolver that
	// answers them with any TTL but 0 answers from a cache. Their absence
	// shows nothing.
	f.set("broken.test.", dnsmessage.TypeA, answer{rcode: dnsmessage.RCodeServerFailure})
	for _, a := range []answer{{ad: true, rootKeys: 172800}, {ad: true, rootKeys: 300}, {ad: true, rootKeys: 1}, {ad: true}, {ad: true, rootSOA: zero}} {
		f.set(".", typeDNSKEY, a)
		advance(probeBad)
		if r.Counts(ctx) {
			t.Fatalf("a resolver that answers the root DNSKEY records with %+v counts", a)
		}
	}
	// The root SOA record is not asked for: BIND keeps the one that comes
	// with a validated negative answer for its full TTL, however short
	// max-cache-ttl is.
	f.set(".", dnsmessage.TypeSOA, answer{ad: true, rootSOA: 86400})
	f.set(".", typeDNSKEY, answer{ad: true, rootKeys: zero})
	// A name that does not exist: a resolver that keeps negative answers
	// gives the SOA record a TTL above 0, even if the zone's minimum is 0.
	for _, a := range []answer{
		{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{90, zero}},
		{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{86400, 86400}},
		{rcode: dnsmessage.RCodeNameError, negSOA: [2]uint32{zero, 86400}},
		{rcode: dnsmessage.RCodeNameError, ad: true},
		{ad: true, negSOA: [2]uint32{zero, 86400}},
	} {
		f.set(probeLabel+".", dnsmessage.TypeSOA, a)
		advance(probeBad)
		if r.Counts(ctx) {
			t.Fatalf("a resolver that answers a name that does not exist with %+v counts", a)
		}
	}
	f.set(probeLabel+".", dnsmessage.TypeSOA, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{zero, 86400}})
	f.set("broken.test.", dnsmessage.TypeA, answer{})
	advance(probeBad)
	if r.Counts(ctx) {
		t.Fatal("a resolver that sets AD but answers a broken name counts")
	}
	f.set("broken.test.", dnsmessage.TypeA, answer{rcode: dnsmessage.RCodeServerFailure})
	if r.Counts(ctx) {
		t.Fatal("a bad verdict was not kept for a minute")
	}
	advance(probeBad)
	if !r.Counts(ctx) {
		t.Fatal("a validating resolver without a cache not recognised")
	}
	// A good verdict is kept for an hour; then it stands while the next
	// probe runs, which nobody waits for.
	f.set(".", typeDNSKEY, answer{ad: true, rootKeys: 300})
	advance(probeGood - time.Second)
	if !r.Counts(ctx) {
		t.Fatal("a good verdict was not kept")
	}
	advance(time.Second)
	if !r.Counts(ctx) {
		t.Fatal("a caller waited for a probe while a good verdict stood")
	}
	r.settle()
	if r.Counts(ctx) {
		t.Fatal("a resolver that started caching still counts")
	}
	// A probe that reaches no verdict keeps the last one, good or bad,
	// and is tried again after a minute.
	f.set(".", typeDNSKEY, answer{ad: true, rootKeys: zero})
	advance(probeBad)
	if !r.Counts(ctx) {
		t.Fatal("the resolver did not count again")
	}
	f.setSilent(true)
	advance(probeGood)
	r.Counts(ctx)
	r.settle()
	if !r.Counts(ctx) {
		t.Fatal("a probe that timed out took away a good verdict")
	}
	r.mu.Lock()
	r.verdict = false
	r.mu.Unlock()
	advance(probeBad)
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	start := time.Now()
	v := r.Counts(short)
	cancel()
	if v || time.Since(start) > r.probeQ {
		t.Fatalf("a caller waited past its deadline or a silent resolver counts: %v after %v", v, time.Since(start))
	}
	r.settle()
	f.setSilent(false)
	advance(probeBad - time.Second)
	if r.Counts(ctx) {
		t.Fatal("a probe that timed out was tried again within a minute")
	}
	advance(time.Second)
	if !r.Counts(ctx) {
		t.Fatal("the probe was not tried again after a minute")
	}
	// One probe at a time, however many callers ask.
	f.mu.Lock()
	f.queries = nil
	f.mu.Unlock()
	r.mu.Lock()
	r.verdict = false
	r.mu.Unlock()
	advance(probeBad)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() { r.Counts(ctx) })
	}
	wg.Wait()
	r.settle()
	f.mu.Lock()
	n := len(f.queries)
	f.mu.Unlock()
	if n != 3 {
		t.Fatalf("16 callers sent %d probe queries, not 3", n)
	}
	// A Source that does not reach the root servers is no verdict: the
	// last one stands.
	roots.mu.Lock()
	delete(roots.servers, netip.MustParseAddr("192.0.2.1"))
	roots.mu.Unlock()
	advance(probeGood)
	r.Counts(ctx)
	r.settle()
	if !r.Counts(ctx) {
		t.Fatal("a Source that did not reach the root servers took away a good verdict")
	}
	r.mu.Lock()
	r.verdict, r.decided = false, time.Time{}
	r.mu.Unlock()
	advance(probeBad)
	if r.Counts(ctx) {
		t.Fatal("a resolver whose Source reaches no root server counts")
	}
	// Without a Source nothing is fresh, so the resolver never counts.
	plain, _ := New(f.udp.LocalAddr().String(), Options{BrokenName: "broken.test"})
	if plain.Counts(ctx) {
		t.Fatal("a resolver without a Source counts")
	}
}

// TestCountsWalkFailures: a walk from the root servers that fails in one
// probe keeps the last verdict; failing in probeWalkFailures probes in a
// row, it makes the verdict bad, loudly, until a probe's walk succeeds.
func TestCountsWalkFailures(t *testing.T) {
	f := newFake(t)
	roots := world()
	var logs bytes.Buffer
	var logMu sync.Mutex
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &logMu}, nil))
	r, _ := New(f.udp.LocalAddr().String(), Options{BrokenName: "broken.test", Source: roots.source("192.0.2.1"), Log: log})
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	r.probeQ = 300 * time.Millisecond
	ctx := context.Background()
	f.set(".", typeDNSKEY, answer{ad: true, rootKeys: zero})
	f.set(probeLabel+".", dnsmessage.TypeSOA, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{zero, 86400}})
	f.set("broken.test.", dnsmessage.TypeA, answer{rcode: dnsmessage.RCodeServerFailure})
	if !r.Counts(ctx) {
		t.Fatal("a validating resolver without a cache not recognised")
	}
	root := roots.servers[netip.MustParseAddr("192.0.2.1")]
	setRoot := func(on bool) {
		roots.mu.Lock()
		defer roots.mu.Unlock()
		if on {
			roots.servers[netip.MustParseAddr("192.0.2.1")] = root
		} else {
			delete(roots.servers, netip.MustParseAddr("192.0.2.1"))
		}
	}
	probe := func(after time.Duration) bool {
		advance(after)
		r.Counts(ctx)
		r.settle()
		return r.Counts(ctx)
	}
	setRoot(false)
	if !probe(probeGood) || !probe(probeBad) {
		t.Fatal("a walk that failed in fewer probes than the limit took away a good verdict")
	}
	if probe(probeBad) {
		t.Fatalf("the walk failed in %d probes in a row and the resolver still counts", probeWalkFailures)
	}
	if probe(probeBad) {
		t.Fatal("a bad verdict for the walk went away while it still fails")
	}
	setRoot(true)
	if !probe(probeBad) {
		t.Fatal("the resolver does not count again once the walk works")
	}
	// A walk that fails once more starts the count from the beginning.
	setRoot(false)
	if !probe(probeGood) || !probe(probeBad) {
		t.Fatal("failed walks were still counted after one succeeded")
	}
	logMu.Lock()
	out := logs.String()
	logMu.Unlock()
	if strings.Count(out, "level=ERROR msg=\"the walk from the root servers failed") != 6 ||
		strings.Count(out, "level=ERROR msg=\"hosted domain checks no longer count") != 1 ||
		strings.Count(out, "level=INFO msg=\"the walk from the root servers works again") != 1 {
		t.Fatalf("logs:\n%s", out)
	}
}

// TestCountsWalkFailuresAfterBadVerdict: a probe that finds the resolver
// itself wrong ends the run of failed walks before it, so failed walks
// after it are counted from one.
func TestCountsWalkFailuresAfterBadVerdict(t *testing.T) {
	f := newFake(t)
	roots := world()
	var logs bytes.Buffer
	var logMu sync.Mutex
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &logMu}, nil))
	r, _ := New(f.udp.LocalAddr().String(), Options{BrokenName: "broken.test", Source: roots.source("192.0.2.1"), Log: log})
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	r.probeQ = 300 * time.Millisecond
	ctx := context.Background()
	good := func(on bool) {
		ad := answer{ad: true, rootKeys: zero}
		if !on {
			ad.ad = false
		}
		f.set(".", typeDNSKEY, ad)
	}
	good(true)
	f.set(probeLabel+".", dnsmessage.TypeSOA, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{zero, 86400}})
	f.set("broken.test.", dnsmessage.TypeA, answer{rcode: dnsmessage.RCodeServerFailure})
	if !r.Counts(ctx) {
		t.Fatal("a validating resolver without a cache not recognised")
	}
	roots.mu.Lock()
	delete(roots.servers, netip.MustParseAddr("192.0.2.1"))
	roots.mu.Unlock()
	probe := func(after time.Duration) bool {
		advance(after)
		r.Counts(ctx)
		r.settle()
		return r.Counts(ctx)
	}
	if !probe(probeGood) || !probe(probeBad) {
		t.Fatal("a walk that failed in fewer probes than the limit took away a good verdict")
	}
	good(false)
	if probe(probeBad) {
		t.Fatal("a resolver that does not validate counts")
	}
	good(true)
	probe(probeBad)
	logMu.Lock()
	out := logs.String()
	logMu.Unlock()
	if !strings.Contains(out, "in_a_row=2") || strings.Count(out, "in_a_row=1") != 2 || strings.Contains(out, "in_a_row=3") {
		t.Fatalf("logs:\n%s", out)
	}
}

// TestAtStart: when the office starts, the probe is made again while the
// resolver does not answer at all, which it does while it starts too, and
// the resolver's first good verdict is logged once; later probes that
// pass log nothing.
func TestAtStart(t *testing.T) {
	f := newFake(t)
	roots := world()
	var logs bytes.Buffer
	var logMu sync.Mutex
	log := slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &logMu}, nil))
	r, _ := New(f.udp.LocalAddr().String(), Options{BrokenName: "broken.test", Source: roots.source("192.0.2.1"), Log: log})
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	r.probeQ = 300 * time.Millisecond
	f.set(".", typeDNSKEY, answer{ad: true, rootKeys: zero})
	f.set(probeLabel+".", dnsmessage.TypeSOA, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{zero, 86400}})
	f.set("broken.test.", dnsmessage.TypeA, answer{rcode: dnsmessage.RCodeServerFailure})
	f.setSilent(true)
	go func() {
		time.Sleep(1500 * time.Millisecond)
		f.setSilent(false)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if counts, answered := r.AtStart(ctx); !counts || !answered {
		t.Fatalf("a resolver that answered a second late: counts %v, answered %v", counts, answered)
	}
	for range 3 {
		advance(probeGood)
		r.Counts(ctx)
		r.settle()
		if !r.Counts(ctx) {
			t.Fatal("a later probe failed")
		}
	}
	logMu.Lock()
	out := logs.String()
	logMu.Unlock()
	if strings.Count(out, "level=INFO msg=\"the counting DNS resolver validates DNSSEC") != 1 {
		t.Fatalf("logs:\n%s", out)
	}

	// A resolver that answers but does not validate is a verdict: it is
	// not asked again at start.
	f.set(".", typeDNSKEY, answer{rootKeys: zero})
	f.mu.Lock()
	f.queries = nil
	f.mu.Unlock()
	bad, _ := New(f.udp.LocalAddr().String(), Options{BrokenName: "broken.test", Source: roots.source("192.0.2.1")})
	bad.probeQ = 300 * time.Millisecond
	if counts, answered := bad.AtStart(ctx); counts || !answered {
		t.Fatalf("a resolver that does not validate: counts %v, answered %v", counts, answered)
	}
	f.mu.Lock()
	n := len(f.queries)
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d queries to a resolver that does not validate, not 1", n)
	}

	// Nothing listening: refused at once, and asked again every second
	// until the time is up.
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	l.Close()
	down, _ := New(addr, Options{BrokenName: "broken.test", Source: roots.source("192.0.2.1")})
	down.probeQ = 300 * time.Millisecond
	short, cancelShort := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancelShort()
	start := time.Now()
	if counts, answered := down.AtStart(short); counts || answered {
		t.Fatalf("a resolver that is not there: counts %v, answered %v", counts, answered)
	}
	if took := time.Since(start); took < 2*time.Second || took > 4*time.Second {
		t.Fatalf("the start probe gave up after %v, not when its time was up", took)
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// TestAnswers: how a lookup was answered. The TTL is the largest of the
// records it was made of, the SOA record of a negative answer included by
// its own TTL. (TestFresh shows which answers are fresh.)
func TestAnswers(t *testing.T) {
	f := newFake(t)
	r, err := New(f.udp.LocalAddr().String(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.set("_dearpost-owner.victim.test.", dnsmessage.TypeTXT, answer{ad: true, ttl: zero,
		txt: map[string][]string{"_dearpost-owner.victim.test.": {"v=dearpost1; office=x"}}})
	txts, a, err := r.LookupTXTAnswer(ctx, "_dearpost-owner.victim.test")
	if err != nil || len(txts) != 1 || a != (Answer{Authenticated: true}) {
		t.Fatalf("direct answer: %q %+v %v", txts, a, err)
	}
	f.set("_dearpost-owner.kept.test.", dnsmessage.TypeTXT, answer{ad: true, ttl: 120,
		txt: map[string][]string{"_dearpost-owner.kept.test.": {"v=dearpost1; office=x"}}})
	if _, a, err := r.LookupTXTAnswer(ctx, "_dearpost-owner.kept.test"); err != nil || a.TTL != 120*time.Second {
		t.Fatalf("cached answer: %+v %v", a, err)
	}
	// Through a CNAME every record of the chain counts: a CNAME fetched
	// just now does not make a record the resolver kept fresh, nor the
	// other way round.
	f.set("_dearpost-owner.evil.test.", dnsmessage.TypeTXT, answer{ttl: zero, cnameTTL: 30,
		cname: map[string]string{"_dearpost-owner.evil.test.": "_dearpost-owner.victim.test."},
		txt:   map[string][]string{"_dearpost-owner.victim.test.": {"v=dearpost1; office=y"}}})
	if _, a, err := r.LookupTXTAnswer(ctx, "_dearpost-owner.evil.test"); err != nil || a != (Answer{TTL: 30 * time.Second, CNAME: true}) {
		t.Fatalf("through a CNAME: %+v %v", a, err)
	}
	f.set("_dearpost-owner.evil0.test.", dnsmessage.TypeTXT, answer{ttl: 86400, cnameTTL: zero,
		cname: map[string]string{"_dearpost-owner.evil0.test.": "_dearpost-owner.victim.test."},
		txt:   map[string][]string{"_dearpost-owner.victim.test.": {"v=dearpost1; office=y"}}})
	if _, a, err := r.LookupTXTAnswer(ctx, "_dearpost-owner.evil0.test"); err != nil || a.TTL != 86400*time.Second {
		t.Fatalf("a CNAME of TTL 0 before a cached record: %+v %v", a, err)
	}
	// A DNAME leads there the same way, through the CNAME record the
	// resolver synthesizes from it.
	f.set("_dearpost-owner.x.evil.test.", dnsmessage.TypeTXT, answer{ttl: zero, cnameTTL: 60,
		dname: [2]string{"x.evil.test.", "victim.test."},
		cname: map[string]string{"_dearpost-owner.x.evil.test.": "_dearpost-owner.victim.test."},
		txt:   map[string][]string{"_dearpost-owner.victim.test.": {"v=dearpost1; office=y"}}})
	if txts, a, err := r.LookupTXTAnswer(ctx, "_dearpost-owner.x.evil.test"); err != nil || len(txts) != 1 || !a.CNAME || a.TTL != 60*time.Second {
		t.Fatalf("through a DNAME: %q %+v %v", txts, a, err)
	}
	// Negative answers: the SOA record in the authority section gives the
	// TTL by its own TTL, which a cache counts down; its minimum field does
	// not change in a cache, so a zone with a minimum of 0 makes a kept
	// answer look no fresher.
	f.set("_dearpost-owner.gone.test.", dnsmessage.TypeTXT, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{3600, 300}})
	if _, a, err := r.LookupTXTAnswer(ctx, "_dearpost-owner.gone.test"); !notFound(err) || a != (Answer{TTL: 3600 * time.Second, Authenticated: true}) {
		t.Fatalf("NXDOMAIN: %+v %v", a, err)
	}
	f.set("_dearpost-owner.kept.gone.test.", dnsmessage.TypeTXT, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{90, zero}})
	if _, a, err := r.LookupTXTAnswer(ctx, "_dearpost-owner.kept.gone.test"); !notFound(err) || a.TTL != 90*time.Second {
		t.Fatalf("a kept NXDOMAIN from a zone with a minimum of 0: %+v %v", a, err)
	}
	f.set("_dearpost._tcp.gone.test.", dnsmessage.TypeSRV, answer{ad: true, negSOA: [2]uint32{60, 3600}})
	if _, a, err := r.LookupSRVAnswer(ctx, "dearpost", "tcp", "gone.test"); !notFound(err) || a.TTL != 60*time.Second {
		t.Fatalf("NODATA: %+v %v", a, err)
	}
	f.set("_dearpost._tcp.fresh.test.", dnsmessage.TypeSRV, answer{ad: true, negSOA: [2]uint32{zero, 3600}})
	if _, a, err := r.LookupSRVAnswer(ctx, "dearpost", "tcp", "fresh.test"); !notFound(err) || a != (Answer{Authenticated: true}) {
		t.Fatalf("NODATA with TTL 0: %+v %v", a, err)
	}
	// Without an SOA record, with or without a CNAME before it, nothing
	// shows a cache, but nothing says the answer may not be kept either: it
	// is never fresh (TestFresh).
	f.set("plain.test.", dnsmessage.TypeTXT, answer{ad: true})
	f.set("viacname.test.", dnsmessage.TypeTXT, answer{ad: true, cnameTTL: zero, cname: map[string]string{"viacname.test.": "target.test."}})
	f.set("_dearpost._tcp.viacname.test.", dnsmessage.TypeSRV, answer{ad: true, cnameTTL: 30, negSOA: [2]uint32{zero, zero}, cname: map[string]string{"_dearpost._tcp.viacname.test.": "target.test."}})
	if _, a, err := r.LookupSRVAnswer(ctx, "dearpost", "tcp", "viacname.test"); !notFound(err) || a.TTL != 30*time.Second {
		t.Fatalf("negative answer through a kept CNAME: %+v %v", a, err)
	}
	for _, n := range []string{"plain.test", "viacname.test", "nothing.test"} {
		if _, a, err := r.LookupTXTAnswer(ctx, n); !notFound(err) || a.TTL != 0 || a.Fresh {
			t.Fatalf("negative answer without SOA for %s: %+v %v", n, a, err)
		}
	}
}

func TestOverTLS(t *testing.T) {
	f := newFake(t)
	r, err := New("tls://"+f.tls.Addr().String(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	r.tls.RootCAs = f.roots
	f.set("_dearpost-owner.a.test.", dnsmessage.TypeTXT, answer{txt: map[string][]string{"_dearpost-owner.a.test.": {"over tls"}}})
	if txts, err := r.LookupTXT(context.Background(), "_dearpost-owner.a.test"); err != nil || txts[0] != "over tls" {
		t.Fatalf("%q %v", txts, err)
	}
	// A certificate the office does not trust is refused.
	r2, _ := New("tls://"+f.tls.Addr().String(), Options{})
	if _, err := r2.LookupTXT(context.Background(), "_dearpost-owner.a.test"); err == nil || notFound(err) {
		t.Fatalf("untrusted certificate: %v", err)
	}
}
