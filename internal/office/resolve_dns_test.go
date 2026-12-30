package office

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// fakeName is how udpDNS answers for one name.
type fakeName struct {
	rcode  dnsmessage.RCode
	srv    string // the target of an SRV record, if any
	port   uint16
	a      bool // an A record 127.0.0.1
	silent bool // no answer at all
}

// udpDNS serves names as serveDNS does, while the test runs. It returns a
// resolver that asks only it, and gives up on an unanswered query after
// 200 ms.
func udpDNS(t *testing.T, names map[string]fakeName) *net.Resolver {
	t.Helper()
	server, stop, err := serveDNS(names)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "udp", server)
		if err != nil {
			return nil, err
		}
		return shortConn{c.(*net.UDPConn)}, nil
	}}
}

// noNames is a resolver for which no name exists. The tests of this
// package use it in place of the machine's own (TestMain): they need the
// answer that a domain has no post office, which a machine without a
// network does not give.
func noNames() (*net.Resolver, error) {
	server, _, err := serveDNS(nil)
	if err != nil {
		return nil, err
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", server)
	}}, nil
}

// serveDNS serves names over UDP on 127.0.0.1 until stop is called; a
// name not in the table gets NXDOMAIN.
func serveDNS(names map[string]fakeName) (server string, stop func(), err error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			a, ok := names[strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")]
			if !ok {
				a = fakeName{rcode: dnsmessage.RCodeNameError}
			}
			if a.silent {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true,
				RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: a.rcode})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
			switch {
			case a.srv != "" && q.Type == dnsmessage.TypeSRV:
				target, _ := dnsmessage.NewName(a.srv)
				b.SRVResource(rh, dnsmessage.SRVResource{Priority: 10, Weight: 10, Port: a.port, Target: target})
			case a.a && q.Type == dnsmessage.TypeA:
				b.AResource(rh, dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
			}
			msg, err := b.Finish()
			if err != nil {
				continue
			}
			pc.WriteTo(msg, addr)
		}
	}()
	return pc.LocalAddr().String(), func() { pc.Close() }, nil
}

// shortConn waits at most 200 ms for an answer.
type shortConn struct{ *net.UDPConn }

func (c shortConn) SetDeadline(t time.Time) error {
	if soon := time.Now().Add(200 * time.Millisecond); t.IsZero() || t.After(soon) {
		t = soon
	}
	return c.UDPConn.SetDeadline(t)
}

// dnsWorld is a resolver whose DNS is udpDNS and whose every connection
// goes to one HTTPS web server, which answers .well-known/dearpost with
// 404, except for webpage.test, which gets a page.
func dnsWorld(t *testing.T) *Resolver {
	t.Helper()
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "webpage.test") {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte("<html>welcome</html>"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(web.Close)
	port := web.Listener.Addr().(*net.TCPAddr).Port
	srv := func(target string) fakeName { return fakeName{srv: target, port: 443} }
	dns := udpDNS(t, map[string]fakeName{
		// SRV lookups that fail without saying there is no record.
		"_dearpost._tcp.srvonly.test":    {rcode: dnsmessage.RCodeServerFailure},
		"srvonly.test":                   {}, // no address: a domain with only its SRV record
		"_dearpost._tcp.srvweb.test":     {rcode: dnsmessage.RCodeServerFailure},
		"srvweb.test":                    {a: true}, // a web site
		"_dearpost._tcp.srvrefused.test": {rcode: dnsmessage.RCodeRefused},
		"srvrefused.test":                {a: true},
		"_dearpost._tcp.srvslow.test":    {silent: true},
		"srvslow.test":                   {a: true},
		// SRV records whose target is not a post office now.
		"_dearpost._tcp.target404.test":  srv("web.test."),
		"web.test":                       {a: true},
		"_dearpost._tcp.targetgone.test": srv("nohost.test."),
		// The domain says it has no post office.
		"_dearpost._tcp.dot.test":    srv("."),
		"_dearpost._tcp.nodata.test": {}, // no SRV record
		"nodata.test":                {a: true},
		"web404.test":                {a: true},
		"noaddr.test":                {},
		// A web page where the descriptor would be.
		"webpage.test": {a: true},
	})
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			ips, err := dns.LookupHost(ctx, host+".")
			if err != nil {
				return nil, &net.OpError{Op: "dial", Net: network, Err: err}
			}
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(ips[0], strconv.Itoa(port)))
		},
	}}
	return &Resolver{Client: client, DNS: dns, CacheFor: time.Hour, Now: time.Now}
}

// A descriptor held is dropped only when the domain says, through the
// DNS, that it has no post office (PROTOCOL.md, sections 5.1 and 10.1).
// A failed SRV lookup that is not such an answer, or an SRV target that
// is not a post office now, keeps it and is ErrOfficeDown, never
// ErrNoOffice: address lookups and deliveries are not told there is no
// post office, so nothing falls back to ordinary email, and the domain's
// own host, which may be a web site, is not asked in its place.
func TestResolverSRVFailureKeepsHeld(t *testing.T) {
	for _, tc := range []struct {
		domain string
		err    error // the fetch's error
		drops  bool  // whether it drops the descriptor held
	}{
		{"srvonly.test", ErrOfficeDown, false},
		{"srvweb.test", ErrOfficeDown, false},
		{"srvrefused.test", ErrOfficeDown, false},
		{"srvslow.test", ErrOfficeDown, false},
		{"target404.test", ErrOfficeDown, false},
		{"targetgone.test", ErrOfficeDown, false},
		{"webpage.test", ErrNoOffice, false},
		{"dot.test", errNoOfficeSaid, true},
		{"nodata.test", errNoOfficeSaid, true},
		{"web404.test", errNoOfficeSaid, true},
		{"noaddr.test", errNoOfficeSaid, true},
		{"gone.test", errNoOfficeSaid, true},
	} {
		t.Run(tc.domain, func(t *testing.T) {
			r := dnsWorld(t)
			now := time.Now()
			r.cache = map[string]cachedDescriptor{tc.domain: {
				d:       dearpost.OfficeDescriptor{Domain: tc.domain, ValidUntil: uint64(now.Add(30 * 24 * time.Hour).Unix())},
				fetched: now.Add(-2 * time.Hour), tried: now.Add(-2 * time.Hour)}}
			r.flights = map[string]*descriptorFlight{}
			r.failed = map[string]failedFetch{}
			_, _, err := r.Refresh(context.Background(), tc.domain)
			r.mu.Lock()
			_, held := r.cache[tc.domain]
			r.mu.Unlock()
			if !errors.Is(err, tc.err) || errors.Is(err, errNoOfficeSaid) != errors.Is(tc.err, errNoOfficeSaid) || held == tc.drops {
				t.Fatalf("fetch error %v, descriptor still held %v; want %v, held %v", err, held, tc.err, !tc.drops)
			}
			// Without a descriptor held, the error is the one a lookup or
			// a delivery gets.
			r.Forget(tc.domain)
			if _, err := r.Descriptor(context.Background(), tc.domain); !errors.Is(err, tc.err) {
				t.Fatalf("without a descriptor held: %v, want %v", err, tc.err)
			}
		})
	}
}

// A lookup of an address at a domain whose SRV lookup fails gets
// office-down, not no-post-office: the app keeps the letter and retries,
// and never offers ordinary email for the address. A domain that says it
// has no post office gets no-post-office.
func TestLookupDuringDNSFailure(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	dw := dnsWorld(t)
	res := w.offices["a.test"].fed.resolver
	res.DNS, res.Client = dw.DNS, dw.Client
	for _, tc := range []struct {
		address string
		code    string
	}{
		{"bob@srvonly.test", dearpost.ErrCodeOfficeDown},
		{"bob@srvweb.test", dearpost.ErrCodeOfficeDown},
		{"bob@srvslow.test", dearpost.ErrCodeOfficeDown},
		{"bob@target404.test", dearpost.ErrCodeOfficeDown},
		{"bob@gone.test", dearpost.ErrCodeNoPostOffice},
		{"bob@web404.test", dearpost.ErrCodeNoPostOffice},
	} {
		if _, err := alice.Lookup(context.Background(), tc.address); !client.IsCode(err, tc.code) {
			t.Errorf("lookup of %s: %v, want %s", tc.address, err, tc.code)
		}
	}
}
