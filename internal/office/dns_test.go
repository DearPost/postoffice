package office

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/DearPost/postoffice/internal/resolver"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// recursiveDNS stands for a validating recursive resolver, with a cache
// or without one (cacheMax 0), served over UDP on loopback and answering
// from the zones of a fakeDNS. It follows CNAME chains of up to 16 links,
// as BIND does (Unbound follows 11). Tests that need a resolver's cache
// and CNAME chains go through resolver.Resolver to it, as the office does
// in production, with a resolver.Source that asks the zones directly.
// With hide set it answers from its cache with a TTL of 0, as a resolver
// without a cache of its own does when it forwards to one with a cache.
type recursiveDNS struct {
	zones    *fakeDNS
	now      func() time.Time
	cacheMax time.Duration // cache-max-ttl and cache-max-negative-ttl
	conn     net.PacketConn
	chainMax int
	hide     bool
	// compact answers a name that does not exist NOERROR without records
	// (NODATA), as a validating resolver passes on the compact denial of
	// existence of a zone Cloudflare signs; the zone's own servers answer
	// the walk NXDOMAIN.
	compact bool

	mu       sync.Mutex
	silent   string                                         // the zone's own servers do not answer names under it over TCP, so walks there fail
	zoneTTL  func(name string, vals []string) time.Duration // the TTL a zone gives a record set; an hour if nil
	negTTL   time.Duration                                  // how long a zone lets a negative answer be kept; an hour if 0
	cname    map[string]string                              // CNAMEs in the zones: owner -> target, no final dots
	unsigned map[string]bool                                // zones that are not signed
	cache    map[string]cachedSet
	fetches  map[string]int // fetches from the zones per name
}

type cachedSet struct {
	txt   []string
	srv   []*net.SRV
	found bool
	until time.Time
}

const brokenTestName = "broken.test"

func newRecursiveDNS(t *testing.T, zones *fakeDNS, now func() time.Time, cacheMax time.Duration) *recursiveDNS {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recursiveDNS{zones: zones, now: now, cacheMax: cacheMax, conn: c, chainMax: 16,
		cname: map[string]string{}, unsigned: map[string]bool{}, cache: map[string]cachedSet{}, fetches: map[string]int{}}
	t.Cleanup(func() { c.Close() })
	go r.serve()
	return r
}

// resolver returns the office's resolver for this server, on the test's
// clock, with a Source that asks the zones directly.
func (r *recursiveDNS) resolver(t *testing.T) *resolver.Resolver {
	src := resolver.NewSource(resolver.SourceOptions{Roots: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Dial: r.dialZones,
		AllowAddress: func(a netip.Addr) bool { return a == netip.MustParseAddr("192.0.2.1") }})
	res, err := resolver.New(r.conn.LocalAddr().String(), resolver.Options{BrokenName: brokenTestName, Now: r.now, Source: src})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// dialZones connects to the zones' own name servers: one server that
// answers with authority for every name what the zones hold now.
func (r *recursiveDNS) dialZones(ctx context.Context, network, address string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		for {
			var lb [2]byte
			if _, err := io.ReadFull(server, lb[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(lb[:]))
			if _, err := io.ReadFull(server, q); err != nil {
				return
			}
			out := r.authoritative(q)
			if out == nil {
				return
			}
			if _, err := server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
				return
			}
		}
	}()
	return client, nil
}

// authoritative answers a query as the zones' own servers do now.
func (r *recursiveDNS) authoritative(query []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(query); err != nil || len(m.Questions) != 1 {
		return nil
	}
	q := m.Questions[0]
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	r.mu.Lock()
	silent := r.silent
	r.mu.Unlock()
	if silent != "" && (name == silent || strings.HasSuffix(name, "."+silent)) {
		return nil
	}
	out := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, Authoritative: true}, Questions: []dnsmessage.Question{q}}
	rh := func(owner string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner + "."), Type: typ, Class: dnsmessage.ClassINET, TTL: 3600}
	}
	soa := &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.test."), MBox: dnsmessage.MustNewName("hostmaster.test."), Serial: 1, Refresh: 1800, Retry: 900, Expire: 604800, MinTTL: 3600}
	r.zones.mu.Lock()
	fail := r.zones.fail
	r.zones.mu.Unlock()
	switch {
	case fail:
		out.RCode = dnsmessage.RCodeServerFailure
	case name == "" && q.Type == dnsmessage.TypeSOA:
		out.Answers = append(out.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 86400}, Body: soa})
	default:
		r.mu.Lock()
		target := name
		for range r.chainMax {
			to, ok := r.cname[target]
			if !ok {
				break
			}
			out.Answers = append(out.Answers, dnsmessage.Resource{Header: rh(target, dnsmessage.TypeCNAME), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to + ".")}})
			target = to
		}
		r.mu.Unlock()
		r.zones.mu.Lock()
		found := false
		switch q.Type {
		case dnsmessage.TypeTXT:
			var txt []string
			txt, found = r.zones.txt[target]
			for _, v := range txt {
				out.Answers = append(out.Answers, dnsmessage.Resource{Header: rh(target, dnsmessage.TypeTXT), Body: &dnsmessage.TXTResource{TXT: []string{v}}})
			}
		case dnsmessage.TypeSRV:
			var srv []*net.SRV
			srv, found = r.zones.srv[target]
			for _, s := range srv {
				out.Answers = append(out.Answers, dnsmessage.Resource{Header: rh(target, dnsmessage.TypeSRV), Body: &dnsmessage.SRVResource{Priority: s.Priority, Weight: s.Weight, Port: s.Port, Target: dnsmessage.MustNewName(s.Target)}})
			}
		}
		r.zones.mu.Unlock()
		if !found {
			out.RCode = dnsmessage.RCodeNameError
			out.Authorities = append(out.Authorities, dnsmessage.Resource{Header: rh("test", dnsmessage.TypeSOA), Body: soa})
		}
	}
	b, err := out.Pack()
	if err != nil {
		return nil
	}
	return b
}

func (r *recursiveDNS) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := r.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if out := r.reply(buf[:n]); out != nil {
			r.conn.WriteTo(out, from)
		}
	}
}

// setHidden makes the resolver one without a cache of its own that
// forwards to one with a cache: it answers from that cache, which keeps
// every answer for keep, with a TTL of 0.
func (r *recursiveDNS) setHidden(keep time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hide, r.cacheMax, r.negTTL = true, keep, keep
	r.zoneTTL = func(string, []string) time.Duration { return keep }
}

func (r *recursiveDNS) setCNAME(from, to string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cname[from] = to
}

func (r *recursiveDNS) cached(name, value string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.cache[name+" TXT"]
	if !ok || !r.now().Before(e.until) {
		return false
	}
	for _, v := range e.txt {
		if v == value {
			return true
		}
	}
	return false
}

// typeDNSKEY is the DNSKEY record type (RFC 4034), which dnsmessage
// does not name.
const typeDNSKEY = dnsmessage.Type(48)

func (r *recursiveDNS) reply(query []byte) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(query); err != nil || len(m.Questions) != 1 {
		return nil
	}
	q := m.Questions[0]
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	h := dnsmessage.Header{ID: m.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	ttl := func(d time.Duration) uint32 { return uint32(max(d, 0) / time.Second) }
	capped := func(d time.Duration) time.Duration { return min(d, r.cacheMax) }
	soa := dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.test."), MBox: dnsmessage.MustNewName("hostmaster.test."), Serial: 1, Refresh: 1800, Retry: 900, Expire: 604800, MinTTL: 86400}
	finish := func(h dnsmessage.Header, add func(*dnsmessage.Builder)) []byte {
		b := dnsmessage.NewBuilder(nil, h)
		b.StartQuestions()
		b.Question(q)
		b.StartAnswers()
		if add != nil {
			add(&b)
		}
		out, _ := b.Finish()
		return out
	}
	if r.hide {
		ttl = func(time.Duration) uint32 { return 0 }
	}
	r.zones.mu.Lock()
	fail := r.zones.fail
	r.zones.mu.Unlock()
	switch {
	case name == "" && q.Type == dnsmessage.TypeSOA:
		// The root is always there: a failing zone does not make the
		// resolver look dead.
		h.AuthenticData = true
		return finish(h, func(b *dnsmessage.Builder) {
			b.SOAResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: ttl(capped(24 * time.Hour))}, soa)
		})
	case name == "" && q.Type == typeDNSKEY:
		// The root zone's keys, which the probe asks for first: a key
		// signing key and a zone signing key (RFC 4034, section 2).
		h.AuthenticData = true
		return finish(h, func(b *dnsmessage.Builder) {
			for _, flags := range []byte{1, 0} {
				key := append([]byte{1, flags, 3, 8}, bytes.Repeat([]byte{flags + 7}, 32)...)
				b.UnknownResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: typeDNSKEY, Class: dnsmessage.ClassINET, TTL: ttl(capped(48 * time.Hour))}, dnsmessage.UnknownResource{Type: typeDNSKEY, Data: key})
			}
		})
	case strings.HasPrefix(name, "dearpost-probe-"):
		// The probe's name that does not exist, answered from the root.
		h.AuthenticData, h.RCode = true, dnsmessage.RCodeNameError
		return finish(h, func(b *dnsmessage.Builder) {
			b.StartAuthorities()
			b.SOAResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: ttl(capped(24 * time.Hour))}, soa)
		})
	case fail || name == brokenTestName:
		h.RCode = dnsmessage.RCodeServerFailure
		return finish(h, nil)
	}
	// Follow the CNAMEs in the zones, then answer the last name's record
	// set from the cache or fetch it from its zone.
	type link struct{ from, to string }
	var chain []link
	target := name
	for range r.chainMax {
		to, ok := r.cname[target]
		if !ok {
			break
		}
		chain = append(chain, link{target, to})
		target = to
	}
	key := target + " " + strings.TrimPrefix(q.Type.String(), "Type")
	e, ok := r.cache[key]
	if !ok || !now.Before(e.until) {
		r.fetches[target]++
		e = cachedSet{}
		r.zones.mu.Lock()
		switch q.Type {
		case dnsmessage.TypeTXT:
			e.txt, e.found = r.zones.txt[target]
		case dnsmessage.TypeSRV:
			e.srv, e.found = r.zones.srv[target]
		}
		r.zones.mu.Unlock()
		e.txt = append([]string(nil), e.txt...)
		keep := time.Hour
		if r.zoneTTL != nil && e.found {
			keep = r.zoneTTL(target, e.txt)
		}
		if !e.found && r.negTTL > 0 {
			keep = r.negTTL
		}
		e.until = now.Add(capped(keep))
		r.cache[key] = e
	}
	signed := true
	for zone := range r.unsigned {
		if target == zone || strings.HasSuffix(target, "."+zone) {
			signed = false
		}
	}
	h.AuthenticData = signed
	if !e.found && !r.compact {
		h.RCode = dnsmessage.RCodeNameError
	}
	left := ttl(e.until.Sub(now))
	return finish(h, func(b *dnsmessage.Builder) {
		rh := func(owner string, typ dnsmessage.Type, t uint32) dnsmessage.ResourceHeader {
			return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner + "."), Type: typ, Class: dnsmessage.ClassINET, TTL: t}
		}
		for _, l := range chain {
			b.CNAMEResource(rh(l.from, dnsmessage.TypeCNAME, ttl(capped(time.Hour))), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(l.to + ".")})
		}
		if !e.found {
			b.StartAuthorities()
			s := soa
			s.MinTTL = left
			b.SOAResource(rh("test", dnsmessage.TypeSOA, left), s)
			return
		}
		for _, v := range e.txt {
			b.TXTResource(rh(target, dnsmessage.TypeTXT, left), dnsmessage.TXTResource{TXT: []string{v}})
		}
		for _, s := range e.srv {
			b.SRVResource(rh(target, dnsmessage.TypeSRV, left), dnsmessage.SRVResource{Priority: s.Priority, Weight: s.Weight, Port: s.Port, Target: dnsmessage.MustNewName(s.Target)})
		}
	})
}

// setChain points name at target through a chain of links CNAMEs in the
// zone of name's domain.
func (r *recursiveDNS) setChain(name, target string, links int) {
	_, domain, _ := strings.Cut(name, ".")
	for i := 1; i < links; i++ {
		next := fmt.Sprintf("c%d.%s", i, domain)
		r.setCNAME(name, next)
		name = next
	}
	r.setCNAME(name, target)
}

// suspendedDomain makes a world where owner@a.test's claim of
// testHostedName is suspended, with the checks that may count going
// through a recursive resolver whose cache keeps answers up to cacheMax,
// and mallory@a.test claims the domain. The lookups a claimant causes go
// to the same resolver if shared, else to another one that keeps answers
// for a day. It reports false if the owner's claim was never suspended.
func suspendedDomain(t *testing.T, cacheMax time.Duration, shared bool) (w *world, p *providers, rd, rl *recursiveDNS, mallory *client.Client, stm dearpost.DomainStatus, suspended bool) {
	w, p = newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	a.jitter = func(d time.Duration) time.Duration { return d / 2 } // the same run every time
	rd, rl = newRecursiveDNS(t, p.dns, w.clk.Now, cacheMax), nil
	if rl = rd; !shared {
		rl = newRecursiveDNS(t, p.dns, w.clk.Now, 24*time.Hour)
	}
	a.cfg.DNS, a.cfg.LookupDNS = rd.resolver(t), rl.resolver(t)
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	if s, err := owner.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("first activation: %+v %v", s, err)
	}
	// The owner's TXT record goes; the SRV record stays.
	p.dns.mu.Lock()
	delete(p.dns.txt, st.TXTName)
	p.dns.mu.Unlock()
	for range 6 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
		if s, _ := owner.DomainStatus(ctx, testHostedName); s.State == dearpost.DomainSuspended {
			suspended = true
			break
		}
	}
	mallory, _ = w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ = mallory.AddDomain(ctx, testHostedName)
	return w, p, rd, rl, mallory, stm, suspended
}

// TestCompactDenialSuspends: a zone signed with compact denial of existence
// answers the counting resolver NODATA for a name that does not exist and
// the walk NXDOMAIN. Both find no records, so the answers are fresh, and an
// owner whose records are gone is suspended after 3 days as anyone else.
func TestCompactDenialSuspends(t *testing.T) {
	for _, compact := range []bool{false, true} {
		ctx := context.Background()
		w, p := newAttestedWorld(t, 0, "a.test")
		a := w.offices["a.test"]
		rd := newRecursiveDNS(t, p.dns, w.clk.Now, 0)
		rd.compact = compact
		a.cfg.DNS, a.cfg.LookupDNS = rd.resolver(t), newRecursiveDNS(t, p.dns, w.clk.Now, time.Hour).resolver(t)
		owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
		st, _ := owner.AddDomain(ctx, testHostedName)
		p.dns.set(st)
		if s, err := owner.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
			t.Fatalf("activation: %+v %v", s, err)
		}
		p.dns.clear(st) // every DearPost record is gone
		start, state := w.clk.Now(), ""
		for w.clk.Now().Sub(start) < 7*24*time.Hour && state != dearpost.DomainSuspended {
			w.clk.Advance(15 * time.Minute)
			a.CheckDueDomains(ctx)
			s, _ := owner.DomainStatus(ctx, testHostedName)
			state = s.State
		}
		took := w.clk.Now().Sub(start)
		if st := a.DomainCheckStats(); state != dearpost.DomainSuspended || took > domainSuspendAfter+24*time.Hour || st.Unfresh != 0 {
			t.Errorf("compact denial %v: %s after %v, %+v", compact, state, took, st)
		}
	}
}

// TestTakeoverThroughResolverCache: a claimant whose TXT record is in the
// zone only while the resolver's cache does not hold it, and taken down as
// soon as the resolver fetched it. A resolver that keeps answers at all
// answers with a TTL above 0, so nothing is suspended or passes through
// it; without a cache, the record must be in place nearly all the time,
// as for any takeover.
func TestTakeoverThroughResolverCache(t *testing.T) {
	ctx := context.Background()
	sizes := []time.Duration{0, 5 * time.Minute, 7 * 24 * time.Hour}
	if raceEnabled {
		sizes = sizes[:2]
	}
	for _, cacheMax := range sizes {
		w, p, rd, _, _, stm, suspended := suspendedDomain(t, cacheMax, true)
		if suspended != (cacheMax == 0) {
			t.Fatalf("cache of %v: owner suspended %v", cacheMax, suspended)
		}
		a := w.offices["a.test"]
		const step = 5 * time.Minute
		var live time.Duration
		start := w.clk.Now()
		passed := false
		for w.clk.Now().Sub(start) < takeoverSpan+2*24*time.Hour {
			on := !rd.cached(stm.TXTName, stm.TXTValue)
			p.dns.mu.Lock()
			if on {
				p.dns.txt[stm.TXTName] = []string{stm.TXTValue}
				live += step
			} else {
				delete(p.dns.txt, stm.TXTName)
			}
			p.dns.mu.Unlock()
			w.clk.Advance(step)
			a.CheckDueDomains(ctx)
			if hd, err := a.store.Domain(ctx, testHostedName, "mallory@a.test"); err == nil && hd.State == store.DomainActive {
				passed = true
				break
			}
		}
		share := live.Seconds() / w.clk.Now().Sub(start).Seconds()
		if passed && (cacheMax != 0 || share < 0.95) {
			t.Fatalf("cache of %v: the domain passed with the record in the zone %.0f%% of the time", cacheMax, 100*share)
		}
		// A resolver that keeps the root zone's SOA record fails its probe.
		if st := a.DomainCheckStats(); cacheMax != 0 && (st.Unproven == 0 || st.Cached != 0) {
			t.Fatalf("cache of %v: checks put off %+v", cacheMax, st)
		}
	}
}

// TestTakeoverCnamePriming: the claimant owns another domain, holds it
// here and then points its _dearpost-owner name at the victim's through a
// chain of CNAMEs, longer than a resolver's chain is followed. Each check
// of that claim, which she may ask for at any time, makes a resolver fetch
// the victim's TXT record set at a moment she picks, as does each of the
// office's own checks of it, which her name server sees: she has her
// record in the victim's zone for one minute around each, whenever the
// resolver she primes no longer holds it. The checks she asks for go to
// the lookup resolver; the office's own go to the counting resolver,
// which keeps nothing. So the domain does not pass.
func TestTakeoverCnamePriming(t *testing.T) {
	cases := []struct {
		links  int
		shared bool
	}{{9, true}, {1, false}}
	if raceEnabled {
		cases = cases[:1]
	}
	for _, c := range cases {
		links, shared := c.links, c.shared
		{
			ctx := context.Background()
			w, p, rd, rl, mallory, stm, suspended := suspendedDomain(t, 0, shared)
			if !suspended {
				t.Fatal("owner not suspended")
			}
			a := w.offices["a.test"]
			evil, err := mallory.AddDomain(ctx, "evil.example")
			if err != nil {
				t.Fatal(err)
			}
			p.dns.set(evil)
			if s, err := mallory.VerifyDomain(ctx, "evil.example"); err != nil || s.State != dearpost.DomainActive {
				t.Fatalf("her own domain: %+v %v", s, err)
			}
			// The chain is in her zone, which both resolvers see; the lookup
			// resolver's copy of her TXT record runs out within an hour.
			rd.setChain(dearpost.DomainOwnerName("evil.example"), stm.TXTName, links)
			rl.setChain(dearpost.DomainOwnerName("evil.example"), stm.TXTName, links)
			w.clk.Advance(time.Hour + time.Minute)
			a.CheckDueDomains(ctx)
			primes := 0
			start := w.clk.Now()
			for w.clk.Now().Sub(start) < takeoverSpan+2*24*time.Hour {
				if !rl.cached(stm.TXTName, stm.TXTValue) {
					p.dns.mu.Lock()
					p.dns.txt[stm.TXTName] = []string{stm.TXTValue}
					p.dns.mu.Unlock()
					s, err := mallory.VerifyDomain(ctx, "evil.example")
					if errCode(err) == dearpost.ErrCodeNoSuchDomain || err == nil && s.Problem == "the claim expired; add the domain again" {
						mallory.AddDomain(ctx, "evil.example")
						s, err = mallory.VerifyDomain(ctx, "evil.example")
					}
					if err != nil || s.Problem != problemCNAME {
						t.Fatalf("chain of %d, shared %v, after %v and %d primes: claim through a CNAME: %s %q %v", links, shared, w.clk.Now().Sub(start), primes, s.State, s.Problem, err)
					}
					primes++
					w.clk.Advance(time.Minute)
					p.dns.mu.Lock()
					delete(p.dns.txt, stm.TXTName)
					p.dns.mu.Unlock()
				}
				w.clk.Advance(2 * time.Minute)
				a.CheckDueDomains(ctx)
				if hd, err := a.store.Domain(ctx, testHostedName, "mallory@a.test"); err == nil && hd.State == store.DomainActive {
					t.Fatalf("chain of %d, shared %v: the domain passed after %d primes", links, shared, primes)
				}
			}
			if primes < 100 {
				t.Fatalf("only %d primes", primes)
			}
		}
	}
}

// TestCnamePrimingKeepsOwner: the owner's records stay in the zone, but for
// instants. Whenever the resolver she primes no longer holds her version,
// the claimant replaces the TXT record set with her own, with a TTL of a
// day, primes that resolver through her own domain's chain of CNAMEs, and
// puts the owner's records back at once. Whatever the counting resolver
// keeps and whichever resolver she primes, the owner is never suspended
// and keeps the domain: a resolver with a cache counts for nothing, and
// one without a cache answers what is in the zone at the office's check.
func TestCnamePrimingKeepsOwner(t *testing.T) {
	cases := []struct {
		cacheMax time.Duration
		shared   bool
		links    int
	}{
		{0, true, 9}, {0, false, 9}, {5 * time.Minute, true, 9},
	}
	if raceEnabled {
		cases = cases[:1]
	}
	for _, c := range cases {
		w, p := newAttestedWorld(t, 0, "a.test")
		ctx := context.Background()
		a := w.offices["a.test"]
		a.jitter = func(d time.Duration) time.Duration { return d / 2 }
		rd := newRecursiveDNS(t, p.dns, w.clk.Now, c.cacheMax)
		rl := rd
		if !c.shared {
			rl = newRecursiveDNS(t, p.dns, w.clk.Now, 24*time.Hour)
		}
		a.cfg.DNS, a.cfg.LookupDNS = rd.resolver(t), rl.resolver(t)
		owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
		st, _ := owner.AddDomain(ctx, testHostedName)
		zoneTTL := func(_ string, vals []string) time.Duration {
			for _, v := range vals {
				if v == st.TXTValue {
					return 5 * time.Minute
				}
			}
			return 24 * time.Hour
		}
		rd.zoneTTL, rl.zoneTTL = zoneTTL, zoneTTL
		p.dns.set(st)
		owner.VerifyDomain(ctx, testHostedName)
		g, _ := owner.GrantAddress(ctx, "carol@example.org")
		if _, err := w.register("carol@example.org", p.ios(w.clk, "carol-apple"), g.Grant); err != nil {
			t.Fatal(err)
		}
		mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
		stm, _ := mallory.AddDomain(ctx, testHostedName)
		mallory.AddDomain(ctx, "evil.example")
		rl.setChain(dearpost.DomainOwnerName("evil.example"), st.TXTName, c.links)
		rd.setChain(dearpost.DomainOwnerName("evil.example"), st.TXTName, c.links)
		writes := 0
		start := w.clk.Now()
		for w.clk.Now().Sub(start) < 6*24*time.Hour {
			w.clk.Advance(10 * time.Minute)
			if !rl.cached(st.TXTName, stm.TXTValue) {
				p.dns.mu.Lock()
				p.dns.txt[st.TXTName] = []string{stm.TXTValue}
				p.dns.mu.Unlock()
				if s, err := mallory.VerifyDomain(ctx, "evil.example"); errCode(err) == dearpost.ErrCodeNoSuchDomain || err == nil && s.Problem == "the claim expired; add the domain again" {
					mallory.AddDomain(ctx, "evil.example")
					mallory.VerifyDomain(ctx, "evil.example")
				}
				writes++
				p.dns.mu.Lock()
				p.dns.txt[st.TXTName] = []string{"v=spf1 -all", st.TXTValue}
				p.dns.mu.Unlock()
			}
			a.CheckDueDomains(ctx)
			if _, err := a.store.Domain(ctx, testHostedName, "mallory@a.test"); errors.Is(err, store.ErrNotFound) {
				stm, _ = mallory.AddDomain(ctx, testHostedName)
			}
			if hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); hd.State != store.DomainActive {
				t.Fatalf("%+v: owner %s after %d writes", c, hd.State, writes)
			}
		}
		if _, err := owner.Lookup(ctx, "carol@example.org"); err != nil {
			t.Fatalf("%+v: carol: %v", c, err)
		}
	}
}

// griefer has a claim of its own domain whose _dearpost-owner name is a
// CNAME to another name, and asks for a check of it every 4 minutes (15
// an hour; the limit is 30), so that resolvers fetch that name whenever
// it likes.
type griefer struct {
	c      *client.Client
	domain string
	last   time.Time
}

func (g *griefer) tick(ctx context.Context, now time.Time) {
	if !g.last.IsZero() && now.Sub(g.last) < 4*time.Minute {
		return
	}
	g.last = now
	s, err := g.c.VerifyDomain(ctx, g.domain)
	if errCode(err) == dearpost.ErrCodeNoSuchDomain || err == nil && s.Problem == "the claim expired; add the domain again" {
		g.c.AddDomain(ctx, g.domain)
		g.c.VerifyDomain(ctx, g.domain)
	}
}

// TestPrimingBlocksNothing: lookups someone else causes for a name do not
// change how the office's checks of it count, so they can neither keep a
// signed domain from passing to an owner whose records are in place all
// the time, nor keep an owner whose records left her signed zone from
// being suspended.
func TestPrimingBlocksNothing(t *testing.T) {
	sharing := []bool{false, true}
	if raceEnabled {
		sharing = sharing[:1]
	}
	for _, shared := range sharing {
		ctx := context.Background()
		w, p, rd, rl, _, stm, suspended := suspendedDomain(t, 0, shared)
		if !suspended {
			t.Fatal("owner not suspended")
		}
		a := w.offices["a.test"]
		p.dns.set(stm) // the new owner's records, in place throughout
		gc, _ := w.register("grief@a.test", p.ios(w.clk, "grief-apple"), nil)
		gc.AddDomain(ctx, "grief.example")
		rd.setCNAME(dearpost.DomainOwnerName("grief.example"), stm.TXTName)
		rl.setCNAME(dearpost.DomainOwnerName("grief.example"), stm.TXTName)
		g := &griefer{c: gc, domain: "grief.example"}
		start := w.clk.Now()
		var passed time.Duration
		for passed == 0 && w.clk.Now().Sub(start) < 5*24*time.Hour {
			g.tick(ctx, w.clk.Now())
			w.clk.Advance(4 * time.Minute)
			a.CheckDueDomains(ctx)
			if hd, err := a.store.Domain(ctx, testHostedName, "mallory@a.test"); err == nil && hd.State == store.DomainActive {
				passed = w.clk.Now().Sub(start)
			}
		}
		if passed == 0 || passed < takeoverSpan || passed > takeoverSpan+2*takeoverSlot {
			t.Fatalf("shared %v: a takeover under priming every 4 minutes took %v", shared, passed)
		}
	}

	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	a.jitter = func(d time.Duration) time.Duration { return d / 2 }
	rd := newRecursiveDNS(t, p.dns, w.clk.Now, 0)
	a.cfg.DNS, a.cfg.LookupDNS = rd.resolver(t), rd.resolver(t)
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	if s, err := owner.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("first activation: %+v %v", s, err)
	}
	p.dns.mu.Lock()
	delete(p.dns.txt, st.TXTName)
	p.dns.mu.Unlock()
	owner.AddDomain(ctx, "keep.example")
	rd.setCNAME(dearpost.DomainOwnerName("keep.example"), st.TXTName)
	g := &griefer{c: owner, domain: "keep.example"}
	start := w.clk.Now()
	var suspendedAfter time.Duration
	for suspendedAfter == 0 && w.clk.Now().Sub(start) < 6*24*time.Hour {
		g.tick(ctx, w.clk.Now())
		w.clk.Advance(4 * time.Minute)
		a.CheckDueDomains(ctx)
		if hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); hd.State == store.DomainSuspended {
			suspendedAfter = w.clk.Now().Sub(start)
		}
	}
	if suspendedAfter == 0 || suspendedAfter > domainSuspendAfter+domainRecheckActive*5/4+2*time.Hour {
		t.Fatalf("an owner priming her own name was suspended after %v", suspendedAfter)
	}
}

// TestWaitingClaimSeesSuspensionAtOnce: a claim made while the domain is
// served shows that it is in use. When the owner is suspended, it shows
// at once that it waits for the takeover, in the same change, and it is
// checked next at a random time: no later change of what it shows tells
// the claimant when a check ran, until the domain passes.
func TestWaitingClaimSeesSuspensionAtOnce(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	if stm.Problem != problemInUse {
		t.Fatalf("claim made while served: %+v", stm)
	}
	p.dns.mu.Lock()
	p.dns.txt[st.TXTName] = []string{stm.TXTValue} // the domain changed hands
	p.dns.mu.Unlock()
	prev, changes := stm.Problem, 0
	var suspendedAt time.Time
	for range 10 * 24 * 60 / 10 {
		w.clk.Advance(10 * time.Minute)
		a.CheckDueDomains(ctx)
		s, err := mallory.DomainStatus(ctx, testHostedName)
		if err != nil {
			t.Fatal(err)
		}
		if s.State == dearpost.DomainActive {
			break
		}
		if ho, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); ho.State == store.DomainSuspended && suspendedAt.IsZero() {
			suspendedAt = w.clk.Now()
			hd, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
			if s.Problem != problemTakeoverWait || hd.StreakChecks != 0 || hd.NextCheck <= w.clk.Now().Unix() ||
				hd.NextCheck > w.clk.Now().Add(takeoverSlot-takeoverSlotMargin).Unix() {
				t.Fatalf("at the suspension: %q, %+v", s.Problem, hd)
			}
			// Its takeover slots start at a random time picked now.
			if hd.SlotAnchor > w.clk.Now().Unix() || hd.SlotAnchor <= w.clk.Now().Add(-takeoverSlot).Unix() {
				t.Fatalf("at the suspension: slots from %v", time.Unix(hd.SlotAnchor, 0).Sub(w.clk.Now()))
			}
		}
		if s.Problem != prev {
			changes++
			if !suspendedAt.Equal(w.clk.Now()) {
				t.Fatalf("the problem changed from %q to %q at %v, not at the suspension (%v)", prev, s.Problem, w.clk.Now(), suspendedAt)
			}
		}
		prev = s.Problem
	}
	if s, _ := mallory.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainActive || changes != 1 {
		t.Fatalf("the domain did not pass, or the problem changed %d times: %+v", changes, s)
	}
}

// TestOfficeSideFailureChangesNothing: while the counting resolver is not
// shown to validate and keep nothing, the checks that may count change
// nothing: a claim in a run of checks toward a takeover keeps its run and
// shows the same problem, and the check is made again within its slot.
// The checks put off are counted and logged. The domain then passes on
// time.
func TestOfficeSideFailureChangesNothing(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	a.jitter = func(d time.Duration) time.Duration { return d / 2 }
	var logs syncBuffer
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	p.dns.clear(st)
	for range 6 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainSuspended {
		t.Fatalf("not suspended: %+v", s)
	}
	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	p.dns.set(stm)
	for range 30 * 4 { // 30 hours
		w.clk.Advance(15 * time.Minute)
		a.CheckDueDomains(ctx)
	}
	before, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
	if before.StreakChecks == 0 {
		t.Fatalf("no run after 30 hours: %+v", before)
	}
	// The probe fails for the next check, and for a few minutes after it.
	w.clk.advanceTo(time.Unix(before.NextCheck, 0))
	p.dns.setValidates(false)
	a.CheckDueDomains(ctx)
	hd, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
	s, _ := mallory.DomainStatus(ctx, testHostedName)
	anchor := time.Unix(before.SlotAnchor, 0)
	slotEnd := anchor.Add(time.Duration(slotIndex(anchor, time.Unix(before.StreakFirst, 0))+before.StreakChecks+1) * takeoverSlot)
	if hd.StreakChecks != before.StreakChecks || hd.StreakFirst != before.StreakFirst || s.Problem != before.Problem ||
		hd.NextCheck <= before.NextCheck || hd.NextCheck >= slotEnd.Unix() {
		t.Fatalf("after an office-side failure: %q %+v", s.Problem, hd)
	}
	if st := a.DomainCheckStats(); st.Unproven == 0 || !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "checks put off") {
		t.Fatalf("not counted or logged: %+v %q", st, logs.String())
	}
	if strings.Contains(logs.String(), testHostedName) {
		t.Fatal("the log names the domain")
	}
	p.dns.setValidates(true)
	for {
		w.clk.Advance(5 * time.Minute)
		a.CheckDueDomains(ctx)
		if s, _ := mallory.DomainStatus(ctx, testHostedName); s.State == dearpost.DomainActive {
			break
		}
		if w.clk.Now().Sub(time.Unix(before.StreakFirst, 0)) > takeoverSpan+takeoverSlot {
			t.Fatal("the run was not kept: the domain did not pass on time")
		}
	}
}

// TestWalkFailureCountedApart: when the zone's own servers do not answer
// the walk, a check is put off as when they serve something else, but it is
// counted apart (WalkFailed) and logged as an error, without the domain:
// for many zones at once it means that the office cannot reach name
// servers over TCP. The domain stays served, and its checks back off.
func TestWalkFailureCountedApart(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	var logs syncBuffer
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	rd := newRecursiveDNS(t, p.dns, w.clk.Now, 0)
	a.cfg.DNS = rd.resolver(t)
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	if s, err := owner.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("first activation: %+v %v", s, err)
	}
	rd.mu.Lock()
	rd.silent = testHostedName
	rd.mu.Unlock()
	p.dns.clear(st) // what the resolver answers would suspend the owner, if it counted
	for range 7 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainActive {
		t.Fatalf("suspended on answers the zone's servers never confirmed: %+v", s)
	}
	// The checks back off: 15 minutes, doubling, up to a day, so 12 or so
	// in 7 days, where there would be one in each of the 168 rounds.
	stats := a.DomainCheckStats()
	if stats.WalkFailed == 0 || stats.WalkFailed > 20 || stats.Unfresh != 0 || stats.Unproven != 0 {
		t.Fatalf("stats: %+v", stats)
	}
	l := logs.String()
	if !strings.Contains(l, "level=ERROR msg=\"hosted domain checks put off: the walk to the zones' name servers failed") ||
		strings.Contains(l, "answers not shown fresh") || strings.Contains(l, testHostedName) {
		t.Fatalf("logged: %q", l)
	}
}

// advanceTo moves the clock forward to t, if t is ahead.
func (c *clock) advanceTo(t time.Time) {
	if d := t.Sub(c.Now()); d > 0 {
		c.Advance(d)
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestVerifyBringsDomainBack: an owner whose records are back asks for a
// check and has her domain served again at once; the office's own check
// follows within minutes and decides. If the answer she got was stale (her
// records are not really back), the domain is suspended again then. While
// anyone else claims the domain, her check brings nothing back and drops
// no claim: it brings the office's own check forward, which decides.
func TestVerifyBringsDomainBack(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*world, *providers, *fakeDNS, *client.Client, dearpost.DomainStatus) {
		w, p := newAttestedWorld(t, 0, "a.test")
		a := w.offices["a.test"]
		lookup := newFakeDNS()
		a.cfg.LookupDNS = lookup
		owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
		st, _ := owner.AddDomain(ctx, testHostedName)
		p.dns.set(st)
		lookup.set(st)
		if s, err := owner.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
			t.Fatalf("first activation: %+v %v", s, err)
		}
		p.dns.clear(st)
		lookup.clear(st)
		for range 6 * 24 {
			w.clk.Advance(time.Hour)
			a.CheckDueDomains(ctx)
		}
		if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainSuspended {
			t.Fatalf("not suspended: %+v", s)
		}
		return w, p, lookup, owner, st
	}
	confirm := func(w *world) { // past the latest the office's check falls
		for range 25 {
			w.clk.Advance(time.Minute)
			w.offices["a.test"].CheckDueDomains(ctx)
		}
	}
	t.Run("back", func(t *testing.T) {
		w, p, lookup, owner, st := setup(t)
		a := w.offices["a.test"]
		p.dns.set(st)
		lookup.set(st)
		s, err := owner.VerifyDomain(ctx, testHostedName)
		if err != nil || s.State != dearpost.DomainActive || !a.isHosted(testHostedName) {
			t.Fatalf("verify with the records back: %+v %v", s, err)
		}
		confirm(w)
		if hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); hd.State != store.DomainActive || hd.Failures != 0 || hd.LastVerified < w.clk.Now().Add(-25*time.Minute).Unix() {
			t.Fatalf("not confirmed by the office's check: %+v", hd)
		}
	})
	t.Run("stale", func(t *testing.T) {
		w, _, lookup, owner, st := setup(t)
		a := w.offices["a.test"]
		lookup.set(st) // only the lookup resolver has them, from its cache
		if s, err := owner.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
			t.Fatalf("verify: %+v %v", s, err)
		}
		confirm(w)
		if hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); hd.State != store.DomainSuspended || a.isHosted(testHostedName) {
			t.Fatalf("a stale answer kept the domain: %+v", hd)
		}
	})
	t.Run("claimed", func(t *testing.T) {
		w, p, lookup, owner, st := setup(t)
		a := w.offices["a.test"]
		mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
		stm, _ := mallory.AddDomain(ctx, testHostedName)
		// A claim that has not started a run, and the owner's records only
		// in the lookup resolver's cache: an answer that counts for nothing
		// neither brings the domain back nor drops the claim.
		lookup.set(st)
		s, err := owner.VerifyDomain(ctx, testHostedName)
		if err != nil || s.State != dearpost.DomainSuspended || s.Problem != problemRestoreWait || a.isHosted(testHostedName) {
			t.Fatalf("verify while someone else claims the domain: %+v %v", s, err)
		}
		hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test")
		if next := time.Unix(hd.NextCheck, 0).Sub(w.clk.Now()); next > 25*time.Minute {
			t.Fatalf("the owner's own check is not brought forward: next in %v", next)
		}
		// The store checks again, in the transaction that would bring the
		// domain back, for a claim made after the check read it.
		hd.State = store.DomainActive
		if _, err := a.store.SaveDomain(ctx, hd, store.DomainSave{Rule: takeoverRule, FastRestore: true}, w.clk.Now()); !errors.Is(err, store.ErrTakeoverWait) {
			t.Fatalf("brought back while someone else claims the domain: %v", err)
		}
		confirm(w)
		if _, err := a.store.Domain(ctx, testHostedName, "mallory@a.test"); err != nil {
			t.Fatalf("the claim went on an answer that counts for nothing: %v", err)
		}
		// Now her records are really back, next to the other claimant's.
		p.dns.set(stm)
		p.dns.set(st)
		if s, _ := owner.VerifyDomain(ctx, testHostedName); s.Problem != problemRestoreWait {
			t.Fatalf("verify: %+v", s)
		}
		confirm(w)
		if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainActive || !a.isHosted(testHostedName) {
			t.Fatalf("the office's own check did not bring the domain back: %+v", s)
		}
		if _, err := a.store.Domain(ctx, testHostedName, "mallory@a.test"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("the other claim stays after the office's own check brought the domain back: %v", err)
		}
	})
	t.Run("no counting resolver", func(t *testing.T) {
		// The operator took the counting resolver away: no answer is shown
		// fresh any more, and the domain can pass to nobody. The office's
		// own check brings it back all the same, also while someone else
		// claims it: otherwise anyone with an address here could keep it
		// suspended for good by claiming it.
		w, p, lookup, owner, st := setup(t)
		a := w.offices["a.test"]
		a.cfg.DNS = nil
		mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
		if _, err := mallory.AddDomain(ctx, testHostedName); err != nil {
			t.Fatal(err)
		}
		lookup.set(st)
		for range 8 {
			w.clk.Advance(time.Hour)
			a.CheckDueDomains(ctx)
		}
		if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainActive || !a.isHosted(testHostedName) {
			t.Fatalf("the owner's records are back: %+v", s)
		}
	})
}

// TestClaimantLookupsNeverCount: the lookups a claimant can cause go to the
// lookup resolver, and the checks that may count to the counting resolver
// alone; a check a claimant asks for while another owner holds the domain
// makes no lookup at all.
func TestClaimantLookupsNeverCount(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	counting, lookup := p.dns, newFakeDNS()
	a.cfg.LookupDNS = lookup
	n := func(d *fakeDNS) int {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.lookups[dearpost.DomainOwnerName(testHostedName)]
	}
	step := func(what string, wantCounting, wantLookup bool, f func()) {
		t.Helper()
		c0, l0 := n(counting), n(lookup)
		f()
		if (n(counting) > c0) != wantCounting || (n(lookup) > l0) != wantLookup {
			t.Fatalf("%s: counting resolver %d lookups, lookup resolver %d", what, n(counting)-c0, n(lookup)-l0)
		}
	}
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	counting.set(st)
	lookup.set(st)
	step("a check asked for on a domain nobody holds", false, true, func() { owner.VerifyDomain(ctx, testHostedName) })
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainActive {
		t.Fatalf("first activation: %+v", s)
	}
	hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test")
	step("a scheduled check of a held domain", true, false, func() {
		w.clk.advanceTo(time.Unix(hd.NextCheck, 0))
		a.CheckDueDomains(ctx)
	})
	step("a check its owner asks for", false, true, func() { owner.VerifyDomain(ctx, testHostedName) })
	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	step("a check asked for while another owner holds the domain", false, false, func() { mallory.VerifyDomain(ctx, testHostedName) })
	hm, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
	step("a scheduled check of a claim on a served domain", false, true, func() {
		w.clk.advanceTo(time.Unix(hm.NextCheck, 0))
		a.CheckDueDomains(ctx)
	})
	counting.clear(st)
	lookup.clear(st)
	counting.set(stm)
	lookup.set(stm)
	for range 5 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainSuspended {
		t.Fatalf("owner not suspended: %+v", s)
	}
	hm, _ = a.store.Domain(ctx, testHostedName, "mallory@a.test")
	step("a scheduled check of a claim waiting for a suspended domain", true, false, func() {
		w.clk.advanceTo(time.Unix(hm.NextCheck, 0))
		a.CheckDueDomains(ctx)
	})
	step("a check asked for while the domain is suspended for another owner", false, false, func() { mallory.VerifyDomain(ctx, testHostedName) })
}

// TestOwnerKeepsDomainAfterOneWrite: the claimant's TXT record replaces
// the owner's once, for an hour around the owner's daily check, with a TTL
// of a week; then the owner's record is back. A resolver that kept her
// record for a week used to fail the owner's checks for three days and
// pass hers for three more. Now the owner is never suspended: without a
// cache, one failed check is followed by passing ones; through a cache,
// nothing counts.
func TestOwnerKeepsDomainAfterOneWrite(t *testing.T) {
	sizes := []time.Duration{0, 7 * 24 * time.Hour}
	if raceEnabled {
		sizes = sizes[:1]
	}
	for _, cacheMax := range sizes {
		w, p := newAttestedWorld(t, 0, "a.test")
		ctx := context.Background()
		a := w.offices["a.test"]
		rd := newRecursiveDNS(t, p.dns, w.clk.Now, cacheMax)
		a.cfg.DNS = rd.resolver(t)
		owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
		st, _ := owner.AddDomain(ctx, testHostedName)
		rd.zoneTTL = func(_ string, vals []string) time.Duration {
			for _, v := range vals {
				if v == st.TXTValue {
					return time.Hour
				}
			}
			return 7 * 24 * time.Hour
		}
		p.dns.set(st)
		owner.VerifyDomain(ctx, testHostedName)
		mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
		stm, _ := mallory.AddDomain(ctx, testHostedName)
		set := func(vals ...string) {
			p.dns.mu.Lock()
			defer p.dns.mu.Unlock()
			p.dns.txt[st.TXTName] = vals
		}
		hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test")
		for w.clk.Now().Unix() < hd.NextCheck-1800 {
			w.clk.Advance(5 * time.Minute)
			a.CheckDueDomains(ctx)
		}
		set(stm.TXTValue)
		for range 12 {
			w.clk.Advance(5 * time.Minute)
			a.CheckDueDomains(ctx)
		}
		set(st.TXTValue)
		start := w.clk.Now()
		for w.clk.Now().Sub(start) < 14*24*time.Hour {
			w.clk.Advance(15 * time.Minute)
			a.CheckDueDomains(ctx)
			if hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test"); hd.State != store.DomainActive {
				t.Fatalf("cache of %v: owner %s after %v", cacheMax, hd.State, w.clk.Now().Sub(start))
			}
			if hd, err := a.store.Domain(ctx, testHostedName, "mallory@a.test"); err == nil && hd.State == store.DomainActive {
				t.Fatalf("cache of %v: the domain passed", cacheMax)
			}
		}
	}
}

// TestUnsignedZoneNeverChangesOwner: answers from a zone that is not
// signed may be forged on the way to the resolver. They neither suspend
// the owner nor pass the domain to anyone; a domain nobody holds is still
// activated from them.
func TestUnsignedZoneNeverChangesOwner(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	rd := newRecursiveDNS(t, p.dns, w.clk.Now, 0)
	rd.unsigned[testHostedName] = true
	a.cfg.DNS = rd.resolver(t)
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	if s, err := owner.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("first activation from an unsigned zone: %+v %v", s, err)
	}
	p.dns.clear(st)
	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	p.dns.set(stm)
	for range 10 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
		if _, err := mallory.DomainStatus(ctx, testHostedName); errCode(err) == dearpost.ErrCodeNoSuchDomain {
			stm, _ = mallory.AddDomain(ctx, testHostedName)
		}
	}
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainActive {
		t.Fatalf("owner of an unsigned zone: %+v", s)
	}
}

// TestStaleAnswersCountForNothing: answers with a TTL above 0 may come
// from a cache filled long ago. A validating resolver's answers that say
// the owner's records are gone suspend no one while they are stale, and
// do once they are fresh; the checks put off are counted.
func TestStaleAnswersCountForNothing(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	p.dns.clear(st)
	p.dns.setZones(false, true)
	for range 5 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainActive {
		t.Fatalf("suspended by stale answers: %+v", s)
	}
	if st := a.DomainCheckStats(); st.Cached < 5*24*3/4 || st.Unproven != 0 {
		t.Fatalf("checks put off: %+v", st)
	}
	p.dns.setZones(false, false)
	for range 4 * 24 {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
	}
	if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainSuspended {
		t.Fatalf("not suspended by fresh answers: %+v", s)
	}
}

// TestHiddenCacheNeutral: the counting resolver keeps nothing itself but
// forwards to a resolver with a cache, and answers from that cache with a
// TTL of 0, as the setup bind-forward of TestRealResolvers does. An answer
// the zone no longer serves is not shown fresh: it neither moves a
// claimant toward a takeover nor fails an owner, and it is counted. What
// the zone still serves is shown fresh, so an honest takeover completes
// and an honest owner keeps the domain.
func TestHiddenCacheNeutral(t *testing.T) {
	ctx := context.Background()
	const keep = 7 * 24 * time.Hour
	t.Run("stale claimant", func(t *testing.T) {
		w, p, rd, _, _, stm, suspended := suspendedDomain(t, 0, false)
		if !suspended {
			t.Fatal("the owner was not suspended")
		}
		a := w.offices["a.test"]
		var logs syncBuffer
		a.log = slog.New(slog.NewTextHandler(&logs, nil))
		rd.setHidden(keep)
		// Her record is in the zone for a minute, and a lookup someone
		// causes leaves it in the cache; then it is gone from the zone.
		p.dns.set(stm)
		if _, err := rd.resolver(t).LookupTXT(ctx, stm.TXTName); err != nil {
			t.Fatal(err)
		}
		p.dns.mu.Lock()
		delete(p.dns.txt, stm.TXTName)
		p.dns.mu.Unlock()
		for range (takeoverSpan + 24*time.Hour) / (10 * time.Minute) {
			w.clk.Advance(10 * time.Minute)
			a.CheckDueDomains(ctx)
		}
		hd, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
		ho, _ := a.store.Domain(ctx, testHostedName, "holder@a.test")
		if hd.State != store.DomainPending || hd.StreakChecks != 0 || hd.Problem != problemTakeoverWait || ho.State != store.DomainSuspended {
			t.Fatalf("a record the zone no longer serves counted: claimant %+v, owner %s", hd, ho.State)
		}
		if !rd.cached(stm.TXTName, stm.TXTValue) {
			t.Fatal("the cache no longer holds her record: the test shows nothing")
		}
		if st := a.DomainCheckStats(); st.Unfresh == 0 || st.Cached != 0 {
			t.Fatalf("not counted as not shown fresh: %+v", st)
		}
		if l := logs.String(); !strings.Contains(l, "level=WARN") || !strings.Contains(l, "not shown fresh") || strings.Contains(l, "from its cache") || strings.Contains(l, testHostedName) {
			t.Fatalf("logged: %q", l)
		}
	})
	t.Run("honest takeover", func(t *testing.T) {
		w, p, rd, _, mallory, stm, suspended := suspendedDomain(t, 0, false)
		if !suspended {
			t.Fatal("the owner was not suspended")
		}
		a := w.offices["a.test"]
		rd.setHidden(keep)
		p.dns.set(stm)
		start := w.clk.Now()
		for {
			w.clk.Advance(10 * time.Minute)
			a.CheckDueDomains(ctx)
			if s, _ := mallory.DomainStatus(ctx, testHostedName); s.State == dearpost.DomainActive {
				break
			}
			if w.clk.Now().Sub(start) > takeoverSpan+2*takeoverSlot {
				t.Fatalf("an honest takeover through a cache that holds the live records did not complete: %+v", a.DomainCheckStats())
			}
		}
	})
	t.Run("honest owner", func(t *testing.T) {
		w, p := newAttestedWorld(t, 0, "a.test")
		a := w.offices["a.test"]
		rd, rl := newRecursiveDNS(t, p.dns, w.clk.Now, 0), newRecursiveDNS(t, p.dns, w.clk.Now, 0)
		rd.setHidden(keep)
		a.cfg.DNS, a.cfg.LookupDNS = rd.resolver(t), rl.resolver(t)
		owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
		st, _ := owner.AddDomain(ctx, testHostedName)
		p.dns.set(st)
		if s, err := owner.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
			t.Fatalf("first activation: %+v %v", s, err)
		}
		// The record is gone for a minute, and a lookup someone causes
		// leaves its absence in the cache; then it is back.
		p.dns.mu.Lock()
		saved := p.dns.txt[st.TXTName]
		delete(p.dns.txt, st.TXTName)
		p.dns.mu.Unlock()
		if _, err := rd.resolver(t).LookupTXT(ctx, st.TXTName); err == nil {
			t.Fatal("the absence was not looked up")
		}
		p.dns.mu.Lock()
		p.dns.txt[st.TXTName] = saved
		p.dns.mu.Unlock()
		for range 6 * 24 {
			w.clk.Advance(time.Hour)
			a.CheckDueDomains(ctx)
		}
		if s, _ := owner.DomainStatus(ctx, testHostedName); s.State != dearpost.DomainActive {
			t.Fatalf("an absence the zone no longer serves suspended the owner: %+v", s)
		}
		if st := a.DomainCheckStats(); st.Unfresh == 0 {
			t.Fatalf("not counted as not shown fresh: %+v", st)
		}
	})
}

// TestDeadCountingResolverKeepsRun: the counting resolver stops answering
// (a restart, a crash) after a good probe. The checks that fail because of
// it are the office's problem: the claimant's run goes on, the check is
// made again within its slot, and it is counted. A lookup that fails while
// the resolver answers is the zone's problem and starts the run again.
func TestDeadCountingResolverKeepsRun(t *testing.T) {
	ctx := context.Background()
	w, p, rd, _, _, stm, suspended := suspendedDomain(t, 0, false)
	if !suspended {
		t.Fatal("the owner was not suspended")
	}
	a := w.offices["a.test"]
	var logs syncBuffer
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	p.dns.set(stm)
	var before store.HostedDomain
	for range 24 * 12 {
		w.clk.Advance(5 * time.Minute)
		a.CheckDueDomains(ctx)
		if before, _ = a.store.Domain(ctx, testHostedName, "mallory@a.test"); before.StreakChecks >= 2 {
			break
		}
	}
	if before.StreakChecks < 2 {
		t.Fatalf("no run: %+v", before)
	}
	w.clk.advanceTo(time.Unix(before.NextCheck, 0))
	rd.conn.Close()
	a.CheckDueDomains(ctx)
	after, _ := a.store.Domain(ctx, testHostedName, "mallory@a.test")
	anchor := time.Unix(before.SlotAnchor, 0)
	slotEnd := anchor.Add(time.Duration(slotIndex(anchor, time.Unix(before.StreakFirst, 0))+before.StreakChecks+1) * takeoverSlot)
	if after.StreakChecks != before.StreakChecks || after.StreakFirst != before.StreakFirst || after.Problem != before.Problem ||
		after.NextCheck <= w.clk.Now().Unix() || after.NextCheck >= slotEnd.Unix() {
		t.Fatalf("a dead counting resolver changed the run: before %+v, after %+v", before, after)
	}
	if st := a.DomainCheckStats(); st.Unreachable == 0 {
		t.Fatalf("not counted: %+v", st)
	}
	if l := logs.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "does not answer") || strings.Contains(l, testHostedName) {
		t.Fatalf("logged: %q", l)
	}
}

// TestCheckDNSUnreachable: a counted lookup that failed for now changes
// nothing if the counting resolver does not answer at all, and is the
// zone's failure if it does.
func TestCheckDNSUnreachable(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	hd := store.HostedDomain{Domain: testHostedName, Owner: "holder@a.test", State: store.DomainActive}
	p.dns.setFail(true)
	if res := a.checkDNS(context.Background(), hd, true, true); !res.transient || res.officeSide {
		t.Fatalf("a failing zone behind a live resolver: %+v", res)
	}
	p.dns.mu.Lock()
	p.dns.dead = true
	p.dns.mu.Unlock()
	if res := a.checkDNS(context.Background(), hd, true, true); res.transient || !res.officeSide || a.DomainCheckStats().Unreachable != 1 {
		t.Fatalf("a dead resolver: %+v %+v", res, a.DomainCheckStats())
	}
	// The lookups that never count do not ask.
	if res := a.checkDNS(context.Background(), hd, false, true); !res.transient || a.DomainCheckStats().Unreachable != 1 {
		t.Fatalf("a lookup that does not count: %+v", res)
	}
}

// TestSlotAnchorPicked: a claim gets its own random takeover slots when it
// starts waiting for a suspended domain, made then or waiting already.
func TestSlotAnchorPicked(t *testing.T) {
	ctx := context.Background()
	w, p, _, _, _, _, suspended := suspendedDomain(t, 0, false)
	if !suspended {
		t.Fatal("the owner was not suspended")
	}
	a := w.offices["a.test"]
	a.jitter = randomWithin
	now := w.clk.Now()
	anchors := map[int64]bool{}
	for _, name := range []string{"eve", "frank", "grace"} {
		c, _ := w.register(name+"@a.test", p.ios(w.clk, name+"-apple"), nil)
		if _, err := c.AddDomain(ctx, testHostedName); err != nil {
			t.Fatal(err)
		}
		hd, _ := a.store.Domain(ctx, testHostedName, name+"@a.test")
		if hd.SlotAnchor > now.Unix() || hd.SlotAnchor <= now.Add(-takeoverSlot).Unix() {
			t.Fatalf("%s: anchor %v from now", name, time.Unix(hd.SlotAnchor, 0).Sub(now))
		}
		anchors[hd.SlotAnchor] = true
	}
	if len(anchors) == 1 {
		t.Fatal("three claims got the same slots")
	}
}

// deadlineDNS is a counting resolver that notes the deadline each call had
// and answers at once: the TXT lookup as it is told, the SRV lookup with a
// timeout, as from a zone whose servers are slow.
type deadlineDNS struct {
	*fakeDNS
	fresh bool // the TXT answer is shown fresh

	mu        sync.Mutex
	deadlines map[string]time.Time
	aliveErr  error // ctx.Err() when Alive was called
	alive     int
}

func (d *deadlineDNS) note(what string, ctx context.Context) {
	dl, _ := ctx.Deadline()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deadlines[what] = dl
}

func (d *deadlineDNS) LookupTXTAnswer(ctx context.Context, name string) ([]string, resolver.Answer, error) {
	d.note("txt", ctx)
	if err := ctx.Err(); err != nil {
		return nil, resolver.Answer{}, &net.DNSError{Err: err.Error(), Name: name, IsTimeout: true, IsTemporary: true}
	}
	v, a, err := d.fakeDNS.LookupTXTAnswer(ctx, name)
	a.Fresh = d.fresh
	return v, a, err
}

func (d *deadlineDNS) LookupSRVAnswer(ctx context.Context, service, proto, name string) ([]*net.SRV, resolver.Answer, error) {
	d.note("srv", ctx)
	return nil, resolver.Answer{}, &net.DNSError{Err: "timeout", Name: name, IsTimeout: true, IsTemporary: true}
}

func (d *deadlineDNS) Alive(ctx context.Context) bool {
	d.note("alive", ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.alive++
	d.aliveErr = ctx.Err()
	return true
}

// TestCheckDeadline: a check has domainCheckTimeout in all. Its lookups
// share one deadline, which leaves domainAliveReserve for asking whether
// the counting resolver answers at all, so a slow TXT lookup does not give
// the SRV lookup a time of its own. An answer not shown fresh ends the
// check before the SRV lookup. A check cut short because the round ran out
// of time asks nothing more: it is put off, not counted as the resolver's
// failure nor as the zone's.
func TestCheckDeadline(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test")
	d := &deadlineDNS{fakeDNS: p.dns, fresh: true, deadlines: map[string]time.Time{}}
	a.cfg.DNS = d

	start := time.Now()
	if res := a.checkDNS(ctx, hd, true, true); !res.transient || res.officeSide {
		t.Fatalf("an SRV lookup that timed out behind a live resolver: %+v", res)
	}
	txt, srv, alive := d.deadlines["txt"], d.deadlines["srv"], d.deadlines["alive"]
	if !txt.Equal(srv) || (alive.Sub(txt)-domainAliveReserve).Abs() > 100*time.Millisecond || (alive.Sub(start)-domainCheckTimeout).Abs() > time.Second || d.aliveErr != nil {
		t.Fatalf("deadlines: TXT %v, SRV %v, alive %v after the start (%v)", txt.Sub(start), srv.Sub(start), alive.Sub(start), d.aliveErr)
	}

	// Not shown fresh: no SRV lookup.
	d.fresh = false
	d.deadlines = map[string]time.Time{}
	if res := a.checkDNS(ctx, hd, true, true); !res.officeSide || !res.neutral {
		t.Fatalf("an answer not shown fresh: %+v", res)
	}
	if _, ok := d.deadlines["srv"]; ok {
		t.Fatal("the SRV record was looked up after an answer not shown fresh")
	}

	// The round ran out of time: nothing more is asked.
	d.fresh = true
	round, cancel := context.WithCancel(ctx)
	cancel()
	before := a.DomainCheckStats()
	if res := a.checkDNS(round, hd, true, true); !res.officeSide || res.neutral || res.transient {
		t.Fatalf("a check cut short by the round: %+v", res)
	}
	if d.alive != 1 || a.DomainCheckStats() != before {
		t.Fatalf("a check cut short by the round asked whether the resolver answers (%d) or was counted: %+v", d.alive, a.DomainCheckStats())
	}
}

// errTarpit is the walk to a zone whose servers accept a connection over
// TCP and never answer.
var errTarpit = errors.New("the zone's name servers do not answer over TCP")

// tarpitDNS is the counting resolver in front of zones whose own name
// servers hold every walk until its deadline (names under slow). Each such
// lookup moves the test clock on by the time it holds one worker of
// domainCheckWorkers. It notes when the names of watch are looked up.
type tarpitDNS struct {
	*fakeDNS
	clk     *clock
	slow    string
	watch   string
	workers int // the office's check workers; domainCheckWorkers if 0

	mu      sync.Mutex
	tarpits int
	watched []time.Time
	behind  []int // slow lookups made before each lookup of watch
}

func (d *tarpitDNS) answer(ctx context.Context, name string, a resolver.Answer) resolver.Answer {
	name = strings.TrimSuffix(name, ".")
	switch {
	case strings.HasSuffix(name, d.slow):
		dl, _ := ctx.Deadline()
		workers := d.workers
		if workers == 0 {
			workers = domainCheckWorkers
		}
		d.clk.Advance(time.Until(dl) / time.Duration(workers))
		d.mu.Lock()
		d.tarpits++
		d.mu.Unlock()
		a.Fresh, a.WalkErr = false, errTarpit
	case strings.HasSuffix(name, d.watch):
		d.mu.Lock()
		d.watched = append(d.watched, d.clk.Now())
		d.behind = append(d.behind, d.tarpits)
		d.mu.Unlock()
	}
	return a
}

func (d *tarpitDNS) LookupTXTAnswer(ctx context.Context, name string) ([]string, resolver.Answer, error) {
	v, a, err := d.fakeDNS.LookupTXTAnswer(ctx, name)
	return v, d.answer(ctx, name, a), err
}

func (d *tarpitDNS) LookupSRVAnswer(ctx context.Context, service, proto, name string) ([]*net.SRV, resolver.Answer, error) {
	v, a, err := d.fakeDNS.LookupSRVAnswer(ctx, service, proto, name)
	return v, d.answer(ctx, name, a), err
}

// addTarpitDomains adds the served domains of accounts with 3 addresses
// of 3 domains each, under tarpit.test, with their records in place, due
// for a check at due.
func addTarpitDomains(t *testing.T, a *testOffice, p *providers, accounts int, due time.Time) {
	t.Helper()
	ctx := context.Background()
	now := a.cfg.Now()
	ours := a.key.Public().Fingerprint()
	for i := range accounts {
		for j := range 3 {
			addr := fmt.Sprintf("tarpit%dx%d@a.test", i, j)
			if err := a.store.Register(ctx, store.Registration{
				Address: addr, NameHash: dearpost.AddressHash(addr), Skeleton: dearpost.SkeletonHash(addr),
				Record: []byte("record"), DeviceID: []byte(addr), Account: fmt.Appendf(nil, "account %d", i), Places: store.PlaceLimits{Account: 3, OwnDomain: 10},
			}, now); err != nil {
				t.Fatal(err)
			}
			for k := range 3 {
				d := fmt.Sprintf("d%d.a%dx%d.tarpit.test", k, i, j)
				token := []byte(d)
				if _, err := a.store.AddDomain(ctx, store.HostedDomain{Domain: d, Owner: addr, Token: token, State: store.DomainActive,
					Created: now.Unix(), LastVerified: now.Unix(), NextCheck: due.Unix()}, store.ClaimLimits{PerOwner: 3, Pending: 2}, now); err != nil {
					t.Fatal(err)
				}
				p.dns.set(dearpost.DomainStatus{TXTName: dearpost.DomainOwnerName(d), TXTValue: dearpost.DomainOwnerTXT(ours, token),
					SRVName: "_dearpost._tcp." + d, SRVTarget: "post.a.test", SRVPort: 443})
			}
		}
	}
}

// TestChecksSharedOutByAccount: the checks due are shared out between
// accounts, so the claims of other accounts, however many are due before
// it and however slow their zones, do not keep an account's check from
// its time: it waits for one check of each other account at most.
func TestChecksSharedOutByAccount(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	hd, _ := a.store.Domain(ctx, testHostedName, "holder@a.test")
	addTarpitDomains(t, a, p, 100, w.clk.Now().Add(-time.Hour))
	d := &tarpitDNS{fakeDNS: p.dns, clk: w.clk, slow: ".tarpit.test", watch: testHostedName}
	a.cfg.DNS = d
	w.clk.advanceTo(time.Unix(hd.NextCheck, 0))
	for round := 1; ; round++ {
		start := w.clk.Now()
		a.CheckDueDomains(ctx)
		d.mu.Lock()
		behind := slices.Clone(d.behind)
		d.mu.Unlock()
		if len(behind) > 0 {
			// One check of each other account, and those already running.
			if behind[0] > 100+domainCheckWorkers || round > 5 {
				t.Fatalf("the owner's check waited for %d checks of other accounts, %d rounds", behind[0], round)
			}
			break
		}
		if round > 60 {
			t.Fatal("the owner's domain was never checked")
		}
		w.clk.advanceTo(start.Add(time.Minute))
	}
}

// TestTarpitZonesTakeNoSlot: 100 accounts with 9 served domains each
// (3 addresses with 3 domains) whose zones' name servers hold every walk
// until its deadline cost the office little, as their checks back off,
// and take nothing from anyone else: a claimant waiting for a suspended
// domain gets every slot, each check within minutes of its time, and the
// domain passes to them after 72 hours.
func TestTarpitZonesTakeNoSlot(t *testing.T) {
	accounts := 100
	if raceEnabled {
		accounts = 25
	}
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	a := w.offices["a.test"]
	a.jitter = func(d time.Duration) time.Duration { return d / 2 } // the attackers' checks all fall due together
	owner, _ := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	st, _ := owner.AddDomain(ctx, testHostedName)
	p.dns.set(st)
	owner.VerifyDomain(ctx, testHostedName)
	p.dns.clear(st)
	for i := 0; ; i++ {
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
		if s, _ := owner.DomainStatus(ctx, testHostedName); s.State == dearpost.DomainSuspended {
			break
		}
		if i > 6*24 {
			t.Fatal("the owner was not suspended")
		}
	}

	addTarpitDomains(t, a, p, accounts, w.clk.Now())
	d := &tarpitDNS{fakeDNS: p.dns, clk: w.clk, slow: ".tarpit.test", watch: testHostedName}
	a.cfg.DNS = d

	mallory, _ := w.register("mallory@a.test", p.ios(w.clk, "mallory-apple"), nil)
	stm, _ := mallory.AddDomain(ctx, testHostedName)
	p.dns.set(stm)
	start := w.clk.Now()
	var worst time.Duration
	for {
		hd, err := a.store.Domain(ctx, testHostedName, "mallory@a.test")
		if err != nil {
			t.Fatal(err)
		}
		if hd.State == store.DomainActive {
			break
		}
		round := w.clk.Now()
		d.mu.Lock()
		seen := len(d.watched)
		d.mu.Unlock()
		a.CheckDueDomains(ctx)
		d.mu.Lock()
		for _, at := range d.watched[seen:] {
			if late := at.Sub(time.Unix(hd.NextCheck, 0)); late > worst {
				worst = late
			}
		}
		d.mu.Unlock()
		if worst > 10*time.Minute {
			t.Fatalf("the claimant's check ran %v after its time", worst)
		}
		if w.clk.Now().Sub(start) > takeoverSpan+3*takeoverSlot {
			t.Fatalf("the domain did not pass in %v: %+v", w.clk.Now().Sub(start), hd)
		}
		w.clk.advanceTo(round.Add(time.Minute))
	}
	took := w.clk.Now().Sub(start)
	d.mu.Lock()
	tarpits := d.tarpits
	d.mu.Unlock()
	t.Logf("passed after %v; the claimant's checks at most %v late; %d lookups of the attackers' zones", took, worst, tarpits)
	if per := tarpits / (accounts * 9); per > 16 {
		t.Fatalf("%d lookups for each of the attackers' zones in %v", per, took)
	}
	if st := a.DomainCheckStats(); st.WalkFailed == 0 || st.Unfresh != 0 {
		t.Fatalf("stats: %+v", st)
	}
	if served, _ := a.store.ServedDomains(ctx); len(served) != accounts*9+1 {
		t.Fatalf("%d domains served", len(served))
	}
}

// hostDNS is the resolver of the host, the lookup resolver of an office
// without -dns-lookup-resolver: it follows CNAMEs without telling. It notes
// the names it is asked for.
type hostDNS struct {
	*net.Resolver
	mu    sync.Mutex
	names []string
}

func newHostDNS(r *recursiveDNS) *hostDNS {
	return &hostDNS{Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", r.conn.LocalAddr().String())
	}}}
}

func (h *hostDNS) note(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.names = append(h.names, name)
}

func (h *hostDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	h.note(name)
	return h.Resolver.LookupTXT(ctx, name)
}

func (h *hostDNS) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	h.note(name)
	return h.Resolver.LookupSRV(ctx, service, proto, name)
}

// An office that looks records up through the host's resolver activates a
// domain with its records in place, refuses an owner name that is a CNAME
// (section 5.3), and asks for rooted names only, so that no search domain
// of the host answers for the domain.
func TestHostResolverSeesCNAME(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	rd := newRecursiveDNS(t, p.dns, w.clk.Now, 0)
	rd.compact = true // a name with other records only is answered without any
	host := newHostDNS(rd)
	a.cfg.DNS, a.cfg.LookupDNS = nil, host
	a.cfg.APIBase = "https://post.a.test" // an SRV target is a name, never an address
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	good, err := owner.AddDomain(ctx, "good.example")
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(good)
	if st, err := owner.VerifyDomain(ctx, "good.example"); err != nil || st.State != dearpost.DomainActive {
		t.Fatalf("records in place: %+v %v", st, err)
	}
	pointed, err := owner.AddDomain(ctx, "pointed.example")
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(pointed)
	p.dns.mu.Lock()
	p.dns.txt["elsewhere.example"] = p.dns.txt[pointed.TXTName]
	delete(p.dns.txt, pointed.TXTName)
	p.dns.mu.Unlock()
	rd.setCNAME(pointed.TXTName, "elsewhere.example")
	if st, err := owner.VerifyDomain(ctx, "pointed.example"); err != nil || st.State != dearpost.DomainPending || st.Problem != problemCNAME {
		t.Fatalf("the owner name is a CNAME: %+v %v", st, err)
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	for _, name := range host.names {
		if !strings.HasSuffix(name, ".") {
			t.Errorf("asked for %q, which the host may look up in its search domains", name)
		}
	}
}
