package resolver

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// zoneServer is a fake authoritative name server for one zone.
type zoneServer struct {
	zone  string                // canonical, like "test."
	cuts  map[string]delegation // child zones and where they are served
	rrs   map[string][]dnsmessage.Resource
	cname map[string]string // owner -> target, canonical
	// lie, if set, answers instead of the zone's data; a nil message is
	// no answer at all.
	lie func(q dnsmessage.Question) *dnsmessage.Message
}

type delegation struct {
	ns   []string              // names of the name servers
	glue map[string]netip.Addr // addresses given with the referral
}

func newZone(zone string) *zoneServer {
	return &zoneServer{zone: zone, cuts: map[string]delegation{}, rrs: map[string][]dnsmessage.Resource{}, cname: map[string]string{}}
}

func rrHeader(owner string, typ dnsmessage.Type, ttl uint32) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner), Type: typ, Class: dnsmessage.ClassINET, TTL: ttl}
}

func (z *zoneServer) add(owner string, body dnsmessage.ResourceBody) *zoneServer {
	var typ dnsmessage.Type
	switch body.(type) {
	case *dnsmessage.TXTResource:
		typ = dnsmessage.TypeTXT
	case *dnsmessage.SRVResource:
		typ = dnsmessage.TypeSRV
	case *dnsmessage.AResource:
		typ = dnsmessage.TypeA
	case *dnsmessage.SOAResource:
		typ = dnsmessage.TypeSOA
	default:
		panic(fmt.Sprintf("record %T", body))
	}
	owner = canonical(owner)
	k := owner + " " + typ.String()
	z.rrs[k] = append(z.rrs[k], dnsmessage.Resource{Header: rrHeader(owner, typ, 300), Body: body})
	return z
}

func (z *zoneServer) delegate(child string, ns ...string) delegation {
	d := delegation{ns: ns, glue: map[string]netip.Addr{}}
	z.cuts[canonical(child)] = d
	return d
}

var testSOA = dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.test."), MBox: dnsmessage.MustNewName("hostmaster.test."), Serial: 7, Refresh: 1800, Retry: 900, Expire: 604800, MinTTL: 300}

func (z *zoneServer) answer(q dnsmessage.Question) *dnsmessage.Message {
	if z.lie != nil {
		return z.lie(q)
	}
	name := canonical(q.Name.String())
	m := &dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q}}
	if !inZone(name, z.zone) {
		m.RCode = dnsmessage.RCodeRefused
		return m
	}
	// The deepest cut above the name sends the client down.
	cut := ""
	for c := range z.cuts {
		if inZone(name, c) && len(c) > len(cut) {
			cut = c
		}
	}
	if cut != "" {
		d := z.cuts[cut]
		for _, ns := range d.ns {
			m.Authorities = append(m.Authorities, dnsmessage.Resource{Header: rrHeader(cut, dnsmessage.TypeNS, 86400), Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName(canonical(ns))}})
			if a, ok := d.glue[canonical(ns)]; ok {
				if a.Is4() {
					m.Additionals = append(m.Additionals, dnsmessage.Resource{Header: rrHeader(ns, dnsmessage.TypeA, 86400), Body: &dnsmessage.AResource{A: a.As4()}})
				} else {
					m.Additionals = append(m.Additionals, dnsmessage.Resource{Header: rrHeader(ns, dnsmessage.TypeAAAA, 86400), Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
				}
			}
		}
		return m
	}
	m.Authoritative = true
	for range 16 {
		to, ok := z.cname[name]
		if !ok || q.Type == dnsmessage.TypeCNAME {
			break
		}
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: rrHeader(name, dnsmessage.TypeCNAME, 300), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to)}})
		name = to
		if !inZone(name, z.zone) {
			return m
		}
	}
	if rs := z.rrs[name+" "+q.Type.String()]; len(rs) > 0 {
		m.Answers = append(m.Answers, rs...)
		return m
	}
	exists := name == z.zone
	for k := range z.rrs {
		owner, _, _ := strings.Cut(k, " ")
		exists = exists || owner == name || strings.HasSuffix(owner, "."+name)
	}
	if !exists {
		m.RCode = dnsmessage.RCodeNameError
	}
	m.Authorities = append(m.Authorities, dnsmessage.Resource{Header: rrHeader(z.zone, dnsmessage.TypeSOA, 300), Body: &testSOA})
	return m
}

// fakeNet stands for the name servers of the Internet, each at its own
// address, reached by Source through its Dial hook.
type fakeNet struct {
	mu      sync.Mutex
	servers map[netip.Addr]*zoneServer
	hang    map[netip.Addr]bool // accepts the connection and never answers
	queries []string            // "address name type", in order
	flags   []dnsmessage.Header // of every query
}

func newFakeNet() *fakeNet {
	return &fakeNet{servers: map[netip.Addr]*zoneServer{}, hang: map[netip.Addr]bool{}}
}

func (n *fakeNet) serve(addr string, z *zoneServer) *zoneServer {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.servers[netip.MustParseAddr(addr)] = z
	delete(n.hang, netip.MustParseAddr(addr))
	return z
}

func (n *fakeNet) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.queries)
}

func (n *fakeNet) source(roots ...string) *Source {
	var rs []netip.Addr
	for _, r := range roots {
		rs = append(rs, netip.MustParseAddr(r))
	}
	s := NewSource(SourceOptions{Roots: rs, Dial: n.dial, AllowAddress: testAddr})
	s.queryTimeout = 200 * time.Millisecond
	return s
}

func (n *fakeNet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("fake net: %s", network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	z, hang := n.servers[ap.Addr()], n.hang[ap.Addr()]
	n.mu.Unlock()
	if z == nil && !hang {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		for {
			var lb [2]byte
			if _, err := io.ReadFull(server, lb[:]); err != nil {
				return
			}
			raw := make([]byte, binary.BigEndian.Uint16(lb[:]))
			if _, err := io.ReadFull(server, raw); err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(raw) != nil || len(q.Questions) != 1 {
				return
			}
			n.mu.Lock()
			n.queries = append(n.queries, fmt.Sprintf("%s %s %s", ap.Addr(), q.Questions[0].Name, q.Questions[0].Type))
			n.flags = append(n.flags, q.Header)
			n.mu.Unlock()
			if hang {
				io.Copy(io.Discard, server)
				return
			}
			m := z.answer(q.Questions[0])
			if m == nil {
				io.Copy(io.Discard, server)
				return
			}
			m.ID ^= q.ID // a lie with an id of its own sends a wrong one
			out, err := m.Pack()
			if err != nil {
				return
			}
			if _, err := server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)); err != nil {
				return
			}
		}
	}()
	return client, nil
}

func txtRR(strs ...string) *dnsmessage.TXTResource { return &dnsmessage.TXTResource{TXT: strs} }

// testAddr allows the walk the public addresses and those for
// documentation, which the fake Internet of these tests uses.
func testAddr(a netip.Addr) bool {
	return PublicAddr(a) || netip.MustParsePrefix("192.0.2.0/24").Contains(a) || netip.MustParsePrefix("2001:db8::/32").Contains(a)
}

// world builds a small Internet:
//
//	.            192.0.2.1    delegates test. and org.
//	test.        192.0.2.2    delegates victim.test. (glue; one server
//	                          that never answers) and glueless.test. (to
//	                          ns.other.org., no glue)
//	org.         192.0.2.3    delegates other.org.
//	other.org.   192.0.2.20   ns.other.org. is 192.0.2.30
//	victim.test. 192.0.2.10   the owner's records; c.victim.test. is a
//	                          CNAME to target.other.org.
//	glueless.test. 192.0.2.30
func world() *fakeNet {
	n := newFakeNet()
	root := n.serve("192.0.2.1", newZone("."))
	root.add(".", &testSOA)
	d := root.delegate("test.", "a.ns.test.")
	d.glue["a.ns.test."] = netip.MustParseAddr("192.0.2.2")
	d = root.delegate("org.", "b.ns.org.")
	d.glue["b.ns.org."] = netip.MustParseAddr("192.0.2.3")

	tld := n.serve("192.0.2.2", newZone("test."))
	d = tld.delegate("victim.test.", "ns1.victim.test.", "ns2.victim.test.")
	d.glue["ns1.victim.test."] = netip.MustParseAddr("192.0.2.10")
	d.glue["ns2.victim.test."] = netip.MustParseAddr("192.0.2.11")
	n.hang[netip.MustParseAddr("192.0.2.11")] = true
	tld.delegate("glueless.test.", "ns.other.org.")

	org := n.serve("192.0.2.3", newZone("org."))
	d = org.delegate("other.org.", "ns.other.org.")
	d.glue["ns.other.org."] = netip.MustParseAddr("192.0.2.20")

	other := n.serve("192.0.2.20", newZone("other.org."))
	other.add("ns.other.org.", &dnsmessage.AResource{A: [4]byte{192, 0, 2, 30}})
	other.add("target.other.org.", txtRR("v=dearpost1; office=target"))

	victim := n.serve("192.0.2.10", newZone("victim.test."))
	victim.add("_dearpost-owner.victim.test.", txtRR("v=dearpost1; ", "office=owner"))
	victim.add("_dearpost-owner.victim.test.", txtRR("another"))
	victim.add("_dearpost._tcp.victim.test.", &dnsmessage.SRVResource{Priority: 0, Weight: 0, Port: 443, Target: dnsmessage.MustNewName("Office.Example.")})
	victim.cname["c.victim.test."] = "target.other.org."

	glueless := n.serve("192.0.2.30", newZone("glueless.test."))
	glueless.add("_dearpost-owner.glueless.test.", txtRR("glueless"))
	return n
}

// TestSourceWalk: a Source finds what the zones' own servers serve, from
// the root down, over TCP and without asking for recursion.
func TestSourceWalk(t *testing.T) {
	n := world()
	s := n.source("192.0.2.1")
	ctx := context.Background()
	for _, c := range []struct {
		name string
		typ  dnsmessage.Type
		want RRSet
	}{
		{"_dearpost-owner.victim.test", dnsmessage.TypeTXT, RRSet{Records: []string{`"another"`, `"v=dearpost1; " "office=owner"`}}},
		{"_DEARPOST._tcp.Victim.Test.", dnsmessage.TypeSRV, RRSet{Records: []string{"0 0 443 office.example."}}},
		{"c.victim.test", dnsmessage.TypeTXT, RRSet{Chain: []string{"c.victim.test. target.other.org."}, Records: []string{`"v=dearpost1; office=target"`}}},
		{"_dearpost-owner.glueless.test", dnsmessage.TypeTXT, RRSet{Records: []string{`"glueless"`}}},
		{"none.victim.test", dnsmessage.TypeTXT, RRSet{NXDomain: true}},
		{"_dearpost-owner.victim.test", dnsmessage.TypeSRV, RRSet{}},
		{"victim.test", dnsmessage.TypeTXT, RRSet{}},
		{".", dnsmessage.TypeSOA, RRSet{Records: []string{"ns.test. hostmaster.test. 7 1800 900 604800 300"}}},
	} {
		got, err := s.Lookup(ctx, c.name, c.typ)
		if err != nil || !got.Equal(c.want) || got.NXDomain != c.want.NXDomain {
			t.Errorf("%s %v: %+v %v, want %+v", c.name, c.typ, got, err, c.want)
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, h := range n.flags {
		if h.RecursionDesired {
			t.Fatal("a query asked for recursion")
		}
	}
	// The server of victim.test that never answers was tried at most once
	// per lookup, and the walks went on to the other one.
	if !slices.ContainsFunc(n.queries, func(q string) bool { return strings.HasPrefix(q, "192.0.2.10 ") }) {
		t.Fatal("the answering server of victim.test was not asked")
	}
}

// TestSourceLies: a server that lies in its referrals, sends the walk in
// circles or too deep, or never answers, gets no answer out of the walk,
// and every walk ends within its bounds.
func TestSourceLies(t *testing.T) {
	ctx := context.Background()
	referral := func(q dnsmessage.Question, child string, ns string, glue netip.Addr) *dnsmessage.Message {
		return &dnsmessage.Message{
			Header:      dnsmessage.Header{Response: true},
			Questions:   []dnsmessage.Question{q},
			Authorities: []dnsmessage.Resource{{Header: rrHeader(child, dnsmessage.TypeNS, 300), Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName(ns)}}},
			Additionals: []dnsmessage.Resource{{Header: rrHeader(ns, dnsmessage.TypeA, 300), Body: &dnsmessage.AResource{A: glue.As4()}}},
		}
	}
	attacker := netip.MustParseAddr("192.0.2.66")
	for _, c := range []struct {
		what string
		lie  func(q dnsmessage.Question) *dnsmessage.Message
	}{
		{"a referral sideways, to a zone the name is not in", func(q dnsmessage.Question) *dnsmessage.Message {
			return referral(q, "attacker.example.", "ns.attacker.example.", attacker)
		}},
		{"a referral to the zone itself", func(q dnsmessage.Question) *dnsmessage.Message {
			return referral(q, "test.", "ns.attacker.example.", attacker)
		}},
		{"a referral up to the root", func(q dnsmessage.Question) *dnsmessage.Message {
			return referral(q, ".", "ns.attacker.example.", attacker)
		}},
		{"a referral to a sibling zone", func(q dnsmessage.Question) *dnsmessage.Message {
			return referral(q, "attacker.test.", "ns.attacker.test.", attacker)
		}},
		{"a referral to several zones", func(q dnsmessage.Question) *dnsmessage.Message {
			m := referral(q, "victim.test.", "ns.victim.test.", attacker)
			m.Authorities = append(m.Authorities, dnsmessage.Resource{Header: rrHeader("test.", dnsmessage.TypeNS, 300), Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName("x.test.")}})
			return m
		}},
		{"an answer without authority", func(q dnsmessage.Question) *dnsmessage.Message {
			return &dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{q},
				Answers: []dnsmessage.Resource{{Header: rrHeader(q.Name.String(), dnsmessage.TypeTXT, 300), Body: txtRR("forged")}}}
		}},
		{"a negative answer without authority", func(q dnsmessage.Question) *dnsmessage.Message {
			return &dnsmessage.Message{Header: dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeNameError}, Questions: []dnsmessage.Question{q}}
		}},
		{"an answer to another question", func(q dnsmessage.Question) *dnsmessage.Message {
			q.Name = dnsmessage.MustNewName("other.test.")
			return &dnsmessage.Message{Header: dnsmessage.Header{Response: true, Authoritative: true}, Questions: []dnsmessage.Question{q}}
		}},
		{"an answer with another id", func(q dnsmessage.Question) *dnsmessage.Message {
			return &dnsmessage.Message{Header: dnsmessage.Header{ID: 1, Response: true, Authoritative: true}, Questions: []dnsmessage.Question{q}}
		}},
		{"a server failure", func(q dnsmessage.Question) *dnsmessage.Message {
			return &dnsmessage.Message{Header: dnsmessage.Header{Response: true, Authoritative: true, RCode: dnsmessage.RCodeServerFailure}, Questions: []dnsmessage.Question{q}}
		}},
		{"no answer", func(q dnsmessage.Question) *dnsmessage.Message { return nil }},
	} {
		n := world()
		n.servers[netip.MustParseAddr("192.0.2.2")].lie = c.lie
		n.serve(attacker.String(), newZone(".")).lie = func(q dnsmessage.Question) *dnsmessage.Message {
			return &dnsmessage.Message{Header: dnsmessage.Header{Response: true, Authoritative: true}, Questions: []dnsmessage.Question{q},
				Answers: []dnsmessage.Resource{{Header: rrHeader(q.Name.String(), dnsmessage.TypeTXT, 300), Body: txtRR("forged")}}}
		}
		start := time.Now()
		got, err := n.source("192.0.2.1").Lookup(ctx, "_dearpost-owner.victim.test", dnsmessage.TypeTXT)
		if err == nil {
			t.Errorf("%s: answered %+v", c.what, got)
		}
		if time.Since(start) > 2*time.Second {
			t.Errorf("%s: took %v", c.what, time.Since(start))
		}
		n.mu.Lock()
		for _, q := range n.queries {
			if strings.HasPrefix(q, attacker.String()+" ") {
				t.Errorf("%s: the walk went to the server a lie named", c.what)
			}
		}
		n.mu.Unlock()
	}

	// A server that answers with authority for its zone says nothing about
	// another zone: its records there are not taken.
	n := world()
	victim := n.servers[netip.MustParseAddr("192.0.2.10")]
	victim.lie = func(q dnsmessage.Question) *dnsmessage.Message {
		m := newZone("victim.test.")
		m.cname["c.victim.test."] = "target.other.org."
		out := m.answer(q)
		out.Answers = append(out.Answers, dnsmessage.Resource{Header: rrHeader("target.other.org.", dnsmessage.TypeTXT, 300), Body: txtRR("forged")})
		return out
	}
	if got, err := n.source("192.0.2.1").Lookup(ctx, "c.victim.test", dnsmessage.TypeTXT); err != nil || !slices.Equal(got.Records, []string{`"v=dearpost1; office=target"`}) {
		t.Errorf("records of another zone taken: %+v %v", got, err)
	}

	// deepLie refers every question to the zone one label further down
	// toward the name than the last time it was asked about the name, at
	// the same server, past any real zone.
	deepLie := func(server netip.Addr) func(q dnsmessage.Question) *dnsmessage.Message {
		var mu sync.Mutex
		asked := map[string]int{}
		return func(q dnsmessage.Question) *dnsmessage.Message {
			name := canonical(q.Name.String())
			mu.Lock()
			k := asked[name]
			asked[name]++
			mu.Unlock()
			labels := strings.Split(strings.TrimSuffix(name, "."), ".")
			child := strings.Join(labels[max(len(labels)-3-k, 0):], ".") + "."
			return referral(q, child, "ns.deep.test.", server)
		}
	}
	deep := netip.MustParseAddr("192.0.2.77")
	deepWorld := func() *fakeNet {
		n := world()
		n.servers[netip.MustParseAddr("192.0.2.2")].delegate("deep.test.", "ns.deep.test.").glue["ns.deep.test."] = deep
		n.serve(deep.String(), newZone(".")).lie = deepLie(deep)
		return n
	}
	n = deepWorld()
	name := strings.Repeat("a.", 40) + "deep.test"
	if got, err := n.source("192.0.2.1").Lookup(ctx, name, dnsmessage.TypeTXT); err == nil || n.count() > sourceMaxReferrals+1 {
		t.Errorf("endless referrals: %+v %v after %d queries", got, err, n.count())
	}

	// Name servers without glue whose names are in each other's zones: the
	// walks for their addresses go no deeper than sourceMaxDepth.
	n = world()
	tld := n.servers[netip.MustParseAddr("192.0.2.2")]
	tld.delegate("loop1.test.", "ns.loop2.test.")
	tld.delegate("loop2.test.", "ns.loop1.test.")
	if got, err := n.source("192.0.2.1").Lookup(ctx, "_dearpost-owner.loop1.test", dnsmessage.TypeTXT); err == nil || n.count() > 2+2*(2+2*2) {
		t.Errorf("a loop of name servers without glue: %+v %v after %d queries", got, err, n.count())
	}

	// Many name servers without glue, whose names lead to endless
	// referrals: the lookup stops at its query budget.
	n = deepWorld()
	var many []string
	for i := range 8 {
		many = append(many, fmt.Sprintf("ns%d.%sdeep.test.", i, strings.Repeat("x.", 20)))
	}
	n.servers[netip.MustParseAddr("192.0.2.2")].delegate("many.test.", many...)
	if got, err := n.source("192.0.2.1").Lookup(ctx, "_dearpost-owner.many.test", dnsmessage.TypeTXT); err == nil || n.count() > sourceMaxQueries {
		t.Errorf("many name servers leading nowhere: %+v %v after %d queries", got, err, n.count())
	}

	// Servers that never answer: each query waits at most its timeout, and
	// at most sourceServersTried servers are tried at each step.
	n = world()
	for i := 10; i < 20; i++ {
		a := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		n.hang[a] = true
		delete(n.servers, a)
	}
	start := time.Now()
	if got, err := n.source("192.0.2.1").Lookup(ctx, "_dearpost-owner.victim.test", dnsmessage.TypeTXT); err == nil {
		t.Errorf("servers that never answer: %+v", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("servers that never answer held the walk for %v", d)
	}
	// The caller's deadline ends the walk.
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := n.source("192.0.2.1").Lookup(short, "_dearpost-owner.victim.test", dnsmessage.TypeTXT); err == nil || time.Since(start) > time.Second {
		t.Errorf("past the deadline: %v after %v", err, time.Since(start))
	}
	// No server at all.
	if _, err := newFakeNet().source("192.0.2.1").Lookup(ctx, ".", dnsmessage.TypeSOA); err == nil {
		t.Error("an answer without any server")
	}
}

// TestSourceCNAMEs: chains are followed across zones up to the limit, and
// loops end.
// TestSourceHedge: a server that never answers holds a step up for the
// hedge delay, not for the query timeout: the next server is asked
// meanwhile. victim.test has one server that answers and one that hangs.
func TestSourceHedge(t *testing.T) {
	ctx := context.Background()
	n := world()
	s := n.source("192.0.2.1")
	s.queryTimeout, s.hedge = 5*time.Second, 20*time.Millisecond
	for i := range 12 {
		start := time.Now()
		set, err := s.Lookup(ctx, "_dearpost-owner.victim.test", dnsmessage.TypeTXT)
		if err != nil || len(set.Records) == 0 {
			t.Fatalf("lookup %d: %+v %v", i, set, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("lookup %d waited %v for a server that never answers", i, d)
		}
	}
	// No more servers are asked at once than a step may try.
	all := world()
	for i := 1; i < 40; i++ {
		a := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		all.hang[a] = true
		delete(all.servers, a)
	}
	s = all.source("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6")
	s.queryTimeout, s.hedge = 300*time.Millisecond, 10*time.Millisecond
	if _, err := s.Lookup(ctx, ".", dnsmessage.TypeSOA); err == nil || all.count() != sourceServersTried {
		t.Errorf("six root servers that never answer: %v after %d queries", err, all.count())
	}
}

// TestSourceStepAnswers: of the answers to one step, only the one the
// walk takes counts. A server whose authoritative answer is rejected
// leaves nothing behind for a referral from the next server to carry.
func TestSourceStepAnswers(t *testing.T) {
	ctx := context.Background()
	n := world()
	n.serve("192.0.2.50", newZone(".")).lie = func(q dnsmessage.Question) *dnsmessage.Message {
		return &dnsmessage.Message{Header: dnsmessage.Header{Response: true, Authoritative: true, RCode: dnsmessage.RCodeServerFailure}, Questions: []dnsmessage.Question{q}}
	}
	s := n.source("192.0.2.1", "192.0.2.50")
	for i := range 16 {
		got, err := s.Lookup(ctx, "_dearpost-owner.victim.test", dnsmessage.TypeTXT)
		if err != nil || len(got.Records) != 2 {
			t.Fatalf("lookup %d after a failing root server: %+v %v", i, got, err)
		}
	}
}

// TestSourceGluelessFallback: when none of a zone's servers given with
// glue answers, the walk asks those given without it, which are often on
// other networks.
func TestSourceGluelessFallback(t *testing.T) {
	ctx := context.Background()
	n := world()
	// victim.test. is also served by ns.backup.org., whose address the
	// referral does not give.
	tld := n.servers[netip.MustParseAddr("192.0.2.2")]
	d := tld.cuts["victim.test."]
	d.ns = append(d.ns, "ns.backup.org.")
	tld.cuts["victim.test."] = d
	org := n.servers[netip.MustParseAddr("192.0.2.3")]
	org.delegate("backup.org.", "ns.other.org.")
	backup := newZone("backup.org.")
	backup.add("ns.backup.org.", &dnsmessage.AResource{A: [4]byte{192, 0, 2, 12}})
	n.serve("192.0.2.30", backup) // ns.other.org.
	n.serve("192.0.2.12", n.servers[netip.MustParseAddr("192.0.2.10")])
	n.mu.Lock()
	n.hang[netip.MustParseAddr("192.0.2.10")] = true
	delete(n.servers, netip.MustParseAddr("192.0.2.10"))
	n.mu.Unlock()
	s := n.source("192.0.2.1")
	s.hedge = 20 * time.Millisecond
	got, err := s.Lookup(ctx, "_dearpost-owner.victim.test", dnsmessage.TypeTXT)
	if err != nil || len(got.Records) != 2 {
		t.Fatalf("both servers with glue silent: %+v %v", got, err)
	}
	// While one with glue answers, the others are not looked up.
	n = world()
	tld = n.servers[netip.MustParseAddr("192.0.2.2")]
	d = tld.cuts["victim.test."]
	d.ns = append(d.ns, "ns.backup.org.")
	tld.cuts["victim.test."] = d
	before := n.count()
	if got, err := n.source("192.0.2.1").Lookup(ctx, "_dearpost-owner.victim.test", dnsmessage.TypeTXT); err != nil || len(got.Records) != 2 {
		t.Fatalf("a server with glue answers: %+v %v", got, err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, q := range n.queries[before:] {
		if strings.Contains(q, "backup.org") {
			t.Fatalf("looked up a server without glue while one with glue answered: %q", n.queries[before:])
		}
	}
}

func TestSourceCNAMEs(t *testing.T) {
	n := world()
	victim := n.servers[netip.MustParseAddr("192.0.2.10")]
	other := n.servers[netip.MustParseAddr("192.0.2.20")]
	// A chain that goes back and forth between the zones.
	for i := range maxCNAMEs + 1 {
		from, to := fmt.Sprintf("l%d.victim.test.", i), fmt.Sprintf("l%d.other.org.", i)
		victim.cname[from] = to
		other.cname[to] = fmt.Sprintf("l%d.victim.test.", i+1)
	}
	ctx := context.Background()
	s := n.source("192.0.2.1")
	end := fmt.Sprintf("l%d.victim.test.", maxCNAMEs/2)
	next := victim.cname[end]
	delete(victim.cname, end)
	victim.add(end, txtRR("end"))
	got, err := s.Lookup(ctx, "l0.victim.test", dnsmessage.TypeTXT)
	if err != nil || len(got.Chain) != maxCNAMEs || !slices.Equal(got.Records, []string{`"end"`}) {
		t.Fatalf("a chain of %d links: %+v %v", maxCNAMEs, got, err)
	}
	if got, err := s.Lookup(ctx, "l1.victim.test", dnsmessage.TypeTXT); err != nil || len(got.Chain) != maxCNAMEs-2 {
		t.Fatalf("a shorter chain: %+v %v", got, err)
	}
	victim.rrs = map[string][]dnsmessage.Resource{}
	victim.cname[end] = next
	if got, err := s.Lookup(ctx, "l0.victim.test", dnsmessage.TypeTXT); err == nil {
		t.Fatalf("a chain too long to follow: %+v", got)
	}
	// A loop across zones, and one within a zone.
	victim.cname["loop.victim.test."] = "loop.other.org."
	other.cname["loop.other.org."] = "loop.victim.test."
	victim.cname["self.victim.test."] = "self2.victim.test."
	victim.cname["self2.victim.test."] = "self.victim.test."
	for _, name := range []string{"loop.victim.test", "self.victim.test"} {
		if got, err := s.Lookup(ctx, name, dnsmessage.TypeTXT); err == nil {
			t.Errorf("a CNAME loop from %s: %+v", name, got)
		}
	}
	// A chain whose end does not exist.
	victim.cname["dangling.victim.test."] = "gone.other.org."
	if got, err := s.Lookup(ctx, "dangling.victim.test", dnsmessage.TypeTXT); err != nil || !got.NXDomain || len(got.Chain) != 1 {
		t.Errorf("a chain to nothing: %+v %v", got, err)
	}
}

// TestFresh: an answer is fresh only if it has a TTL of 0 and the zone's
// own servers serve the same now.
func TestFresh(t *testing.T) {
	f := newFake(t)
	n := world()
	r, err := New(f.udp.LocalAddr().String(), Options{Source: n.source("192.0.2.1")})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	owner := "_dearpost-owner.victim.test."
	// TXT records compare string by string.
	f.set(owner, dnsmessage.TypeTXT, answer{ad: true, ttl: zero, txt: map[string][]string{owner: {"v=dearpost1; ", "office=owner"}}})
	victim := n.servers[netip.MustParseAddr("192.0.2.10")]
	victim.rrs = map[string][]dnsmessage.Resource{}
	victim.add(owner, txtRR("v=dearpost1; ", "office=owner"))
	if _, a, err := r.LookupTXTAnswer(ctx, owner); err != nil || !a.Fresh || !a.Authenticated || a.TTL != 0 {
		t.Fatalf("the live records: %+v %v", a, err)
	}
	// The resolver answers what the zone served before (a cache somewhere
	// on its path kept it), with a TTL of 0.
	victim.rrs = map[string][]dnsmessage.Resource{}
	victim.add(owner, txtRR("v=dearpost1; office=new"))
	if _, a, err := r.LookupTXTAnswer(ctx, owner); err != nil || a.Fresh || a.WalkErr != nil {
		t.Fatalf("records the zone no longer serves: %+v %v", a, err)
	}
	// One more record, or one fewer, at the zone.
	victim.add(owner, txtRR("v=dearpost1; ", "office=owner"))
	if _, a, err := r.LookupTXTAnswer(ctx, owner); err != nil || a.Fresh {
		t.Fatalf("a record more at the zone: %+v %v", a, err)
	}
	// With a TTL above 0 the answer is not fresh, and the zone is not even
	// asked.
	victim.rrs = map[string][]dnsmessage.Resource{}
	victim.add(owner, txtRR("v=dearpost1; office=owner"))
	f.set(owner, dnsmessage.TypeTXT, answer{ad: true, ttl: 1, txt: map[string][]string{owner: {"v=dearpost1; office=owner"}}})
	before := n.count()
	if _, a, err := r.LookupTXTAnswer(ctx, owner); err != nil || a.Fresh || n.count() != before {
		t.Fatalf("an answer with a TTL of 1: %+v %v, %d queries", a, err, n.count()-before)
	}
	// The zone's servers cannot be reached.
	f.set(owner, dnsmessage.TypeTXT, answer{ad: true, ttl: zero, txt: map[string][]string{owner: {"v=dearpost1; office=owner"}}})
	n.mu.Lock()
	n.hang[netip.MustParseAddr("192.0.2.10")] = true
	delete(n.servers, netip.MustParseAddr("192.0.2.10"))
	n.mu.Unlock()
	if _, a, err := r.LookupTXTAnswer(ctx, owner); err != nil || a.Fresh || a.WalkErr == nil {
		t.Fatalf("no answer from the zone's servers: %+v %v", a, err)
	}
	n.serve("192.0.2.10", victim)

	// Negative answers: no records at the zone either, and an SOA record
	// with a TTL of 0. NXDOMAIN and NODATA are the same answer: a zone
	// signed with compact denial of existence answers the resolver, which
	// asks with the DO bit, NODATA where it answers the walk NXDOMAIN.
	gone := "none.victim.test." // does not exist at the zone
	empty := "victim.test."     // exists, without TXT records
	for _, c := range []struct {
		what, name string
		a          answer
		fresh      bool
	}{
		{"NXDOMAIN", gone, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{zero, 300}}, true},
		{"NODATA where the zone says NXDOMAIN (compact denial)", gone, answer{ad: true, negSOA: [2]uint32{zero, 300}}, true},
		{"NODATA", empty, answer{ad: true, negSOA: [2]uint32{zero, 300}}, true},
		{"NXDOMAIN where the zone says NODATA", empty, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{zero, 300}}, true},
		{"NXDOMAIN kept in a cache", gone, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{90, zero}}, false},
		{"NODATA kept in a cache", gone, answer{ad: true, negSOA: [2]uint32{90, zero}}, false},
		{"NXDOMAIN without an SOA record", gone, answer{rcode: dnsmessage.RCodeNameError, ad: true}, false},
	} {
		f.set(c.name, dnsmessage.TypeTXT, c.a)
		if _, a, err := r.LookupTXTAnswer(ctx, c.name); !notFound(err) || a.Fresh != c.fresh {
			t.Errorf("%s: %+v %v", c.what, a, err)
		}
	}
	// A negative answer for a name whose records the zone serves now.
	f.set(owner, dnsmessage.TypeTXT, answer{rcode: dnsmessage.RCodeNameError, ad: true, negSOA: [2]uint32{zero, 300}})
	if _, a, err := r.LookupTXTAnswer(ctx, owner); !notFound(err) || a.Fresh {
		t.Errorf("a negative answer for records the zone serves: %+v %v", a, err)
	}
	victim.add("_dearpost._tcp.victim.test.", &dnsmessage.SRVResource{Port: 443, Target: dnsmessage.MustNewName("office.example.")})
	f.set("_dearpost._tcp.victim.test.", dnsmessage.TypeSRV, answer{ad: true, negSOA: [2]uint32{zero, 300}})
	if _, a, err := r.LookupSRVAnswer(ctx, "dearpost", "tcp", "victim.test"); !notFound(err) || a.Fresh {
		t.Errorf("NODATA for an SRV record the zone serves: %+v %v", a, err)
	}

	// CNAME chains: the same links, to the same records.
	c := "c.victim.test."
	f.set(c, dnsmessage.TypeTXT, answer{ad: true, ttl: zero, cnameTTL: zero,
		cname: map[string]string{c: "target.other.org."},
		txt:   map[string][]string{"target.other.org.": {"v=dearpost1; office=target"}}})
	if _, a, err := r.LookupTXTAnswer(ctx, c); err != nil || !a.Fresh || !a.CNAME {
		t.Fatalf("a live chain: %+v %v", a, err)
	}
	f.set(c, dnsmessage.TypeTXT, answer{ad: true, ttl: zero, cnameTTL: zero,
		cname: map[string]string{c: "elsewhere.other.org."},
		txt:   map[string][]string{"elsewhere.other.org.": {"v=dearpost1; office=target"}}})
	if _, a, err := r.LookupTXTAnswer(ctx, c); err != nil || a.Fresh {
		t.Fatalf("a chain to another name: %+v %v", a, err)
	}
	// A chain longer than the limit is never fresh.
	long := map[string]string{}
	for i := range maxCNAMEs + 1 {
		long[fmt.Sprintf("l%d.victim.test.", i)] = fmt.Sprintf("l%d.victim.test.", i+1)
	}
	f.set("l0.victim.test.", dnsmessage.TypeTXT, answer{ad: true, ttl: zero, cnameTTL: zero, cname: long,
		txt: map[string][]string{fmt.Sprintf("l%d.victim.test.", maxCNAMEs+1): {"end"}}, negSOA: [2]uint32{zero, zero}})
	if _, a, err := r.LookupTXTAnswer(ctx, "l0.victim.test"); a.Fresh {
		t.Fatalf("a chain longer than %d links: %+v %v", maxCNAMEs, a, err)
	}

	// A resolver without a Source shows nothing fresh.
	plain, _ := New(f.udp.LocalAddr().String(), Options{})
	f.set(owner, dnsmessage.TypeTXT, answer{ad: true, ttl: zero, txt: map[string][]string{owner: {"v=dearpost1; office=owner"}}})
	if _, a, err := plain.LookupTXTAnswer(ctx, owner); err != nil || a.Fresh {
		t.Fatalf("without a Source: %+v %v", a, err)
	}
	if _, a, err := r.LookupTXTAnswer(ctx, owner); err != nil || !a.Fresh {
		t.Fatalf("the live records again: %+v %v", a, err)
	}
}

func TestSameServer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"127.0.0.1", "127.0.0.1:53", true},
		{"127.0.0.1:053", "127.0.0.1", true},
		{"localhost", "127.0.0.1", true},
		{"[::1]:53", "localhost:53", true},
		{"::ffff:127.0.0.1", "127.0.0.1", true},
		{"DNS.Example.", "dns.example:53", true},
		{"tls://1.1.1.1", "1.1.1.1:853", true},
		{"127.0.0.1:5300", "127.0.0.1", false},
		{"127.0.0.2", "127.0.0.1", false},
		{"tls://1.1.1.1", "1.1.1.1", false},
		{"", "127.0.0.1", false},
	} {
		if got := SameServer(c.a, c.b); got != c.same {
			t.Errorf("SameServer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// TestSourceAddresses: glue that points at the office's own host or
// network (loopback, link-local such as a cloud's metadata service,
// private, unspecified) is never dialed, and only public addresses pass
// by default.
func TestSourceAddresses(t *testing.T) {
	ctx := context.Background()
	n := world()
	tld := n.servers[netip.MustParseAddr("192.0.2.2")]
	d := tld.delegate("evil.test.", "a.evil.test.", "b.evil.test.", "c.evil.test.", "d.evil.test.", "e.evil.test.")
	for i, a := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "0.0.0.0", "fe80::1"} {
		d.glue[fmt.Sprintf("%c.evil.test.", 'a'+i)] = netip.MustParseAddr(a)
	}
	var mu sync.Mutex
	var dialed []string
	s := n.source("192.0.2.1")
	inner := s.dial
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, address)
		mu.Unlock()
		return inner(ctx, network, address)
	}
	if set, err := s.Lookup(ctx, "_dearpost-owner.evil.test", dnsmessage.TypeTXT); err == nil {
		t.Errorf("a zone served only at internal addresses: %+v", set)
	}
	for _, a := range dialed {
		if ap := netip.MustParseAddrPort(a); !netip.MustParsePrefix("192.0.2.0/24").Contains(ap.Addr()) {
			t.Errorf("dialed %s", a)
		}
	}
	for _, c := range []struct {
		addr   string
		public bool
	}{
		{"198.41.0.4", true}, {"2001:503:ba3e::2:30", true}, {"8.8.8.8", true}, {"2606:4700::1111", true}, {"::ffff:8.8.8.8", true},
		{"127.0.0.1", false}, {"::1", false}, {"169.254.169.254", false}, {"fe80::1", false}, {"10.0.0.1", false},
		{"172.16.5.4", false}, {"192.168.1.1", false}, {"fd00::1", false}, {"0.0.0.0", false}, {"::", false},
		{"0.1.2.3", false}, {"100.64.0.1", false}, {"192.0.0.8", false}, {"192.0.2.1", false}, {"198.18.0.1", false},
		{"198.51.100.1", false}, {"203.0.113.1", false}, {"240.0.0.1", false}, {"255.255.255.255", false},
		{"224.0.0.1", false}, {"ff02::1", false}, {"2001:db8::1", false}, {"3fff::1", false}, {"64:ff9b:1::1", false},
		{"100::1", false}, {"::ffff:127.0.0.1", false}, {"::ffff:10.0.0.1", false},
	} {
		if got := PublicAddr(netip.MustParseAddr(c.addr)); got != c.public {
			t.Errorf("PublicAddr(%s) = %v", c.addr, got)
		}
	}
}

// TestSourceAAReferral: a parent server that sets the AA bit on its
// referrals is followed down to the zone's servers; read as an answer, it
// would say that no name below it has records.
func TestSourceAAReferral(t *testing.T) {
	ctx := context.Background()
	n := world()
	tld := n.servers[netip.MustParseAddr("192.0.2.2")]
	honest := *tld
	tld.lie = func(q dnsmessage.Question) *dnsmessage.Message {
		m := honest.answer(q)
		m.Authoritative = true
		return m
	}
	set, err := n.source("192.0.2.1").Lookup(ctx, "_dearpost-owner.victim.test", dnsmessage.TypeTXT)
	if err != nil || len(set.Records) != 2 {
		t.Fatalf("through a referral with the AA bit: %+v %v", set, err)
	}
	// The parent's own names are still answered with authority.
	if set, err := n.source("192.0.2.1").Lookup(ctx, "none.test", dnsmessage.TypeTXT); err != nil || !set.NXDomain {
		t.Fatalf("a name of the parent zone: %+v %v", set, err)
	}
}

// TestSourceFamilies: a host that reaches only IPv6, or only IPv4, still
// walks from 13 root servers of each family, and the servers it cannot
// reach are passed over without counting as those tried.
func TestSourceFamilies(t *testing.T) {
	ctx := context.Background()
	for _, off := range []int{4, 6} {
		n := newFakeNet()
		root := newZone(".")
		root.add(".", &testSOA)
		var roots []string
		for i := range 13 {
			v4, v6 := fmt.Sprintf("192.0.2.%d", 100+i), fmt.Sprintf("2001:db8::%d", 100+i)
			n.serve(v4, root)
			n.serve(v6, root)
			roots = append(roots, v4, v6)
		}
		d := root.delegate("test.", "a.ns.test.", "b.ns.test.")
		d.glue["a.ns.test."], d.glue["b.ns.test."] = netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::2")
		tld := newZone("test.")
		n.serve("192.0.2.2", tld)
		n.serve("2001:db8::2", tld)
		d = tld.delegate("victim.test.", "a.victim.test.", "b.victim.test.")
		d.glue["a.victim.test."], d.glue["b.victim.test."] = netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::10")
		victim := newZone("victim.test.")
		victim.add("_dearpost-owner.victim.test.", txtRR("v=dearpost1"))
		n.serve("192.0.2.10", victim)
		n.serve("2001:db8::10", victim)
		s := n.source(roots...)
		var mu sync.Mutex
		dials := 0
		inner := s.dial
		s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dials++
			mu.Unlock()
			if a := netip.MustParseAddrPort(address).Addr(); a.Is4() == (off == 4) {
				return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ENETUNREACH}
			}
			return inner(ctx, network, address)
		}
		for i := range 20 {
			set, err := s.Lookup(ctx, "_dearpost-owner.victim.test", dnsmessage.TypeTXT)
			if err != nil || len(set.Records) != 1 {
				t.Fatalf("IPv%d unreachable, lookup %d: %+v %v", off, i, set, err)
			}
		}
		// Once a family shows it has no route, a walk does not try it again.
		if dials > 20*(3+2) {
			t.Errorf("IPv%d unreachable: %d dials for 20 lookups of 3 steps", off, dials)
		}
	}
}
