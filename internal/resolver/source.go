package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A Source asks the name servers of a zone themselves what they serve for
// a name now. It finds them by walking down from the root servers, one
// referral at a time, and keeps nothing from one lookup to the next. It
// does not validate DNSSEC: the counting resolver does. It shows whether
// what the resolver answered is what the zone serves at that moment, so
// that an answer from a cache anywhere on the resolver's path (its own, a
// forwarder's, a stub's) does not count unless it is still true.
//
// Every query goes over TCP, so nobody off the path can forge an answer,
// and is bounded: a few servers tried at each step, a deadline for each
// query, a limited number of referrals, of nested walks for name servers
// without glue, and of queries for one lookup. A server that has not
// answered within a second does not hold up the step: the next one is
// asked meanwhile, and the first answer the walk can use is taken. A
// referral must lead strictly further down toward the name asked, so a
// server that lies in its referrals cannot send the walk in circles or
// sideways. Only public unicast addresses are asked: a zone cannot point
// the walk at the office's own host or network.
//
// The servers of a step are asked IPv4 and IPv6 in turn, so a host that
// reaches only one of them still walks; a server that cannot be reached
// at all (no route to its network or to it) is passed over without
// counting as one of those tried.
type Source struct {
	roots        []netip.Addr
	port         uint16
	dial         func(ctx context.Context, network, address string) (net.Conn, error)
	allow        func(netip.Addr) bool
	queryTimeout time.Duration
	hedge        time.Duration // after which the next server of a step is asked as well
}

// SourceOptions adjust where a Source starts and how it connects.
type SourceOptions struct {
	// Roots are the addresses of the root servers; the IANA root hints if
	// empty.
	Roots []netip.Addr
	// Port of every name server; 53 if 0.
	Port uint16
	// Dial connects to a name server; a net.Dialer if nil.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// AllowAddress, for tests only, says which addresses may be asked;
	// PublicAddr if nil. No flag of the office sets it.
	AllowAddress func(netip.Addr) bool
}

const (
	sourceQueryTimeout = 3 * time.Second
	sourceHedge        = time.Second // a TCP query takes two round trips, well under this
	sourceMaxQueries   = 40          // for one lookup, nested walks included
	sourceMaxReferrals = 12          // in one walk from the root
	sourceMaxDepth     = 2           // of walks for the addresses of name servers without glue
	sourceServersTried = 4           // at each step
)

// rootHints are the addresses of the 13 root servers, from
// https://www.internic.net/domain/named.root.
var rootHints = func() []netip.Addr {
	var out []netip.Addr
	for _, a := range []string{
		"198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4",
		"198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33",
		"2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c", "2001:500:2d::d", "2001:500:a8::e", "2001:500:2f::f",
		"2001:500:12::d0d", "2001:500:1::53", "2001:7fe::53", "2001:503:c27::2:30", "2001:7fd::1", "2001:500:9f::42", "2001:dc3::35",
	} {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}()

// NewSource returns a Source.
func NewSource(opt SourceOptions) *Source {
	s := &Source{roots: opt.Roots, port: opt.Port, dial: opt.Dial, allow: opt.AllowAddress, queryTimeout: sourceQueryTimeout, hedge: sourceHedge}
	if s.allow == nil {
		s.allow = PublicAddr
	}
	if len(s.roots) == 0 {
		s.roots = rootHints
	}
	if s.port == 0 {
		s.port = 53
	}
	if s.dial == nil {
		var d net.Dialer
		s.dial = d.DialContext
	}
	return s
}

// notPublic are the special-purpose blocks (IANA registries) that the
// standard library does not leave out of global unicast and that reach no
// name server on the Internet, with the deprecated IPv4-compatible (::/96)
// and site-local (fec0::/10) blocks.
var notPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "3fff::/20",
		"::/96", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// PublicAddr reports whether a is a public unicast address: not loopback,
// link-local, private, unspecified, multicast, shared, reserved or for
// documentation. The walk asks name servers only at such addresses, so
// glue cannot point it at the office's host, its network or a cloud's
// metadata service.
func PublicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	// An address of the NAT64 well-known prefix (RFC 6052) or of 6to4
	// (RFC 3056) reaches the IPv4 address inside it, so it is public only
	// if that is.
	b := a.As16()
	switch {
	case nat64Prefix.Contains(a):
		return PublicAddr(netip.AddrFrom4([4]byte(b[12:16])))
	case sixToFourPrefix.Contains(a):
		return PublicAddr(netip.AddrFrom4([4]byte(b[2:6])))
	}
	return true
}

var (
	nat64Prefix     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourPrefix = netip.MustParsePrefix("2002::/16")
)

// RRSet is what a lookup found, in a form two lookups compare by: the
// CNAME records followed and the records of the type asked for.
type RRSet struct {
	Chain    []string // "owner. target." for each CNAME followed, in order
	Records  []string // the records found, as canonical text, sorted
	NXDomain bool     // no records: the last name does not exist (else it has none of the type)
}

// Equal reports whether a and b found the same: the same CNAME chain and
// the same records. Two lookups that find no records found the same
// whether the last name does not exist (NXDOMAIN) or has no records of the
// type (NODATA): both are "not found" to whoever asked. A zone signed with
// compact denial of existence, as Cloudflare signs, answers NODATA to a
// validating resolver, which asks with the DO bit, and NXDOMAIN to a walk,
// which does not; the two are the same answer.
func (a RRSet) Equal(b RRSet) bool {
	return slices.Equal(a.Chain, b.Chain) && slices.Equal(a.Records, b.Records)
}

// recordText is the canonical text of a record's data: the strings of a
// TXT record quoted, names in lower case with a final dot.
func recordText(body dnsmessage.ResourceBody) string {
	switch b := body.(type) {
	case *dnsmessage.TXTResource:
		q := make([]string, len(b.TXT))
		for i, s := range b.TXT {
			q[i] = strconv.Quote(s)
		}
		return strings.Join(q, " ")
	case *dnsmessage.SRVResource:
		return fmt.Sprintf("%d %d %d %s", b.Priority, b.Weight, b.Port, canonical(b.Target.String()))
	case *dnsmessage.AResource:
		return netip.AddrFrom4(b.A).String()
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(b.AAAA).String()
	case *dnsmessage.SOAResource:
		return fmt.Sprintf("%s %s %d %d %d %d %d", canonical(b.NS.String()), canonical(b.MBox.String()), b.Serial, b.Refresh, b.Retry, b.Expire, b.MinTTL)
	case *dnsmessage.NSResource:
		return canonical(b.NS.String())
	}
	return body.GoString()
}

// follow follows the CNAME records of answers from qname, at most
// maxCNAMEs of them, and returns the links followed, the records of type
// typ owned by the last name and the largest TTL of them all. ok is false
// if the chain goes on past maxCNAMEs links or comes back to a name.
func follow(answers []dnsmessage.Resource, qname string, typ dnsmessage.Type) (chain []string, last string, recs []dnsmessage.Resource, ttl uint32, ok bool) {
	targets := map[string]dnsmessage.Resource{}
	for _, rr := range answers {
		if rr.Header.Type == dnsmessage.TypeCNAME && rr.Header.Class == dnsmessage.ClassINET {
			owner := canonical(rr.Header.Name.String())
			if _, dup := targets[owner]; !dup {
				targets[owner] = rr
			}
		}
	}
	last = qname
	seen := map[string]bool{qname: true}
	for {
		rr, more := targets[last]
		if !more {
			break
		}
		to := canonical(rr.Body.(*dnsmessage.CNAMEResource).CNAME.String())
		if seen[to] || len(chain) == maxCNAMEs {
			return chain, last, nil, ttl, false
		}
		chain = append(chain, last+" "+to)
		ttl = max(ttl, rr.Header.TTL)
		seen[to], last = true, to
	}
	for _, rr := range answers {
		if rr.Header.Type == typ && rr.Header.Class == dnsmessage.ClassINET && canonical(rr.Header.Name.String()) == last {
			recs = append(recs, rr)
			ttl = max(ttl, rr.Header.TTL)
		}
	}
	return chain, last, recs, ttl, true
}

// texts returns the canonical text of records, sorted.
func texts(recs []dnsmessage.Resource) []string {
	out := make([]string, len(recs))
	for i, rr := range recs {
		out[i] = recordText(rr.Body)
	}
	sort.Strings(out)
	return out
}

// inZone reports whether name is zone or below it.
func inZone(name, zone string) bool {
	return zone == "." || name == zone || strings.HasSuffix(name, "."+zone)
}

// Lookup asks the name servers of name's zone for its records of type
// typ, following CNAME records into other zones.
func (s *Source) Lookup(ctx context.Context, name string, typ dnsmessage.Type) (RRSet, error) {
	w := &walk{s: s}
	var set RRSet
	qname := canonical(name)
	seen := map[string]bool{qname: true}
	for {
		st, err := w.resolve(ctx, qname, typ, 0)
		if err != nil {
			return RRSet{}, err
		}
		set.Chain = append(set.Chain, st.chain...)
		if len(set.Chain) > maxCNAMEs {
			return RRSet{}, errors.New("resolver: a CNAME chain too long to follow")
		}
		if st.next == "" {
			set.Records, set.NXDomain = st.records, st.nx
			return set, nil
		}
		if seen[st.next] {
			return RRSet{}, errors.New("resolver: a CNAME loop")
		}
		seen[st.next], qname = true, st.next
	}
}

type walk struct {
	s       *Source
	queries int
	// down marks an address family this host has no route to (IPv4, IPv6),
	// learned from a dial in this walk; its servers are passed over.
	down [2]bool
}

// step is what the name servers of one zone answered.
type step struct {
	chain   []string
	records []string
	nx      bool
	next    string // a CNAME target out of the zone, to look up next
}

// resolve walks from the root to the servers of qname's zone and returns
// their answer.
func (w *walk) resolve(ctx context.Context, qname string, typ dnsmessage.Type, depth int) (step, error) {
	servers, zone := w.s.roots, "."
	var spare []string // the zone's name servers given without glue
	for range sourceMaxReferrals + 1 {
		// What the answer that ask takes says; each answer read sets
		// both, so one it rejected leaves nothing behind.
		var st *step
		var child string
		var ns []string
		use := func(m *dnsmessage.Message) error {
			st, child, ns = nil, "", nil
			// A server of the parent that sets the AA bit on a referral,
			// as a few wrongly do, is followed down like any referral.
			// Read as an authoritative answer it would be NODATA for every
			// name below the cut, the same as a negative answer that a
			// cache kept from an earlier state of the zone (RRSet.Equal).
			if m.Authoritative && !delegates(m, zone) {
				a, err := answerStep(m, qname, zone, typ)
				if err == nil {
					st = &a
				}
				return err
			}
			var err error
			child, ns, err = referral(m, qname, zone)
			return err
		}
		m, err := w.ask(ctx, servers, qname, typ, use)
		if err != nil && len(spare) > 0 && ctx.Err() == nil {
			// None of the servers with glue answered: the others, on
			// networks of their own, may.
			if addrs, aerr := w.addresses(ctx, spare, depth+1); aerr == nil {
				m, err = w.ask(ctx, addrs, qname, typ, use)
			}
		}
		if err != nil {
			return step{}, err
		}
		if st != nil {
			return *st, nil
		}
		addrs := glue(m, ns)
		spare = nil
		if len(addrs) == 0 {
			if addrs, err = w.addresses(ctx, ns, depth+1); err != nil {
				return step{}, err
			}
		} else {
			spare = unglued(m, ns)
		}
		servers, zone = addrs, child
	}
	return step{}, errors.New("resolver: too many referrals")
}

// answerStep reads an authoritative answer of the servers of zone. Of its
// records only those in the zone are taken. A CNAME chain that ends
// without records is followed by a walk of its own to the servers of its
// target, which may be in another zone or in one delegated from this one.
func answerStep(m *dnsmessage.Message, qname, zone string, typ dnsmessage.Type) (step, error) {
	if m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError {
		return step{}, fmt.Errorf("resolver: a name server answered %v", m.RCode)
	}
	var in []dnsmessage.Resource
	for _, rr := range m.Answers {
		if inZone(canonical(rr.Header.Name.String()), zone) {
			in = append(in, rr)
		}
	}
	chain, last, recs, _, ok := follow(in, qname, typ)
	if !ok {
		return step{}, errors.New("resolver: a CNAME chain too long to follow")
	}
	st := step{chain: chain, records: texts(recs)}
	switch {
	case len(recs) > 0:
	case last != qname:
		st.next = last
	case m.RCode == dnsmessage.RCodeNameError:
		st.nx = true
	}
	return st, nil
}

// delegates reports whether m has the shape of a referral from zone: no
// answers, and NS records in the authority section for a zone below it.
func delegates(m *dnsmessage.Message, zone string) bool {
	if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
		return false
	}
	for _, rr := range m.Authorities {
		if rr.Header.Type == dnsmessage.TypeNS && rr.Header.Class == dnsmessage.ClassINET {
			if owner := canonical(rr.Header.Name.String()); owner != zone && inZone(owner, zone) {
				return true
			}
		}
	}
	return false
}

// referral checks that m sends the walk from zone one step down toward
// qname, and returns the zone it sends it to and that zone's name servers.
func referral(m *dnsmessage.Message, qname, zone string) (string, []string, error) {
	if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
		return "", nil, errors.New("resolver: a name server answered without authority")
	}
	var child string
	var ns []string
	for _, rr := range m.Authorities {
		if rr.Header.Type != dnsmessage.TypeNS || rr.Header.Class != dnsmessage.ClassINET {
			continue
		}
		owner := canonical(rr.Header.Name.String())
		if child != "" && owner != child {
			return "", nil, errors.New("resolver: a referral to several zones")
		}
		child = owner
		ns = append(ns, canonical(rr.Body.(*dnsmessage.NSResource).NS.String()))
	}
	switch {
	case child == "":
		return "", nil, errors.New("resolver: a name server answered neither with authority nor with a referral")
	case child == zone || !inZone(child, zone):
		return "", nil, errors.New("resolver: a referral that does not lead down from the zone")
	case !inZone(qname, child):
		return "", nil, errors.New("resolver: a referral that does not lead toward the name")
	}
	return child, ns, nil
}

// glue returns the addresses that m gives for the name servers ns. The
// parent zone decides where its child is served anyway, and nothing is
// kept beyond this walk, so its glue is taken as it is.
func glue(m *dnsmessage.Message, ns []string) []netip.Addr {
	var out []netip.Addr
	for _, rr := range m.Additionals {
		if rr.Header.Class != dnsmessage.ClassINET || !slices.Contains(ns, canonical(rr.Header.Name.String())) {
			continue
		}
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(b.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(b.AAAA))
		}
	}
	return out
}

// unglued returns the name servers of ns that m gives no address for.
func unglued(m *dnsmessage.Message, ns []string) []string {
	var out []string
	for _, name := range ns {
		if !slices.ContainsFunc(m.Additionals, func(rr dnsmessage.Resource) bool {
			return rr.Header.Class == dnsmessage.ClassINET && canonical(rr.Header.Name.String()) == name &&
				(rr.Header.Type == dnsmessage.TypeA || rr.Header.Type == dnsmessage.TypeAAAA)
		}) {
			out = append(out, name)
		}
	}
	return out
}

// addresses looks up the addresses of the name servers ns, by walks of
// their own, until one of them has any.
func (w *walk) addresses(ctx context.Context, ns []string, depth int) ([]netip.Addr, error) {
	if depth > sourceMaxDepth {
		return nil, errors.New("resolver: name servers without glue, too deep")
	}
	ns = slices.Clone(ns)
	mrand.Shuffle(len(ns), func(i, j int) { ns[i], ns[j] = ns[j], ns[i] })
	err := errors.New("resolver: no address for the name servers")
	for _, name := range ns[:min(len(ns), sourceServersTried)] {
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			st, rerr := w.resolve(ctx, name, typ, depth)
			if rerr != nil {
				err = rerr
				if ctx.Err() != nil || w.queries >= sourceMaxQueries {
					return nil, err
				}
				continue
			}
			var out []netip.Addr
			for _, t := range st.records {
				if a, perr := netip.ParseAddr(t); perr == nil {
					out = append(out, a)
				}
			}
			if len(out) > 0 {
				return out, nil
			}
		}
	}
	return nil, err
}

// ask sends the question to servers, IPv4 and IPv6 in turn, until one
// gives an answer that use takes. At most sourceServersTried of them are
// tried; a server this host cannot reach (no route to it or to its
// network) is passed over without counting, and a family with no route is
// left out for the rest of the walk. It asks the next server when one
// fails, or when it has not answered within the hedge delay while still
// waiting for it, so a server that never answers costs a second, not the
// query timeout. Only addresses the Source allows are asked. The answers
// are read here, one at a time, so use needs no locking.
func (w *walk) ask(ctx context.Context, servers []netip.Addr, qname string, typ dnsmessage.Type, use func(*dnsmessage.Message) error) (*dnsmessage.Message, error) {
	var fams [2][]netip.Addr
	for _, a := range servers {
		if a = a.Unmap(); w.s.allow(a) {
			fams[family(a)] = append(fams[family(a)], a)
		}
	}
	for _, f := range fams {
		mrand.Shuffle(len(f), func(i, j int) { f[i], f[j] = f[j], f[i] })
	}
	var order []netip.Addr
	for i := range max(len(fams[0]), len(fams[1])) {
		for _, f := range fams {
			if i < len(f) {
				order = append(order, f[i])
			}
		}
	}
	qctx, cancel := context.WithCancel(ctx)
	defer cancel() // the queries still running stop
	type result struct {
		addr netip.Addr
		m    *dnsmessage.Message
		err  error
	}
	results := make(chan result, len(order)) // never blocks a query left behind
	err := errors.New("resolver: no name server to ask")
	running, tried := 0, 0
	start := func() bool {
		for len(order) > 0 && w.down[family(order[0])] {
			order = order[1:]
		}
		if len(order) == 0 || tried >= sourceServersTried || ctx.Err() != nil {
			return false
		}
		if w.queries >= sourceMaxQueries {
			err, order = errors.New("resolver: too many queries for one lookup"), nil
			return false
		}
		w.queries++
		tried++
		a := order[0]
		order = order[1:]
		running++
		go func() {
			m, qerr := w.s.query(qctx, a, qname, typ)
			results <- result{a, m, qerr}
		}()
		return true
	}
	start()
	hedge := time.NewTimer(w.s.hedge)
	defer hedge.Stop()
	for running > 0 {
		select {
		case <-hedge.C:
			if start() {
				hedge.Reset(w.s.hedge)
			}
		case r := <-results:
			running--
			if r.err == nil {
				if r.err = use(r.m); r.err == nil {
					return r.m, nil
				}
			} else if unreachable(r.err) {
				tried--
				if errors.Is(r.err, syscall.ENETUNREACH) || errors.Is(r.err, syscall.EADDRNOTAVAIL) {
					w.down[family(r.addr)] = true
				}
			}
			err = r.err
			if start() {
				hedge.Reset(w.s.hedge)
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, err
}

// family is 0 for an IPv4 address and 1 for IPv6.
func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// unreachable reports whether a query failed because this host has no
// route to the server or to its network, or no address of its family to
// send from: nothing was sent.
func unreachable(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

// query asks one name server one question over TCP, without recursion.
func (s *Source) query(ctx context.Context, server netip.Addr, qname string, typ dnsmessage.Type) (*dnsmessage.Message, error) {
	ctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()
	name, err := dnsmessage.NewName(qname)
	if err != nil {
		return nil, err
	}
	q := dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id})
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(udpSize, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	c, err := s.dial(ctx, "tcp", netip.AddrPortFrom(server, s.port).String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	if !matches(resp, id, q) {
		return nil, errors.New("resolver: an answer that does not match the query")
	}
	m := new(dnsmessage.Message)
	if err := m.Unpack(resp); err != nil {
		return nil, err
	}
	return m, nil
}
