// Package resolver asks one recursive DNS resolver for the TXT and SRV
// records that delegate a hosted domain (PROTOCOL.md, section 5.3), and
// tells whether its answers may count toward changing who holds a domain:
// whether it validates DNSSEC and keeps nothing in its cache.
//
// A validating resolver answers SERVFAIL for a signed zone that does not
// validate, so its other answers are either validated or provably from an
// unsigned zone. Its AD bit is believed only as far as the path to it is
// trusted: run it on the same host, or reach it over TLS ("tls://"). A
// resolver reached in plaintext over the network is refused unless the
// operator allows it, since anyone on the path can set the AD bit.
//
// Every lookup also tells how it was answered (Answer): the largest TTL of
// the records it was made of, whether it was validated, whether it went
// through a CNAME, and whether it is shown to be fresh. A resolver without
// a cache answers every record with a TTL of 0: it fetched it from the
// zone's servers for this query. A record with a longer TTL may have been
// fetched earlier, for a lookup someone else made happen at a time they
// chose (by a CNAME of their own that leads to it, or by a slow answer the
// resolver finished after its client gave up), so an answer with any such
// record must not count.
//
// A TTL of 0 shows only that this resolver kept nothing. If it forwards
// its queries, or a stub sits in front of a zone, a cache further on can
// answer with a TTL of 0 too. So an answer is fresh (Answer.Fresh) only
// if, besides having a TTL of 0, it is what the zone's own name servers
// serve right now, record for record: a Source asks them directly, found
// by a walk of its own from the root servers. An answer some cache kept
// from an earlier state of the zone differs from it, and the resolver
// still validates what the Source does not.
package resolver

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	udpSize    = 1232 // EDNS0 payload size that avoids fragmentation
	probeGood  = time.Hour
	probeBad   = time.Minute
	probeQuery = 20 * time.Second // a resolver without a cache resolves the broken name slowly
	// probeWalkFailures probes in a row whose walk from the root servers
	// failed make the verdict bad: the office cannot show any answer fresh.
	probeWalkFailures = 3
	queryTimeout      = 5 * time.Second
	maxCNAMEs         = 8
	// sourceLookupTimeout bounds the walk that shows an answer fresh.
	sourceLookupTimeout = 10 * time.Second
)

// DefaultBrokenName is a name whose DNSSEC signatures are deliberately
// broken, kept so for testing resolvers: a validating resolver answers
// SERVFAIL for it.
const DefaultBrokenName = "dnssec-failed.org"

// Options adjust how a Resolver is reached and probed.
type Options struct {
	// Insecure allows a resolver reached in plaintext over the network.
	Insecure bool
	// BrokenName is a name with deliberately broken DNSSEC signatures for
	// the probe; DefaultBrokenName if empty.
	BrokenName string
	// Now is the clock; time.Now if nil.
	Now func() time.Time
	// Source asks the zones' own name servers whether an answer is fresh.
	// Without one no answer is fresh and the resolver does not count.
	Source *Source
	// Log receives what the probe finds about the walk; nothing if nil.
	Log *slog.Logger
}

// Answer tells how the resolver answered a lookup.
type Answer struct {
	// TTL is the largest TTL of the records the answer was made of: the
	// CNAME chain and the records found, or for a negative answer the
	// chain and the SOA record in the authority section, by that record's
	// own TTL (a cache counts it down; its minimum field does not change).
	// Above 0, the resolver kept some of them in a cache.
	TTL time.Duration
	// Authenticated: the resolver set the AD bit, so the answer was
	// validated by DNSSEC (as far as the path to the resolver is trusted).
	Authenticated bool
	// CNAME: the answer went through a CNAME record.
	CNAME bool
	// Fresh: the answer is shown to be what the zone's name servers serve
	// now. Every TTL in it is 0, it says how long it may be kept (a
	// negative answer has an SOA record), its CNAME chain is at most
	// maxCNAMEs links long, and the Source found the same CNAME chain and
	// the same records (RRSet.Equal): for a negative answer none, whether
	// the name does not exist or has no records of the type.
	Fresh bool
	// WalkErr: the walk that was to show the answer fresh failed (the
	// zone's name servers did not answer over TCP in time, or the walk
	// went past its bounds), so the answer is not fresh. Nil if the walk
	// found what it found, or did not run.
	WalkErr error
}

// Resolver sends queries to one recursive resolver.
type Resolver struct {
	addr   string
	tls    *tls.Config // nil: UDP, then TCP if the answer is truncated
	broken string
	now    func() time.Time
	probeQ time.Duration // how long a probe waits for each answer
	source *Source
	log    *slog.Logger

	mu        sync.Mutex
	verdict   bool          // of the last probe that reached one
	decided   time.Time     // when; zero: no probe has reached a verdict yet
	tried     time.Time     // when the last probe ended, with a verdict or not
	probing   chan struct{} // closed when the running probe ends; nil if none runs
	walkFails int           // probes in a row whose walk failed
	// unanswered: the last probe got no answer from the resolver at all
	// (the connection refused, or nothing came back in time).
	unanswered bool
}

// New parses a resolver address: "host:port" or "host" (port 53) over UDP
// and TCP, or "tls://host:port" or "tls://host" (port 853) over TLS. The
// TLS certificate must be valid for host. A plaintext resolver must be on
// this host (a loopback address or localhost) unless opt.Insecure.
func New(spec string, opt Options) (*Resolver, error) {
	r := &Resolver{now: opt.Now, broken: opt.BrokenName, probeQ: probeQuery, source: opt.Source, log: opt.Log}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.broken == "" {
		r.broken = DefaultBrokenName
	}
	if _, err := dnsmessage.NewName(canonical(r.broken)); err != nil || strings.Trim(r.broken, ".") == "" {
		return nil, fmt.Errorf("resolver: bad name for the validation probe %q", r.broken)
	}
	host, port, useTLS, err := parseSpec(spec)
	if err != nil {
		return nil, err
	}
	if !useTLS && !opt.Insecure && isDockerDNS(host) {
		return nil, fmt.Errorf("resolver: %q is Docker's embedded DNS, which forwards in plaintext to the host's resolvers; run a validating resolver for the office, reach one with tls://, or allow it explicitly", spec)
	}
	if !useTLS && !opt.Insecure && !loopback(host) {
		return nil, fmt.Errorf("resolver: %q is reached in plaintext over the network, where anyone on the path can set the AD bit; run it on this host, reach it with tls://, or allow it explicitly", spec)
	}
	r.addr = net.JoinHostPort(host, port)
	if useTLS {
		r.tls = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	}
	return r, nil
}

// parseSpec splits a resolver address into host, port and whether it is
// reached over TLS.
func parseSpec(spec string) (host, port string, useTLS bool, err error) {
	rest, useTLS := strings.CutPrefix(spec, "tls://")
	host, port, err = net.SplitHostPort(rest)
	if err != nil {
		host, port = strings.Trim(rest, "[]"), "53"
		if useTLS {
			port = "853"
		}
	}
	pn, perr := strconv.Atoi(port)
	if perr != nil || pn < 1 || pn > 65535 || host == "" || strings.ContainsAny(host, "/ ") {
		return "", "", false, fmt.Errorf("resolver: bad address %q", spec)
	}
	return host, strconv.Itoa(pn), useTLS, nil
}

// hostKeys returns the forms a host is compared by: an IP address in its
// canonical form, localhost as the loopback addresses, a name in lower
// case without a final dot.
func hostKeys(host string) []string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return []string{"127.0.0.1", "::1"}
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return []string{a.WithZone("").Unmap().String()}
	}
	return []string{host}
}

// SameServer reports whether two resolver addresses (as New takes them)
// may name the same server: the same port, and the same host however it
// is written.
func SameServer(a, b string) bool {
	ha, pa, _, err := parseSpec(a)
	if err != nil {
		return false
	}
	hb, pb, _, err := parseSpec(b)
	if err != nil || pa != pb {
		return false
	}
	for _, x := range hostKeys(ha) {
		for _, y := range hostKeys(hb) {
			if x == y {
				return true
			}
		}
	}
	return false
}

// dockerDNS is the address of Docker's embedded DNS server in containers
// on user-defined networks. It is a loopback address, but it forwards
// queries in plaintext to the host's resolvers.
var dockerDNS = netip.MustParseAddr("127.0.0.11")

func isDockerDNS(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap() == dockerDNS
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// LookupTXT returns the TXT records of name, each record's strings joined,
// like net.Resolver.
func (r *Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	out, _, err := r.LookupTXTAnswer(ctx, name)
	return out, err
}

// LookupTXTAnswer is LookupTXT that also tells how the lookup was
// answered, for a negative answer too.
func (r *Resolver) LookupTXTAnswer(ctx context.Context, name string) ([]string, Answer, error) {
	var out []string
	a, err := r.lookup(ctx, name, dnsmessage.TypeTXT, func(b dnsmessage.ResourceBody) {
		out = append(out, strings.Join(b.(*dnsmessage.TXTResource).TXT, ""))
	})
	return out, a, err
}

// LookupSRV returns the SRV records of _service._proto.name, ordered by
// priority and weight, like net.Resolver.
func (r *Resolver) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	out, _, err := r.LookupSRVAnswer(ctx, service, proto, name)
	return canonical("_" + service + "._" + proto + "." + name), out, err
}

// LookupSRVAnswer is LookupSRV that also tells how the lookup was
// answered, for a negative answer too.
func (r *Resolver) LookupSRVAnswer(ctx context.Context, service, proto, name string) ([]*net.SRV, Answer, error) {
	target := "_" + service + "._" + proto + "." + name
	var out []*net.SRV
	a, err := r.lookup(ctx, target, dnsmessage.TypeSRV, func(b dnsmessage.ResourceBody) {
		s := b.(*dnsmessage.SRVResource)
		out = append(out, &net.SRV{Target: s.Target.String(), Port: s.Port, Priority: s.Priority, Weight: s.Weight})
	})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Weight > out[j].Weight
	})
	return out, a, err
}

// Counts reports whether the resolver's answers may count toward changing
// who holds a domain: whether it validates DNSSEC and keeps nothing in its
// cache. A probe checks that it sets the AD bit on the signed root zone's
// DNSKEY records with a TTL of 0 (they have a TTL of two days, so a
// resolver with a cache shows itself; BIND keeps the root SOA record that
// comes with a validated negative answer for its full TTL whatever its
// max-cache-ttl, so the SOA record would fail every probe after the
// first); that it answers a name that does not exist
// (a random label under the root) validated and with an SOA record with a
// TTL of 0, so it keeps no negative answers either; that it answers
// SERVFAIL for a name whose signatures are deliberately broken (a resolver
// that sets the AD bit without validating does not); and that the Source
// reaches the root servers, so that answers can be shown fresh at all.
//
// One probe runs at a time, apart from the caller's deadline: again an
// hour after a good verdict, a minute after a bad one. A probe that
// reaches no verdict (a timeout, the resolver unreachable, the walk
// failing) keeps the last one, so a slow moment of the resolver does not
// count as a resolver that stopped validating; it is tried again after a
// minute. Once the walk has failed in probeWalkFailures probes in a row,
// the verdict is bad: the office cannot reach the root servers over TCP,
// so it could not show an answer fresh. That is logged as an error, and
// the next probe whose walk succeeds ends it. Counts waits for a probe
// only while there is no good verdict, and no longer than ctx allows; it
// then answers with the last verdict, false if there is none.
func (r *Resolver) Counts(ctx context.Context) bool {
	r.mu.Lock()
	now := r.now()
	keep := probeBad
	if r.verdict {
		keep = probeGood
	}
	// A probe that reached no verdict is tried again after probeBad, like
	// a bad verdict; keep is never shorter.
	due := r.decided.IsZero() || now.Sub(r.decided) >= keep
	if due && r.probing == nil && now.Sub(r.tried) >= probeBad {
		r.probing = make(chan struct{})
		go r.probe(r.probing)
	}
	wait, v := r.probing, r.verdict
	r.mu.Unlock()
	if wait == nil || v {
		return v
	}
	select {
	case <-wait:
	case <-ctx.Done():
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.verdict
}

func (r *Resolver) probe(done chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*r.probeQ)
	defer cancel()
	v, err := r.runProbe(ctx)
	r.mu.Lock()
	r.tried = r.now()
	var walkErr *probeWalkError
	switch {
	case errors.As(err, &walkErr):
		r.walkFails++
		r.log.Error("the walk from the root servers failed in the probe of the counting DNS resolver; the office needs outbound TCP to port 53 of the root servers and of the zones' name servers",
			"in_a_row", r.walkFails, "err", walkErr.err)
		if r.walkFails >= probeWalkFailures {
			if r.verdict || r.decided.IsZero() {
				r.log.Error("hosted domain checks no longer count: the walk from the root servers failed in every recent probe, so no answer can be shown fresh", "probes", r.walkFails)
			}
			r.verdict, r.decided = false, r.tried
		}
	case err == nil:
		switch {
		case r.walkFails >= probeWalkFailures && v:
			r.log.Info("the walk from the root servers works again; hosted domain checks count", "after_failed_probes", r.walkFails)
		case v && !r.verdict:
			r.log.Info("the counting DNS resolver validates DNSSEC and keeps nothing in its cache; hosted domain checks count")
		}
		r.walkFails = 0
		r.verdict, r.decided = v, r.tried
	}
	r.unanswered = err != nil && walkErr == nil
	r.probing = nil
	r.mu.Unlock()
	close(done)
}

// AtStart probes the resolver when the office starts, at the same time
// as the resolver may be starting: while a probe gets no answer from it
// at all (the connection refused, or nothing back in time), it probes
// again a second later, until ctx ends. It returns the verdict, and
// whether a probe got an answer before ctx ended.
func (r *Resolver) AtStart(ctx context.Context) (counts, answered bool) {
	for {
		r.mu.Lock()
		if r.probing == nil {
			r.probing = make(chan struct{})
			go r.probe(r.probing)
		}
		wait := r.probing
		r.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			// The probe goes on; what it finds counts from then on.
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.verdict, false
		}
		r.mu.Lock()
		counts, answered = r.verdict, !r.unanswered
		r.mu.Unlock()
		if answered {
			return counts, true
		}
		t := time.NewTimer(time.Second)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return counts, false
		}
	}
}

// probeWalkError is a probe that could not walk from the root servers.
type probeWalkError struct{ err error }

func (e *probeWalkError) Error() string {
	return "resolver: the root servers are not reached: " + fmt.Sprint(e.err)
}

// runProbe returns the verdict of one probe, or an error if it reached
// none.
func (r *Resolver) runProbe(ctx context.Context) (bool, error) {
	if r.source == nil {
		return false, nil
	}
	h, p, err := r.exchange(ctx, ".", typeDNSKEY, r.probeQ)
	if err != nil {
		return false, err
	}
	if h.RCode != dnsmessage.RCodeSuccess || !h.AuthenticData || !rootKeysTTLZero(p) {
		return false, nil
	}
	var label [8]byte
	if _, err := rand.Read(label[:]); err != nil {
		return false, err
	}
	h, p, err = r.exchange(ctx, fmt.Sprintf("%s%x.", probeLabel, label), dnsmessage.TypeSOA, r.probeQ)
	if err != nil {
		return false, err
	}
	if err := p.SkipAllAnswers(); err != nil {
		return false, nil
	}
	if ttl, ok := negativeTTL(p); h.RCode != dnsmessage.RCodeNameError || !h.AuthenticData || !ok || ttl != 0 {
		return false, nil
	}
	h, _, err = r.exchange(ctx, r.broken, dnsmessage.TypeA, r.probeQ)
	if err != nil {
		return false, err
	}
	if h.RCode != dnsmessage.RCodeServerFailure {
		return false, nil
	}
	// A Source that cannot reach the root servers is no verdict on the
	// resolver: the next probe tries again, until it has failed too often.
	set, err := r.source.Lookup(ctx, ".", dnsmessage.TypeSOA)
	if err == nil && len(set.Records) == 0 {
		err = errors.New("no SOA record for the root zone")
	}
	if err != nil {
		return false, &probeWalkError{err}
	}
	return true, nil
}

// probeLabel starts the random label under the root that the probe asks
// for; no such top-level domain exists.
const probeLabel = "dearpost-probe-"

// Alive reports whether the resolver answers at all: it asks for the root
// SOA record, which a working resolver always has.
func (r *Resolver) Alive(ctx context.Context) bool {
	h, _, err := r.exchange(ctx, ".", dnsmessage.TypeSOA, queryTimeout)
	return err == nil && h.RCode == dnsmessage.RCodeSuccess
}

func canonical(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, ".")) + "."
}

// lookup asks for records of one type and calls each for every record of
// that type owned by name or by the name its CNAME chain leads to.
func (r *Resolver) lookup(ctx context.Context, name string, typ dnsmessage.Type, each func(dnsmessage.ResourceBody)) (Answer, error) {
	h, p, err := r.exchange(ctx, name, typ, queryTimeout)
	if err != nil {
		return Answer{}, &net.DNSError{Err: err.Error(), Name: name, Server: r.addr, IsTimeout: errors.Is(err, context.DeadlineExceeded) || isTimeout(err), IsTemporary: true, UnwrapErr: err}
	}
	switch h.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError:
	default:
		// SERVFAIL also stands for a signed zone that does not validate.
		return Answer{}, &net.DNSError{Err: "server answered " + h.RCode.String(), Name: name, Server: r.addr, IsTemporary: true}
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return Answer{}, &net.DNSError{Err: "malformed answer", Name: name, Server: r.addr, IsTemporary: true}
	}
	chain, _, recs, ttl, shown := follow(answers, canonical(name), typ)
	for _, rr := range recs {
		each(rr.Body)
	}
	a := Answer{Authenticated: h.AuthenticData, CNAME: len(chain) > 0}
	set := RRSet{Chain: chain, Records: texts(recs)}
	var notFound error
	if h.RCode == dnsmessage.RCodeNameError || len(recs) == 0 {
		// Without an SOA record nothing says how long the resolver may
		// keep the answer.
		neg, ok := negativeTTL(p)
		shown = shown && ok
		ttl = max(ttl, neg)
		set.NXDomain = h.RCode == dnsmessage.RCodeNameError
		msg := "no such record"
		if set.NXDomain {
			msg = "no such host"
		}
		notFound = &net.DNSError{Err: msg, Name: name, Server: r.addr, IsNotFound: true}
	}
	a.TTL = time.Duration(ttl) * time.Second
	if shown && ttl == 0 {
		a.Fresh, a.WalkErr = r.atSource(ctx, name, typ, set)
	}
	return a, notFound
}

// atSource reports whether the Source finds what the resolver answered,
// or why the walk failed.
func (r *Resolver) atSource(ctx context.Context, name string, typ dnsmessage.Type, set RRSet) (bool, error) {
	if r.source == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, sourceLookupTimeout)
	defer cancel()
	got, err := r.source.Lookup(ctx, name, typ)
	if err != nil {
		return false, err
	}
	return got.Equal(set), nil
}

// negativeTTL returns the TTL of the SOA record in the authority section
// of a negative answer: how long the answer may still be kept. A resolver
// that keeps it counts this TTL down; the record's minimum field stays as
// the zone set it, so it tells nothing about a cache (RFC 2308 has the
// zone's servers send the smaller of the two as the TTL). p is positioned
// after the answer section.
func negativeTTL(p *dnsmessage.Parser) (uint32, bool) {
	for {
		ah, err := p.AuthorityHeader()
		if err != nil {
			return 0, false
		}
		if ah.Type != dnsmessage.TypeSOA {
			if err := p.SkipAuthority(); err != nil {
				return 0, false
			}
			continue
		}
		if _, err := p.SOAResource(); err != nil {
			return 0, false
		}
		return ah.TTL, true
	}
}

// typeDNSKEY is the type of DNSKEY records (RFC 4034).
const typeDNSKEY = dnsmessage.Type(48)

// rootKeysTTLZero reports whether the answer that p is positioned at has
// DNSKEY records of the root zone, all with a TTL of 0.
func rootKeysTTLZero(p *dnsmessage.Parser) bool {
	found := false
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return found
		}
		if err != nil {
			return false
		}
		if ah.Type == typeDNSKEY && canonical(ah.Name.String()) == "." {
			if ah.TTL != 0 {
				return false
			}
			found = true
		}
		if err := p.SkipAnswer(); err != nil {
			return false
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// exchange sends one query and returns the answer's header and a parser
// positioned at its answer section.
func (r *Resolver) exchange(ctx context.Context, name string, typ dnsmessage.Type, timeout time.Duration) (dnsmessage.Header, *dnsmessage.Parser, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	qname, err := dnsmessage.NewName(canonical(name))
	if err != nil {
		return dnsmessage.Header{}, nil, err
	}
	q := dnsmessage.Question{Name: qname, Type: typ, Class: dnsmessage.ClassINET}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return dnsmessage.Header{}, nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true})
	b.EnableCompression()
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(udpSize, dnsmessage.RCodeSuccess, true); err != nil {
		return dnsmessage.Header{}, nil, err
	}
	if err := b.StartQuestions(); err != nil {
		return dnsmessage.Header{}, nil, err
	}
	if err := b.Question(q); err != nil {
		return dnsmessage.Header{}, nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return dnsmessage.Header{}, nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return dnsmessage.Header{}, nil, err
	}
	query, err := b.Finish()
	if err != nil {
		return dnsmessage.Header{}, nil, err
	}
	var resp []byte
	if r.tls == nil {
		resp, err = r.udp(ctx, query, id, q)
		if err == nil && truncated(resp) {
			resp, err = r.stream(ctx, query, id, q)
		}
	} else {
		resp, err = r.stream(ctx, query, id, q)
	}
	if err != nil {
		return dnsmessage.Header{}, nil, err
	}
	p := &dnsmessage.Parser{}
	h, err := p.Start(resp)
	if err != nil {
		return h, nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return h, nil, err
	}
	return h, p, nil
}

func truncated(resp []byte) bool { return len(resp) > 2 && resp[2]&0x02 != 0 }

// matches reports whether resp answers the query with id and question q.
func matches(resp []byte, id uint16, q dnsmessage.Question) bool {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || h.ID != id || !h.Response {
		return false
	}
	qs, err := p.AllQuestions()
	return err == nil && len(qs) == 1 && qs[0].Type == q.Type && qs[0].Class == q.Class &&
		strings.EqualFold(qs[0].Name.String(), q.Name.String())
}

func (r *Resolver) udp(ctx context.Context, query []byte, id uint16, q dnsmessage.Question) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", r.addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		// Answers that do not match are ignored, as spoofing attempts.
		if matches(buf[:n], id, q) {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func (r *Resolver) stream(ctx context.Context, query []byte, id uint16, q dnsmessage.Question) ([]byte, error) {
	var c net.Conn
	var err error
	if r.tls != nil {
		d := tls.Dialer{Config: r.tls}
		c, err = d.DialContext(ctx, "tcp", r.addr)
	} else {
		var d net.Dialer
		c, err = d.DialContext(ctx, "tcp", r.addr)
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := c.Write(append(msg, query...)); err != nil {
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
		return nil, errors.New("answer does not match the query")
	}
	return resp, nil
}
