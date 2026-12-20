package resolver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Tests against real recursive resolvers, run in Docker: BIND and Unbound
// set up without a cache, as the counting resolver must be
// (docs/hosted-domains.md, "The counting resolver"); with a cache for
// contrast; and BIND without a cache of its own but with one it cannot
// show: forwarding to a caching resolver, or keeping negative answers. The
// test binary is built for Linux and run in one container per setup, next
// to an authoritative server for two test zones that counts every fetch of
// a victim's TXT record set, so an answer from a cache shows.
//
// Without a cache, no lookup another client makes (through a chain of
// CNAMEs longer than any limit, or one answered so slowly that the client
// gives up while the resolver goes on) leaves anything that a later
// lookup is answered from, and every answer has a TTL of 0. With a cache
// it does, and the answer has a TTL above 0, which the office refuses. A
// cache behind the resolver answers with a TTL of 0 too; then only the
// Source shows that the answer is no longer what the zone serves. In
// every setup, an answer shown fresh (Answer.Fresh) after the zone
// changed has the zone's new records, and without a cache anywhere the
// answers are shown fresh.
//
// Names under cd.victim.test stand for a zone signed with compact denial
// of existence, as Cloudflare signs: a name that does not exist is NODATA
// to a validating resolver and NXDOMAIN to the walk, and without a cache
// the answer is shown fresh all the same.
//
// The validation probe (Counts) and lookups of real names, with a Source
// that walks from the real root servers, need the Internet; they run only
// with DEARPOST_DOCKER_INTERNET=1.

const (
	dockerImage = "dearpost-postoffice-dnstest:2"
	insideEnv   = "DEARPOST_INSIDE_DOCKER"
	internetEnv = "DEARPOST_DOCKER_INTERNET"
)

const dockerfile = `FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends bind9 unbound dns-root-data && rm -rf /var/lib/apt/lists/*
`

// resolverSetups are the shell scripts that start each resolver on
// 127.0.0.1:5300, with the test zones served from 127.0.0.1:5353.
var resolverSetups = map[string]string{
	"bind":          bindSetup("0"),
	"bind-cache":    bindSetup("300"),
	"unbound":       unboundSetup("0"),
	"unbound-cache": unboundSetup("300"),
	"bind-forward":  bindForwardSetup,
	"bind-ncache":   bindNcacheSetup,
}

// setupKind tells what each setup keeps: nothing, a cache it shows with a
// TTL above 0, or a cache it answers from with a TTL of 0.
var setupKind = map[string]string{
	"bind": "none", "unbound": "none",
	"bind-cache": "shown", "unbound-cache": "shown",
	"bind-forward": "hidden", "bind-ncache": "hidden",
}

// bindForwardSetup is BIND without a cache of its own that forwards every
// query to another BIND, with a cache, on 127.0.0.1:5301.
const bindForwardSetup = `set -e
mkdir -p /var/cache/bind /var/cache/bind2 && chown bind /var/cache/bind /var/cache/bind2
cat > /etc/bind/mid.conf <<'CONF'
options {
    directory "/var/cache/bind2";
    pid-file "/var/cache/bind2/named.pid";
    session-keyfile "/var/cache/bind2/session.key";
    listen-on port 5301 { 127.0.0.1; };
    listen-on-v6 { none; };
    allow-query { localhost; };
    recursion yes;
    dnssec-validation auto;
    max-cache-ttl 86400;
    max-ncache-ttl 3600;
    validate-except { "test"; };
};
controls { };
zone "attacker.test" { type forward; forward only; forwarders { 127.0.0.1 port 5353; }; };
zone "victim.test" { type forward; forward only; forwarders { 127.0.0.1 port 5353; }; };
CONF
cat > /etc/bind/office.conf <<'CONF'
options {
    directory "/var/cache/bind";
    listen-on port 5300 { 127.0.0.1; };
    listen-on-v6 { none; };
    allow-query { localhost; };
    recursion yes;
    dnssec-validation auto;
    max-cache-ttl 0;
    max-ncache-ttl 0;
    servfail-ttl 0;
    stale-answer-enable no;
    stale-cache-enable no;
    prefetch 0;
    synth-from-dnssec no;
    forwarders { 127.0.0.1 port 5301; };
    forward only;
    validate-except { "test"; };
};
controls { };
zone "attacker.test" { type forward; forward only; forwarders { 127.0.0.1 port 5301; }; };
zone "victim.test" { type forward; forward only; forwarders { 127.0.0.1 port 5301; }; };
CONF
named-checkconf /etc/bind/mid.conf
named-checkconf /etc/bind/office.conf
named -4 -u bind -c /etc/bind/mid.conf
named -4 -u bind -c /etc/bind/office.conf
`

// bindNcacheSetup is BIND without a cache for records but with one for
// negative answers, in front of zones whose SOA minimum is 0.
const bindNcacheSetup = `set -e
mkdir -p /var/cache/bind && chown bind /var/cache/bind
cat > /etc/bind/office.conf <<'CONF'
options {
    directory "/var/cache/bind";
    listen-on port 5300 { 127.0.0.1; };
    listen-on-v6 { none; };
    allow-query { localhost; };
    recursion yes;
    dnssec-validation auto;
    max-cache-ttl 0;
    max-ncache-ttl 3600;
    min-ncache-ttl 90;
    servfail-ttl 0;
    stale-answer-enable no;
    stale-cache-enable no;
    prefetch 0;
    synth-from-dnssec no;
    validate-except { "test"; };
};
controls { };
zone "attacker.test" { type forward; forward only; forwarders { 127.0.0.1 port 5353; }; };
zone "victim.test" { type forward; forward only; forwarders { 127.0.0.1 port 5353; }; };
CONF
named-checkconf /etc/bind/office.conf
named -4 -u bind -c /etc/bind/office.conf
`

// bindSetup is BIND as docs/hosted-domains.md sets it up, keeping records
// and negative answers for at most ttl seconds; without a cache it keeps
// no SERVFAIL either.
func bindSetup(ttl string) string {
	servfail := "1"
	if ttl == "0" {
		servfail = "0"
	}
	return `set -e
mkdir -p /var/cache/bind && chown bind /var/cache/bind
cat > /etc/bind/office.conf <<'CONF'
options {
    directory "/var/cache/bind";
    listen-on port 5300 { 127.0.0.1; };
    listen-on-v6 { none; };
    allow-query { localhost; };
    recursion yes;
    dnssec-validation auto;
    max-cache-ttl ` + ttl + `;
    max-ncache-ttl ` + ttl + `;
    servfail-ttl ` + servfail + `;
    stale-answer-enable no;
    stale-cache-enable no;
    prefetch 0;
    synth-from-dnssec no;
    validate-except { "test"; };
};
zone "attacker.test" { type forward; forward only; forwarders { 127.0.0.1 port 5353; }; };
zone "victim.test" { type forward; forward only; forwarders { 127.0.0.1 port 5353; }; };
CONF
named-checkconf /etc/bind/office.conf
named -4 -u bind -c /etc/bind/office.conf
`
}

func unboundSetup(ttl string) string {
	return `set -e
mkdir -p /var/lib/unbound && cp /usr/share/dns/root.key /var/lib/unbound/root.key && chown -R unbound /var/lib/unbound
cat > /etc/unbound/office.conf <<'CONF'
server:
    interface: 127.0.0.1
    port: 5300
    access-control: 127.0.0.0/8 allow
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    do-ip6: no
    cache-max-ttl: ` + ttl + `
    cache-max-negative-ttl: ` + ttl + `
    serve-expired: no
    prefetch: no
    aggressive-nsec: no
    do-not-query-localhost: no
    domain-insecure: "test"
    local-zone: "test." nodefault
stub-zone:
    name: "attacker.test"
    stub-addr: 127.0.0.1@5353
stub-zone:
    name: "victim.test"
    stub-addr: 127.0.0.1@5353
CONF
unbound-checkconf /etc/unbound/office.conf
unbound -c /etc/unbound/office.conf
`
}

func TestRealResolvers(t *testing.T) {
	if os.Getenv(insideEnv) != "" {
		t.Skip("inside the container")
	}
	if testing.Short() {
		t.Skip("starts Docker containers")
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("no docker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	run := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, docker, args...).CombinedOutput()
		return string(out), err
	}
	if out, err := run("info", "--format", "{{.ServerVersion}}"); err != nil {
		t.Skipf("docker is not running: %s", strings.TrimSpace(out))
	}
	if _, err := run("image", "inspect", dockerImage); err != nil {
		build := exec.CommandContext(ctx, docker, "build", "-t", dockerImage, "-")
		build.Stdin = strings.NewReader(dockerfile)
		if out, err := build.CombinedOutput(); err != nil {
			t.Skipf("cannot build %s (offline?): %v\n%s", dockerImage, err, lastLines(string(out), 5))
		}
	}
	arch, err := run("version", "--format", "{{.Server.Arch}}")
	if err != nil {
		t.Fatalf("docker version: %v %s", err, arch)
	}
	dir := t.TempDir()
	build := exec.CommandContext(ctx, "go", "test", "-c", "-o", filepath.Join(dir, "resolver.test"), ".")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+strings.TrimSpace(arch), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the test binary for Linux: %v\n%s", err, out)
	}
	for mode, setup := range resolverSetups {
		script := setup + "sleep 2\nexec /w/resolver.test -test.run '^TestInsideDocker$' -test.v\n"
		if err := os.WriteFile(filepath.Join(dir, "run-"+mode+".sh"), []byte(script), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The group returns once every setup has run, before ctx is canceled.
	t.Run("setups", func(t *testing.T) {
		for mode := range resolverSetups {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				name := fmt.Sprintf("dearpost-dnstest-%d-%s", os.Getpid(), mode)
				args := []string{"create", "--name", name, "-e", insideEnv + "=" + mode}
				if os.Getenv(internetEnv) != "" {
					args = append(args, "-e", internetEnv+"=1")
				}
				if out, err := run(append(args, dockerImage, "sh", "/w/run-"+mode+".sh")...); err != nil {
					t.Fatalf("docker create: %v %s", err, out)
				}
				defer run("rm", "-f", name)
				if out, err := run("cp", dir+"/.", name+":/w/"); err != nil {
					t.Fatalf("docker cp: %v %s", err, out)
				}
				out, err := run("start", "-a", name)
				t.Log(out)
				if err != nil || !strings.Contains(out, "--- PASS: TestInsideDocker") {
					t.Fatalf("%s: %v", mode, err)
				}
			})
		}
	})
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(len(lines)-n, 0):], "\n")
}

// TestInsideDocker runs in a container that TestRealResolvers starts, with
// the resolver under test on 127.0.0.1:5300.
func TestInsideDocker(t *testing.T) {
	mode := os.Getenv(insideEnv)
	if mode == "" {
		t.Skip("runs in a container that TestRealResolvers starts")
	}
	kind := setupKind[mode]
	cached := kind == "shown"
	var soaMin uint32 = 300
	if mode == "bind-ncache" {
		soaMin = 0
	}
	auth := startAuthoritative(t, soaMin)
	r, err := New("127.0.0.1:5300", Options{})
	if err != nil {
		t.Fatal(err)
	}
	// rs shows answers fresh with a Source that asks the test zones'
	// server directly.
	rs, err := New("127.0.0.1:5300", Options{Source: NewSource(SourceOptions{Roots: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: 5353,
		AllowAddress: func(a netip.Addr) bool { return a.IsLoopback() }})})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	lookup := func(name string) (string, Answer, error) {
		txts, a, err := r.LookupTXTAnswer(ctx, name)
		return strings.Join(txts, ","), a, err
	}
	// The resolver may still be starting.
	for i := 0; ; i++ {
		if _, _, err := lookup("_dearpost-owner.v0.victim.test"); err == nil {
			break
		} else if i == 20 {
			t.Fatalf("the resolver does not answer: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	// fresh reports whether a lookup of victim was answered by a fetch from
	// its zone made for it. Unless a cache hides behind the resolver, an
	// answer with a TTL of 0 must be one, and without a cache every answer
	// must have a TTL of 0.
	fresh := func(what, victim string) bool {
		t.Helper()
		before := auth.count(victim)
		v, a, err := lookup(victim)
		if err != nil {
			t.Fatalf("%s: lookup of %s: %v", what, victim, err)
		}
		fetched := auth.count(victim) > before
		t.Logf("%s: %s -> %q, TTL %v, fetched for it %v", what, victim, v, a.TTL, fetched)
		if kind != "hidden" && a.TTL == 0 && !fetched || kind == "none" && a.TTL != 0 {
			t.Errorf("%s: TTL %v, fetched for it %v", what, a.TTL, fetched)
		}
		return fetched
	}
	if got := fresh("a second lookup", "_dearpost-owner.v0.victim.test"); kind != "hidden" && got == cached {
		t.Errorf("a second lookup of the same name fetched anew: %v", got)
	}
	// Someone else's lookup reaches the victim's name through a chain of
	// CNAMEs in a zone they control, longer than any client's limit.
	for _, n := range []int{1, 9, 12} {
		victim := fmt.Sprintf("_dearpost-owner.v%d.victim.test", n)
		before := auth.count(victim)
		_, a, err := lookup(fmt.Sprintf("_dearpost-owner.a%d.attacker.test", n))
		primed := auth.count(victim) > before
		t.Logf("chain of %d CNAMEs: %+v %v; the resolver fetched the victim's records: %v", n, a, err, primed)
		if got := fresh(fmt.Sprintf("after a chain of %d", n), victim); kind == "none" && !got || cached && primed && got {
			t.Errorf("after a chain of %d CNAMEs: fetched %v", n, got)
		}
	}
	// Someone else's lookup is answered so slowly that the client gives
	// up, while the resolver goes on to the end of the chain.
	before := auth.count("_dearpost-owner.vs.victim.test")
	if _, _, err := lookup("_dearpost-owner.slow.attacker.test"); err == nil {
		t.Log("the slow chain was answered in time")
	}
	deadline := time.Now().Add(20 * time.Second)
	for auth.count("_dearpost-owner.vs.victim.test") == before && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	primed := auth.count("_dearpost-owner.vs.victim.test") > before
	time.Sleep(time.Second)
	if got := fresh("after a slow chain", "_dearpost-owner.vs.victim.test"); kind == "none" && !got {
		t.Errorf("after a slow chain the victim's records came from the cache (the resolver fetched them for the slow chain: %v)", primed)
	}
	// Negative answers.
	for _, q := range []struct {
		name string
		typ  dnsmessage.Type
	}{{"none.victim.test", dnsmessage.TypeTXT}, {"_dearpost._tcp.victim.test", dnsmessage.TypeSRV}} {
		var a Answer
		var err error
		for range 2 { // the second may come from a cache
			if q.typ == dnsmessage.TypeSRV {
				_, a, err = r.LookupSRVAnswer(ctx, "dearpost", "tcp", "victim.test")
			} else {
				_, a, err = r.LookupTXTAnswer(ctx, q.name)
			}
		}
		var de *net.DNSError
		if !errors.As(err, &de) || !de.IsNotFound || kind != "hidden" && (a.TTL == 0) == cached {
			t.Errorf("negative answer for %s: %+v %v", q.name, a, err)
		}
	}

	// The zone changes after an earlier lookup, made directly or through
	// someone else's chain, may have left its old records in a cache. An
	// answer shown fresh has the new ones; without a cache anywhere every
	// answer is shown fresh.
	freshAfterChange := func(what, name, want string, found bool) {
		t.Helper()
		var v string
		var a Answer
		var err error
		for range 3 { // a resolver without a cache may give up on a slow moment
			var txts []string
			txts, a, err = rs.LookupTXTAnswer(ctx, name)
			if v = strings.Join(txts, ","); err == nil || notFound(err) {
				break
			}
		}
		t.Logf("%s: %s -> %q %v, %+v", what, name, v, err, a)
		if a.Fresh && (v != want || notFound(err) == found) {
			t.Errorf("%s: an answer the zone no longer serves was shown fresh: %q %v", what, v, err)
		}
		if kind == "none" && (!a.Fresh || v != want) {
			t.Errorf("%s: the zone's live records were not shown fresh: %q %v %+v", what, v, err, a)
		}
		if kind != "none" && a.Fresh {
			t.Logf("%s: shown fresh (the cache had nothing for it)", what)
		}
	}
	// BIND keeps even what has a TTL of 0 until the second it fetched it
	// in is over; the zone changes a moment later.
	change := func(name string) {
		time.Sleep(1100 * time.Millisecond)
		auth.change(name)
	}
	f1 := "_dearpost-owner.f1.victim.test"
	lookup(f1)
	freshAfterChange("the zone unchanged", f1, "gen-0", true)
	change(f1)
	freshAfterChange("after the zone changed", f1, "gen-1", true)
	lookup("_dearpost-owner.a1.attacker.test") // leads to v1, looked up above
	change("_dearpost-owner.v1.victim.test")
	freshAfterChange("after someone else's chain", "_dearpost-owner.v1.victim.test", "gen-1", true)
	lookup("late.victim.test")
	change("late.victim.test")
	freshAfterChange("after a negative answer", "late.victim.test", "present", true)

	// Compact denial of existence: NODATA to the resolver, NXDOMAIN to the
	// walk; both find no records.
	for _, q := range []struct {
		name string
		typ  dnsmessage.Type
	}{{"gone.cd.victim.test", dnsmessage.TypeTXT}, {"_dearpost._tcp.cd.victim.test", dnsmessage.TypeSRV}} {
		var a Answer
		var err error
		for range 3 {
			if q.typ == dnsmessage.TypeSRV {
				_, a, err = rs.LookupSRVAnswer(ctx, "dearpost", "tcp", "cd.victim.test")
			} else {
				_, a, err = rs.LookupTXTAnswer(ctx, q.name)
			}
			if notFound(err) && (a.Fresh || kind != "none") {
				break
			}
		}
		var de *net.DNSError
		t.Logf("compact denial of %s %v: %+v %v", q.name, q.typ, a, err)
		if !notFound(err) || !errors.As(err, &de) || de.Err != "no such record" || kind == "none" && !a.Fresh {
			t.Errorf("compact denial of %s %v: %+v %v", q.name, q.typ, a, err)
		}
	}

	if os.Getenv(internetEnv) != "" {
		// The probe and real names, with a Source that walks from the
		// root servers.
		rp, err := New("127.0.0.1:5300", Options{Source: NewSource(SourceOptions{})})
		if err != nil {
			t.Fatal(err)
		}
		pctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		// Two probes in a row, as the office makes them an hour apart:
		// what the first leaves in a cache must not fail the second. A
		// probe that reaches no verdict (a walk across the Internet that
		// failed) is made again, at most twice.
		probe := func() bool {
			for range 3 {
				rp.mu.Lock()
				rp.verdict, rp.decided, rp.tried = false, time.Time{}, time.Time{}
				rp.mu.Unlock()
				rp.Counts(pctx)
				rp.settle()
				rp.mu.Lock()
				v, decided := rp.verdict, !rp.decided.IsZero()
				rp.mu.Unlock()
				if decided {
					return v
				}
			}
			return false
		}
		first, second := probe(), probe()
		t.Logf("%s: the probes say it counts: %v, then %v", mode, first, second)
		got := first && second
		if mode == "bind" && !got || kind == "shown" && (first || second) || mode == "bind-ncache" && (first || second) {
			t.Errorf("%s: probes %v, %v", mode, first, second)
		}
		// Real names only where they show something: the setups run at
		// once from one address, and the walks of all of them would ask
		// the same name servers over TCP at the same moment, which some
		// of them refuse to serve at that rate.
		names := []struct {
			name string
			typ  dnsmessage.Type
		}{
			{"isc.org", dnsmessage.TypeTXT},
			{"_dmarc.ietf.org", dnsmessage.TypeTXT},
			{"dearpost-nonexistent.isc.org", dnsmessage.TypeTXT},
			{"_dearpost._tcp.isc.org", dnsmessage.TypeSRV},
		}
		if mode != "bind" && kind != "shown" {
			names = nil
		}
		for _, q := range names {
			// A walk across the Internet may fail now and then (a name
			// server that does not answer over TCP from here): the office
			// then makes the check again, so BIND without a cache must
			// be shown fresh within a few tries.
			stale := 0
			for i := 0; i < 2 || mode == "bind" && i < 2+stale && stale < 3; i++ {
				var a Answer
				var err error
				var n int
				if q.typ == dnsmessage.TypeSRV {
					var srvs []*net.SRV
					srvs, a, err = rp.LookupSRVAnswer(pctx, "dearpost", "tcp", "isc.org")
					n = len(srvs)
				} else {
					var txts []string
					txts, a, err = rp.LookupTXTAnswer(pctx, q.name)
					n = len(txts)
				}
				t.Logf("%s %s %v #%d: %d records, %+v, %v", mode, q.name, q.typ, i, n, a, err)
				if err != nil && !notFound(err) {
					t.Errorf("%s %v: %v", q.name, q.typ, err)
				}
				if !a.Fresh {
					stale++
				}
				if kind == "shown" && i == 1 && a.Fresh {
					t.Errorf("%s %s %v #%d: fresh %v", mode, q.name, q.typ, i, a.Fresh)
				}
			}
			if mode == "bind" && stale >= 3 {
				t.Errorf("%s %s %v: not shown fresh in %d tries", mode, q.name, q.typ, stale)
			}
		}
	}
}

// authoritative serves attacker.test and victim.test on 127.0.0.1:5353.
// Every fetch of a TXT record set under victim.test gets a new value; the
// attacker's zone has chains of CNAMEs to the victim's names, one of them
// answered link by link with a delay.
type authoritative struct {
	mu      sync.Mutex
	soaMin  uint32
	fetches map[string]int
	gen     map[string]int // TXT records of a victim's owner name: "gen-<n>"
	present map[string]bool
	cnames  map[string]string
	delay   map[string]time.Duration
}

func startAuthoritative(t *testing.T, soaMin uint32) *authoritative {
	a := &authoritative{soaMin: soaMin, fetches: map[string]int{}, gen: map[string]int{}, present: map[string]bool{},
		cnames: map[string]string{}, delay: map[string]time.Duration{}}
	for _, n := range []int{1, 9, 12} {
		from := fmt.Sprintf("_dearpost-owner.a%d.attacker.test", n)
		for i := 1; i < n; i++ {
			to := fmt.Sprintf("l%d.a%d.attacker.test", i, n)
			a.cnames[from] = to
			from = to
		}
		a.cnames[from] = fmt.Sprintf("_dearpost-owner.v%d.victim.test", n)
	}
	// Three links of 1.8 seconds each: past the client's 5-second timeout.
	from := "_dearpost-owner.slow.attacker.test"
	for i := 1; i <= 3; i++ {
		to := fmt.Sprintf("s%d.slow.attacker.test", i)
		a.cnames[from], a.delay[to] = to, 1800*time.Millisecond
		from = to
	}
	a.cnames[from] = "_dearpost-owner.vs.victim.test"
	c, err := net.ListenPacket("udp", "127.0.0.1:5353")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:5353")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); l.Close() })
	go a.serveUDP(c)
	go a.serveTCP(l)
	return a
}

// change changes the zone at name: a victim's owner name gets its next
// TXT record, and any other name a TXT record "present".
func (a *authoritative) change(name string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if strings.HasPrefix(name, "_dearpost-owner.") {
		a.gen[name]++
	} else {
		a.present[name] = true
	}
}

func (a *authoritative) count(name string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.fetches[name]
}

// answer answers a query that came over TCP or UDP. Names under
// cd.victim.test that do not exist are denied compactly: NODATA to a query
// with the DO bit or over UDP (the resolver's), NXDOMAIN to one over TCP
// without it (the walk's).
func (a *authoritative) answer(query []byte, tcp bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	do := false
	if p.SkipAllQuestions() == nil && p.SkipAllAnswers() == nil && p.SkipAllAuthorities() == nil {
		for {
			ah, err := p.AdditionalHeader()
			if err != nil {
				break
			}
			do = do || ah.Type == dnsmessage.TypeOPT && ah.DNSSECAllowed()
			if p.SkipAdditional() != nil {
				break
			}
		}
	}
	name := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	a.mu.Lock()
	d, to, isCNAME := a.delay[name], "", false
	to, isCNAME = a.cnames[name]
	present, soaMin := a.present[name], a.soaMin
	a.mu.Unlock()
	time.Sleep(d)
	zone := ""
	for _, z := range []string{"attacker.test", "victim.test"} {
		if name == z || strings.HasSuffix(name, "."+z) {
			zone = z
		}
	}
	out := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: zone != ""}
	if zone == "" {
		out.RCode = dnsmessage.RCodeRefused
	}
	b := dnsmessage.NewBuilder(nil, out)
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	rh := func(owner string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(owner + "."), Type: typ, Class: dnsmessage.ClassINET, TTL: 300}
	}
	soa := dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns." + zone + "."), MBox: dnsmessage.MustNewName("h." + zone + "."), Serial: 1, Refresh: 300, Retry: 300, Expire: 3000, MinTTL: soaMin}
	switch {
	case zone == "":
	case isCNAME:
		b.CNAMEResource(rh(name, dnsmessage.TypeCNAME), dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to + ".")})
	case q.Type == dnsmessage.TypeSOA && name == zone:
		b.SOAResource(rh(zone, dnsmessage.TypeSOA), soa)
	case q.Type == dnsmessage.TypeNS && name == zone:
		b.NSResource(rh(zone, dnsmessage.TypeNS), dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns." + zone + ".")})
	case q.Type == dnsmessage.TypeA && name == "ns."+zone:
		b.AResource(rh(name, dnsmessage.TypeA), dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
	case q.Type == dnsmessage.TypeTXT && zone == "victim.test" && strings.HasPrefix(name, "_dearpost-owner."):
		a.mu.Lock()
		a.fetches[name]++
		n := a.gen[name]
		a.mu.Unlock()
		b.TXTResource(rh(name, dnsmessage.TypeTXT), dnsmessage.TXTResource{TXT: []string{fmt.Sprintf("gen-%d", n)}})
	case q.Type == dnsmessage.TypeTXT && present:
		b.TXTResource(rh(name, dnsmessage.TypeTXT), dnsmessage.TXTResource{TXT: []string{"present"}})
	default:
		nx := name != zone && !strings.HasPrefix(name, "_dearpost") && !present
		if strings.HasSuffix(name, ".cd.victim.test") {
			nx = !present && tcp && !do
		}
		if nx {
			out.RCode = dnsmessage.RCodeNameError
			b = dnsmessage.NewBuilder(nil, out)
			b.StartQuestions()
			b.Question(q)
		}
		b.StartAuthorities()
		// RFC 2308: the TTL of a negative answer is the smaller of the SOA
		// record's TTL and its minimum.
		h := rh(zone, dnsmessage.TypeSOA)
		h.TTL = min(h.TTL, soaMin)
		b.SOAResource(h, soa)
	}
	msg, _ := b.Finish()
	return msg
}

func (a *authoritative) serveUDP(c net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			if out := a.answer(q, false); out != nil {
				c.WriteTo(out, from)
			}
		}()
	}
}

func (a *authoritative) serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, int(lb[0])<<8|int(lb[1]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				out := a.answer(q, true)
				if out == nil {
					return
				}
				c.Write(append([]byte{byte(len(out) >> 8), byte(len(out))}, out...))
			}
		}()
	}
}
