package pushgw

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// memOffices is an OfficeStore in memory.
type memOffices struct {
	mu sync.Mutex
	m  map[string]StoredOffice
}

func (s *memOffices) LoadOffices() ([]StoredOffice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []StoredOffice
	for _, o := range s.m {
		out = append(out, o)
	}
	return out, nil
}

func (s *memOffices) SaveOffices(put []StoredOffice, remove []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]StoredOffice{}
	}
	for _, d := range remove {
		delete(s.m, d)
	}
	for _, o := range put {
		if o.Key == nil { // only the times
			if old, ok := s.m[o.Domain]; ok {
				old.ValidUntil, old.Fetched, old.LastUsed, old.KeyUsed = o.ValidUntil, o.Fetched, o.LastUsed, o.KeyUsed
				old.ProofDevices, old.ProofDays, old.ProofDay, old.ProofOfName = o.ProofDevices, o.ProofDays, o.ProofDay, o.ProofOfName
				s.m[o.Domain] = old
			}
			continue
		}
		s.m[o.Domain] = o
	}
	return nil
}

// behindProxy makes the test gateway read client addresses from X-Real-IP,
// set by a proxy on the loopback address the test client connects from.
func behindProxy(c *Config) {
	c.ClientIPHeader = "X-Real-IP"
	c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
}

// from sends req as if from the client address ip.
func from(req *http.Request, ip string) *http.Request {
	req.Header.Set("X-Real-IP", ip)
	return req
}

// The review attack on the lookup pool: many addresses keep slow lookups
// of subdomains of one wildcard domain running. One registrable domain gets
// one lookup at a time, so an office the gateway has never seen is still
// looked up, and known offices need no lookup at all.
func TestGatewayLookupFloodOfOneDomainStarvesNobody(t *testing.T) {
	x := newGWTest(t, behindProxy)
	known := x.office("dearpost.org")
	if s := status(from(x.signed(known, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatalf("known office: %d", s)
	}
	started, release := x.offs.holdLookupsOf(func(d string) bool { return strings.HasSuffix(d, ".attacker.example") })
	var wg sync.WaitGroup
	held := 0
	for p := range 16 {
		for j := range 2 {
			o := x.office(fmt.Sprintf("s%d-%d.attacker.example", p, j))
			req := from(x.signed(o, "/v0/signal", someSignal()), fmt.Sprintf("203.0.113.%d", p+1))
			done := make(chan int, 1)
			wg.Go(func() { done <- status(req) })
			select {
			case <-started:
				held++
			case s := <-done:
				if s != http.StatusServiceUnavailable {
					t.Fatalf("attacker lookup: %d", s)
				}
			}
		}
	}
	if held != 1 {
		t.Fatalf("%d lookups of one registrable domain at once", held)
	}
	victim := x.office("writeme.here") // published, never seen
	if s := status(from(x.signed(victim, "/v0/signal", someSignal()), "198.51.100.7")); s != http.StatusOK {
		t.Fatalf("unknown office during the flood: %d", s)
	}
	lookups := x.offs.lookups()
	if s := status(from(x.signed(known, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatalf("known office during the flood: %d", s)
	}
	if x.offs.lookups() != lookups {
		t.Fatal("a known office was looked up")
	}
	release()
	wg.Wait()
}

// The same attack spread over as many registrable domains and addresses as
// it takes to hold every first-time slot. Offices the gateway has served
// before, also after a restart, are admitted without a lookup.
func TestGatewayLookupFloodNeverDeniesKnownOffices(t *testing.T) {
	store := &memOffices{}
	x := newGWTest(t, func(c *Config) {
		behindProxy(c)
		c.Offices = store
		c.NewOfficeLookups = 4
	})
	var known []testOffice
	for _, d := range []string{"writeme.here", "dearpost.org", "post.example.net"} {
		o := x.office(d)
		known = append(known, o)
		if s := status(from(x.signed(o, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
			t.Fatalf("%s: %d", d, s)
		}
	}
	x.restart()

	started, release := x.offs.holdLookupsOf(func(d string) bool { return strings.Contains(d, "attacker") })
	var wg sync.WaitGroup
	for p := range 4 {
		o := x.office(fmt.Sprintf("s.attacker%d.example", p))
		req := from(x.signed(o, "/v0/signal", someSignal()), fmt.Sprintf("203.0.113.%d", p+1))
		wg.Go(func() { status(req) })
		<-started
	}
	// Every first-time slot is held: a new office has to wait...
	o := x.office("new.example.com")
	if s := status(from(x.signed(o, "/v0/signal", someSignal()), "198.51.100.7")); s != http.StatusServiceUnavailable {
		t.Fatalf("new office with every slot held: %d", s)
	}
	// ...but no known one does, and none is looked up.
	lookups := x.offs.lookups()
	for _, o := range known {
		if s := status(from(x.signed(o, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
			t.Fatalf("known office %s after a restart, during the flood: %d", o.domain, s)
		}
	}
	if x.offs.lookups() != lookups {
		t.Fatal("known offices were looked up")
	}
	release()
	wg.Wait()
}

func TestGatewayFirstTimeLookupRate(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.NewOfficesPerHour, c.NewOfficeBurst = 60, 2 })
	for i := range 2 {
		if s, _ := x.call(x.office(fmt.Sprintf("o%d.example", i)), "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatalf("within the burst: %d", s)
		}
	}
	late := x.office("late.example")
	if s, e := x.call(late, "/v0/signal", someSignal(), nil); s != http.StatusServiceUnavailable || e.Error != dearpost.ErrCodeBusy {
		t.Fatalf("over the rate: %d %+v", s, e)
	}
	x.clk.Advance(time.Minute)
	if s, _ := x.call(late, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("a minute later: %d", s)
	}
}

// The review attack on the subdomain rule: requests for random subdomains
// that have no post office must not lock out a real post office of the same
// registrable domain that the gateway has not seen yet. Failures count per
// connecting address, so only the address that keeps failing is refused.
// The budget of its network would stop it sooner; it is raised here to
// test the rule on its own.
func TestGatewayFailedSubdomainsLockOutOnlyTheirAddress(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		behindProxy(c)
		c.NetworkLookupsPerHour, c.NetworkLookupBurst = 1e6, 1000
		c.NewOfficesPerDomain = 6000
	})
	victim := x.office("post.example.org") // published, never seen
	stranger, _ := dearpost.NewSigningKey()
	const attacker = "203.0.113.66"
	for minute := range 5 {
		for i := range peerFailLimit {
			o := testOffice{domain: fmt.Sprintf("m%dr%d.example.org", minute, i), key: stranger}
			if s := status(from(x.signed(o, "/v0/signal", someSignal()), attacker)); s != http.StatusUnauthorized {
				t.Fatalf("random subdomain: %d", s)
			}
		}
		// The attacker's address gets no more lookups there this minute.
		lookups := x.offs.lookups()
		o := testOffice{domain: fmt.Sprintf("m%dmore.example.org", minute), key: stranger}
		if s := status(from(x.signed(o, "/v0/signal", someSignal()), attacker)); s != http.StatusUnauthorized || x.offs.lookups() != lookups {
			t.Fatalf("minute %d: the failing address was looked up again (%d)", minute, s)
		}
		if minute == 0 {
			if s := status(from(x.signed(victim, "/v0/signal", someSignal()), "198.51.100.7")); s != http.StatusOK {
				t.Fatalf("legitimate office: %d", s)
			}
		}
		x.clk.Advance(negativeTTL)
	}
	if s := status(from(x.signed(victim, "/v0/signal", someSignal()), "198.51.100.7")); s != http.StatusOK {
		t.Fatalf("legitimate office after the attack: %d", s)
	}
}

// The review attack on the global rate of first-time lookups: one address
// names a new nonexistent registrable domain in every request, a burst and
// then one a second, so that no failure counter ever trips. Its network
// runs out of lookups after a few, and a new post office elsewhere is
// looked up at once.
func TestGatewayOneNetworkCannotDrainFirstTimeLookups(t *testing.T) {
	x := newGWTest(t, behindProxy)
	stranger, _ := dearpost.NewSigningKey()
	const attacker = "203.0.113.66"
	n, lookups := 0, 0
	drain := func(k int) {
		for range k {
			n++
			before := x.offs.lookups()
			o := testOffice{domain: fmt.Sprintf("r%d.nx%d-example.com", n, n), key: stranger}
			switch s := status(from(x.signed(o, "/v0/signal", someSignal()), attacker)); s {
			case http.StatusUnauthorized, http.StatusTooManyRequests:
			default:
				t.Fatalf("attacker request %d: %d", n, s)
			}
			lookups += x.offs.lookups() - before
		}
	}
	drain(60)
	victim := x.office("new-office.example.net")
	for sec := range 120 {
		x.clk.Advance(time.Second)
		drain(1)
		if s := status(from(x.signed(victim, "/v0/signal", someSignal()), "198.51.100.7")); s != http.StatusOK {
			t.Fatalf("new office at second %d: %d", sec, s)
		}
	}
	// A burst of 5 holds two failures at 4 each; then one every 4 minutes.
	if lookups > 2 {
		t.Fatalf("one address caused %d lookups", lookups)
	}
}

// The budget of a network: a lookup that finds a post office costs one, a
// failed one costs FailedLookupCost; every address of an IPv4 /24 shares
// it, and the /64s of an IPv6 /48 share a larger one.
func TestGatewayNetworkLookupBudget(t *testing.T) {
	x := newGWTest(t, behindProxy)
	stranger, _ := dearpost.NewSigningKey()
	n := 0
	fail := func(addr string) int {
		n++
		o := testOffice{domain: fmt.Sprintf("nx%d.example", n), key: stranger}
		return status(from(x.signed(o, "/v0/signal", someSignal()), addr))
	}
	// Burst 5: a failure costs 4, so the second one leaves 3 below zero.
	for i := range 2 {
		if s := fail(fmt.Sprintf("203.0.113.%d", i+1)); s != http.StatusUnauthorized {
			t.Fatalf("failed lookup %d: %d", i, s)
		}
	}
	lookups := x.offs.lookups()
	if s := fail("203.0.113.200"); s != http.StatusTooManyRequests {
		t.Fatalf("the /24 after two failures: %d", s)
	}
	if s := fail("203.0.114.1"); s != http.StatusUnauthorized {
		t.Fatalf("another /24: %d", s)
	}
	x.clk.Advance(3 * time.Minute)
	if s := fail("203.0.113.1"); s != http.StatusTooManyRequests {
		t.Fatalf("3 minutes later: %d", s)
	}
	x.clk.Advance(time.Minute)
	if s := fail("203.0.113.1"); s != http.StatusUnauthorized {
		t.Fatalf("4 minutes later: %d", s)
	}
	if x.offs.lookups() != lookups+2 {
		t.Fatalf("%d lookups, want 2", x.offs.lookups()-lookups)
	}

	// Lookups that find a post office cost one each.
	newOffice := func(i int, addr string) int {
		return status(from(x.signed(x.office(fmt.Sprintf("o%d.example", i)), "/v0/signal", someSignal()), addr))
	}
	for i := range 5 {
		if s := newOffice(i, "198.51.100.7"); s != http.StatusOK {
			t.Fatalf("new office %d: %d", i, s)
		}
	}
	late := x.office("late.example")
	if s := status(from(x.signed(late, "/v0/signal", someSignal()), "198.51.100.8")); s != http.StatusTooManyRequests {
		t.Fatalf("sixth new office from one /24: %d", s)
	}
	x.clk.Advance(time.Minute)
	if s := status(from(x.signed(late, "/v0/signal", someSignal()), "198.51.100.8")); s != http.StatusOK {
		t.Fatalf("a minute later: %d", s)
	}

	// IPv6: each /64 has 5, and their /48 has 20 in all.
	for p := range 4 {
		for i := range 5 {
			if s := newOffice(100+10*p+i, fmt.Sprintf("2001:db8:1:%x::%x", p, i+1)); s != http.StatusOK {
				t.Fatalf("/64 %d, lookup %d: %d", p, i, s)
			}
		}
		if s := newOffice(199, fmt.Sprintf("2001:db8:1:%x::99", p)); s != http.StatusTooManyRequests {
			t.Fatalf("/64 %d after its burst: %d", p, s)
		}
	}
	if s := newOffice(199, "2001:db8:1:ff::1"); s != http.StatusTooManyRequests {
		t.Fatalf("a fresh /64 of a spent /48: %d", s)
	}
	if s := newOffice(199, "2001:db8:2::1"); s != http.StatusOK {
		t.Fatalf("another /48: %d", s)
	}
}

// A forged request for an office the gateway has not seen makes it look the
// office up; the real office then uses that key, without another lookup.
func TestGatewayForgedRequestDoesNotBlockUnknownOffice(t *testing.T) {
	x := newGWTest(t, behindProxy)
	real := x.office("post.example.org")
	forger, _ := dearpost.NewSigningKey()
	for range 3 {
		if s := status(from(x.signed(testOffice{domain: real.domain, key: forger}, "/v0/signal", someSignal()), "203.0.113.5")); s != http.StatusUnauthorized {
			t.Fatalf("forged: %d", s)
		}
	}
	if n := x.offs.lookups(); n != 1 {
		t.Fatalf("%d lookups", n)
	}
	if s := status(from(x.signed(real, "/v0/signal", someSignal()), "198.51.100.7")); s != http.StatusOK {
		t.Fatalf("real office: %d", s)
	}
	if n := x.offs.lookups(); n != 1 {
		t.Fatalf("%d lookups", n)
	}
	if known, _ := x.gw.offices.size(); known != 1 {
		t.Fatal("the verified office is not known")
	}
}

func TestGatewayKnownOfficesSurviveRestart(t *testing.T) {
	db, err := OpenOfficeDB(filepath.Join(t.TempDir(), "offices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	x := newGWTest(t, func(c *Config) { c.Offices = db })
	wh := x.office("writeme.here")
	h := x.mustRegister(wh, apnsToken)
	x.restart()
	lookups := x.offs.lookups()
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("after restart: %+v", r)
	}
	if x.offs.lookups() != lookups {
		t.Fatal("looked up after a restart")
	}
	// A key unused for long is dropped at the next start.
	x.clk.Advance(3*x.gw.cfg.KeepOffices + time.Hour)
	x.restart()
	if known, _ := x.gw.offices.size(); known != 0 {
		t.Fatal("an idle key was kept")
	}
	saved, _ := db.LoadOffices()
	if len(saved) != 0 {
		t.Fatalf("%d idle keys still saved", len(saved))
	}
}

// One process at a time has a store open.
func TestOfficeDBIsLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offices.db")
	db, err := OpenOfficeDB(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOfficeDB(path); !errors.Is(err, ErrOfficeDBInUse) {
		t.Fatalf("second open: %v", err)
	}
	db.Close()
	db, err = OpenOfficeDB(path)
	if err != nil {
		t.Fatalf("after close: %v", err)
	}
	db.Close()
}

// brokenOffices is a store that cannot be read.
type brokenOffices struct{ memOffices }

func (*brokenOffices) LoadOffices() ([]StoredOffice, error) { return nil, errors.New("disk on fire") }

// The known post offices are a cache: if they cannot be loaded, the gateway
// starts without them and looks offices up as their requests come.
func TestGatewayStartsWithoutTheStore(t *testing.T) {
	store := &brokenOffices{}
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) { c.Offices = store; c.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	if !strings.Contains(logs.String(), "cannot be loaded") {
		t.Fatalf("not logged: %s", logs)
	}
	wh := x.office("writeme.here")
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	if err := x.gw.SaveOffices(); err != nil || len(store.m) != 1 {
		t.Fatalf("not saved: %v", err)
	}
}

func TestOfficeDB(t *testing.T) {
	db, err := OpenOfficeDB(filepath.Join(t.TempDir(), "offices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := StoredOffice{Domain: "a.example", Key: []byte{1, 2}, ValidUntil: 10, Fetched: 5, LastUsed: 7, KeyUsed: 6,
		Changes: []int64{3, 4}, Past: []StoredPastKey{{Key: []byte{9}, Since: 1, Ended: 3, Until: 11, Used: 5}}}
	b := StoredOffice{Domain: "b.example", Key: []byte{3}, ValidUntil: 20, Fetched: 6, LastUsed: 8}
	if err := db.SaveOffices([]StoredOffice{a, b}, nil); err != nil {
		t.Fatal(err)
	}
	// The same key: only the times change.
	if err := db.SaveOffices([]StoredOffice{{Domain: "a.example", ValidUntil: 30, Fetched: 8, LastUsed: 9, KeyUsed: 9,
		ProofDevices: 2, ProofDays: 1, ProofDay: 20000, ProofOfName: true}}, []string{"b.example", "c.example"}); err != nil {
		t.Fatal(err)
	}
	// Evicted and back in one save: kept.
	if err := db.SaveOffices([]StoredOffice{b}, []string{"b.example"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.LoadOffices(); len(got) != 2 {
		t.Fatalf("deleted and written in one save: %+v", got)
	}
	if err := db.SaveOffices(nil, []string{"b.example"}); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoadOffices()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Domain != "a.example" || got[0].LastUsed != 9 || got[0].ValidUntil != 30 || got[0].Fetched != 8 || !slices.Equal(got[0].Key, a.Key) {
		t.Fatalf("%+v", got)
	}
	if got[0].KeyUsed != 9 || !slices.Equal(got[0].Changes, a.Changes) || len(got[0].Past) != 1 || got[0].Past[0].Used != 5 ||
		got[0].ProofDevices != 2 || got[0].ProofDays != 1 || got[0].ProofDay != 20000 || !got[0].ProofOfName {
		t.Fatalf("%+v", got)
	}
}

// The changes of key a domain made, and when its keys were last used, are
// kept across a restart.
func TestGatewayKeyChangesSurviveARestart(t *testing.T) {
	db, err := OpenOfficeDB(filepath.Join(t.TempDir(), "offices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	x := newGWTest(t, func(c *Config) { c.Offices = db })
	k1 := x.office("writeme.here")
	x.call(k1, "/v0/signal", someSignal(), nil)
	x.clk.Advance(24 * time.Hour)
	k2 := x.rotate(k1)
	k3 := x.rotate(k2)
	x.restart()
	x.clk.Advance(refetchEvery)
	k4, _ := dearpost.NewSigningKey()
	x.publish(k1.domain, k4)
	if s, _ := x.call(testOffice{domain: k1.domain, key: k4}, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("a third change after a restart: %d", s)
	}
	x.gw.offices.bg.Wait()
	for _, o := range []testOffice{k1, k2, k3} {
		if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatalf("a key of the week after a restart: %d", s)
		}
	}
	x.gw.offices.mu.Lock()
	k := x.gw.offices.known[k1.domain]
	used := k.past[0].used
	x.gw.offices.mu.Unlock()
	if !used.Equal(x.clk.Now()) {
		t.Fatalf("past key used at %v", used)
	}
}

// A key evicted to make room, whose office comes back before the next save,
// is saved, not deleted: in memory and in the store it is known.
func TestGatewayEvictedAndBackIsSaved(t *testing.T) {
	db, err := OpenOfficeDB(filepath.Join(t.TempDir(), "offices.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	x := newGWTest(t, func(c *Config) { c.Offices = db; c.MaxOffices, c.KeepOffices = 1, time.Hour })
	a, b := x.office("a.example"), x.office("b.example")
	x.call(a, "/v0/signal", someSignal(), nil)
	x.gw.SaveOffices()
	x.clk.Advance(2 * time.Hour)
	x.call(b, "/v0/signal", someSignal(), nil) // evicts a
	x.clk.Advance(2 * time.Hour)
	x.call(a, "/v0/signal", someSignal(), nil) // a is back and evicts b
	if err := x.gw.SaveOffices(); err != nil {
		t.Fatal(err)
	}
	saved, err := db.LoadOffices()
	if err != nil || len(saved) != 1 || saved[0].Domain != "a.example" {
		t.Fatalf("saved %+v %v, want a.example alone", saved, err)
	}
	x.restart()
	lookups := x.offs.lookups()
	if s, _ := x.call(a, "/v0/signal", someSignal(), nil); s != http.StatusOK || x.offs.lookups() != lookups {
		t.Fatalf("after a restart: %d, %d lookups", s, x.offs.lookups()-lookups)
	}
}

func TestGatewayKeepsRecentlyUsedOfficeKeys(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.MaxOffices, c.KeepOffices = 2, 24*time.Hour })
	a, b := x.office("a.example"), x.office("b.example")
	for _, o := range []testOffice{a, b} {
		if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatal(s)
		}
	}
	// A new office cannot push out keys in use; it works all the same.
	c := x.office("c.example")
	for range 3 {
		if s, _ := x.call(c, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatalf("new office with a full table: %d", s)
		}
	}
	if known, _ := x.gw.offices.size(); known != 2 {
		t.Fatalf("%d known", known)
	}
	lookups := x.offs.lookups()
	for _, o := range []testOffice{a, b} {
		if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatal(s)
		}
	}
	if x.offs.lookups() != lookups {
		t.Fatal("a recently used key was evicted")
	}
	// Once a key has been idle long enough, a new office takes its place.
	x.clk.Advance(20 * time.Hour)
	x.call(b, "/v0/signal", someSignal(), nil)
	x.clk.Advance(5 * time.Hour)
	d := x.office("d.example")
	if s, _ := x.call(d, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	x.gw.offices.mu.Lock()
	_, hasA := x.gw.offices.known["a.example"]
	_, hasB := x.gw.offices.known["b.example"]
	_, hasD := x.gw.offices.known["d.example"]
	x.gw.offices.mu.Unlock()
	if hasA || !hasB || !hasD {
		t.Fatalf("a %v, b %v, d %v", hasA, hasB, hasD)
	}
}

// The review attack on the table of known keys: the subdomains of one
// registrable domain, each with a descriptor, fill it. One registrable
// domain gets at most MaxOfficesPerDomain known keys; the rest of its
// offices still work, with a lookup an hour, and other offices become
// known.
func TestGatewayOneDomainCannotFillKnownTable(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		behindProxy(c)
		c.MaxOffices, c.MaxOfficesPerDomain, c.NewOfficeBurst = 50, 5, 1000
		c.NewOfficesPerDomain = 6000
	})
	for i := range 50 {
		o := x.office(fmt.Sprintf("s%d.attacker.example", i))
		// From many networks, so that their lookup budgets do not stop it.
		if s := status(from(x.signed(o, "/v0/signal", someSignal()), fmt.Sprintf("10.%d.0.1", i))); s != http.StatusOK {
			t.Fatalf("%d: %d", i, s)
		}
	}
	if known, _ := x.gw.offices.size(); known != 5 {
		t.Fatalf("one registrable domain has %d known keys", known)
	}
	for i := range 45 {
		v := x.office(fmt.Sprintf("office%d.example", i))
		if s := status(from(x.signed(v, "/v0/signal", someSignal()), fmt.Sprintf("10.100.%d.1", i))); s != http.StatusOK {
			t.Fatalf("office %d: %d", i, s)
		}
	}
	if known, _ := x.gw.offices.size(); known != 50 {
		t.Fatalf("%d known: other offices did not become known", known)
	}
}

func TestDefaultMaxOfficesPerDomain(t *testing.T) {
	// An absolute number: a larger table must not let one registrable
	// domain keep more of it.
	for _, c := range []struct{ max, want int }{{0, 64}, {1000, 64}, {50, 64}, {1_000_000, 64}} {
		x := newGWTest(t, func(cfg *Config) { cfg.MaxOffices = c.max })
		if got := x.gw.cfg.MaxOfficesPerDomain; got != c.want {
			t.Errorf("MaxOffices %d: %d per domain, want %d", c.max, got, c.want)
		}
	}
}

// A registrable domain in BlockedOffices blocks its subdomains too; a
// subdomain blocks only itself and what is under it.
func TestGatewayBlocksRegistrableDomains(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.BlockedOffices = []string{"evil.example", "bad.good.example"} })
	for domain, want := range map[string]int{
		"evil.example":         http.StatusForbidden,
		"post.evil.example":    http.StatusForbidden,
		"a.b.evil.example":     http.StatusForbidden,
		"bad.good.example":     http.StatusForbidden,
		"x.bad.good.example":   http.StatusForbidden,
		"good.example":         http.StatusOK,
		"other.good.example":   http.StatusOK,
		"notevil.example":      http.StatusOK,
		"evil.example.net":     http.StatusOK,
		"post.notevil.example": http.StatusOK,
	} {
		if got, _ := x.call(x.office(domain), "/v0/signal", someSignal(), nil); got != want {
			t.Errorf("%s: %d, want %d", domain, got, want)
		}
		x.clk.Advance(time.Minute) // the lookup budget of the test address
	}
}

// Confirming a key when the table is full of keys in use costs the same as
// in an empty table: the least recently used key is at hand.
func BenchmarkConfirmFullTable(b *testing.B) {
	clk := newClock()
	c := newOfficeKeys(nil, nil, clk.Now, nil, officeLimits{max: 20000, maxPerGroup: 200, maxPending: 4096, keep: 30 * 24 * time.Hour, forget: 90 * 24 * time.Hour})
	sk, _ := dearpost.NewSigningKey()
	for i := range 20000 {
		d := fmt.Sprintf("o%d.example", i)
		k := &officeKey{domain: d, dom: domOf(d), key: sk.Public(), used: clk.Now()}
		k.elem = c.lru.PushFront(k)
		c.known[d] = k
	}
	c.setLocked("new.example", dearpost.OfficeDescriptor{DomainKey: sk.Public(), ValidUntil: uint64(clk.Now().Add(time.Hour).Unix())}, clk.Now())
	c.fullLogged = clk.Now()
	b.ResetTimer()
	for range b.N {
		c.confirm("new.example", sk.Public())
	}
}

func TestGatewayRefreshesKnownKeysInBackground(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("writeme.here")
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	x.clk.Advance(7 * time.Hour) // the key is due for a refresh
	x.publish(wh.domain, wh.key) // a newer descriptor
	started, release := x.offs.holdLookups()
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("while its refresh hangs: %d", s)
	}
	<-started
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("second request while its refresh hangs: %d", s)
	}
	release()
	x.gw.offices.bg.Wait()
	x.gw.offices.mu.Lock()
	k := x.gw.offices.known[wh.domain]
	fetched := k.fetched
	x.gw.offices.mu.Unlock()
	if !fetched.Equal(x.clk.Now()) {
		t.Fatal("not refreshed")
	}
}

func TestGatewayKnownOfficeChangesKey(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("writeme.here")
	h := x.mustRegister(wh, apnsToken)
	// A forger cannot make the gateway drop the key it has, and soon after
	// a lookup cannot make it look the office up again.
	forger, _ := dearpost.NewSigningKey()
	x.clk.Advance(2 * time.Minute)
	lookups := x.offs.lookups()
	if s, _ := x.call(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("forged: %d", s)
	}
	if x.offs.lookups() != lookups {
		t.Fatal("looked up again within refetchEvery")
	}
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("after a forgery: %+v", r)
	}
	// The office really changes its key: its next request makes the gateway
	// look it up again.
	x.clk.Advance(refetchEvery)
	newKey, _ := dearpost.NewSigningKey()
	x.publish(wh.domain, newKey)
	wh.key = newKey
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("new key: %d", s)
	}
}

// A known office whose descriptor ran out is looked up in the slots kept
// for known offices, even while every first-time slot is held.
func TestGatewayExpiredDescriptorUsesReservedSlots(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		behindProxy(c)
		c.NewOfficeLookups = 2
	})
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatal(s)
	}
	x.clk.Advance(25 * time.Hour) // past valid_until
	x.publish(wh.domain, wh.key)
	started, release := x.offs.holdLookupsOf(func(d string) bool { return strings.Contains(d, "attacker") })
	var wg sync.WaitGroup
	for p := range 2 {
		o := x.office(fmt.Sprintf("s.attacker%d.example", p))
		req := from(x.signed(o, "/v0/signal", someSignal()), fmt.Sprintf("203.0.113.%d", p+1))
		wg.Go(func() { status(req) })
		<-started
	}
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatalf("known office with an expired descriptor: %d", s)
	}
	release()
	wg.Wait()
}

// knownOffices makes n offices under n registrable domains known, each
// from its own network.
func (x *gwTest) knownOffices(n int, format string) []testOffice {
	x.t.Helper()
	var out []testOffice
	for p := range n {
		o := x.office(fmt.Sprintf(format, p))
		if s := status(from(x.signed(o, "/v0/signal", someSignal()), fmt.Sprintf("10.%d.%d.1", 200+p/256, p%256))); s != http.StatusOK {
			x.t.Fatalf("%s: %d", o.domain, s)
		}
		out = append(out, o)
	}
	return out
}

// The review attack on the pool of known lookups: requests naming the
// attacker's own known offices, whose descriptors ran out and whose lookups
// hang, from 8 addresses. Those lookups take 8 of the slots kept for known
// offices; a known office whose descriptor ran out is looked up at once.
func TestGatewayForgedRequestsCannotStallKnownOffices(t *testing.T) {
	x := newGWTest(t, behindProxy)
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatal(s)
	}
	atk := x.knownOffices(8, "s.attacker%d.example")
	x.clk.Advance(25 * time.Hour) // every descriptor ran out
	x.publish(wh.domain, wh.key)
	for _, o := range atk {
		x.publish(o.domain, o.key)
	}
	started, release := x.offs.holdLookupsOf(func(d string) bool { return strings.Contains(d, "attacker") })
	forger, _ := dearpost.NewSigningKey()
	var wg sync.WaitGroup
	for p, o := range atk {
		req := from(x.signed(testOffice{domain: o.domain, key: forger}, "/v0/signal", someSignal()), fmt.Sprintf("203.0.%d.1", p+1))
		wg.Go(func() { status(req) })
		<-started
	}
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatalf("known office with an expired descriptor while forged requests hold known lookups: %d", s)
	}
	release()
	wg.Wait()
}

// Each registrable domain has a budget of lookup time for its known
// offices: lookups that hang spend it, and once it is spent the domain is
// not looked up until it refills, so a few domains cannot keep the pool of
// known lookups full. Others are not affected.
func TestGatewayKnownLookupTimeIsBudgetedPerDomain(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		behindProxy(c)
		c.KnownOfficeLookups = 1
		c.LookupTimeout = 300 * time.Millisecond
		c.OfficeLookupSeconds = 1 // burst: one second
	})
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatal(s)
	}
	atk := x.knownOffices(1, "s.attacker%d.example")[0]
	_, release := x.offs.holdLookupsOf(func(d string) bool { return strings.Contains(d, "attacker") })
	defer release()
	x.clk.Advance(25 * time.Hour) // the descriptors ran out
	x.publish(wh.domain, wh.key)
	limited := false
	for round := range 10 {
		x.clk.Advance(negativeTTL) // a domain whose lookup failed waits this long
		lookups := x.offs.lookups()
		s := status(from(x.signed(atk, "/v0/signal", someSignal()), "203.0.113.1"))
		if s == http.StatusTooManyRequests {
			if x.offs.lookups() != lookups {
				t.Fatal("looked up after the budget was spent")
			}
			if round > 4 {
				t.Fatalf("%d hanging lookups of 0.3 s within a budget of 1 s", round)
			}
			limited = true
			break
		}
		if s != http.StatusServiceUnavailable && s != http.StatusUnauthorized {
			t.Fatalf("round %d: hanging lookup: %d", round, s)
		}
		x.gw.offices.bg.Wait()
		if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
			t.Fatalf("round %d: another domain: %d", round, s)
		}
	}
	if !limited {
		t.Fatal("hanging lookups were never limited")
	}
}

// A request that does not verify makes the gateway look a known domain up
// again at most once every refetchEvery, in a pool of its own: hanging
// lookups there do not hold the lookups of known offices.
func TestGatewayRefetchIsLimitedAndApart(t *testing.T) {
	x := newGWTest(t, func(c *Config) { behindProxy(c); c.RefetchLookups = 2 })
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatal(s)
	}
	atk := x.knownOffices(3, "s.attacker%d.example")
	forger, _ := dearpost.NewSigningKey()
	x.clk.Advance(refetchEvery)
	started, release := x.offs.holdLookupsOf(func(d string) bool { return strings.Contains(d, "attacker") })
	var wg sync.WaitGroup
	for p, o := range atk[:2] {
		req := from(x.signed(testOffice{domain: o.domain, key: forger}, "/v0/signal", someSignal()), fmt.Sprintf("203.0.%d.1", p+1))
		wg.Go(func() { status(req) })
		<-started
	}
	// The refetch pool is full...
	lookups := x.offs.lookups()
	if s := status(from(x.signed(testOffice{domain: atk[2].domain, key: forger}, "/v0/signal", someSignal()), "203.0.9.1")); s != http.StatusServiceUnavailable {
		t.Fatalf("third refetch: %d", s)
	}
	// ...known offices are refreshed and looked up all the same.
	x.clk.Advance(25 * time.Hour)
	x.publish(wh.domain, wh.key)
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatalf("known office while the refetch pool is full: %d", s)
	}
	if x.offs.lookups() != lookups+1 {
		t.Fatalf("%d lookups, want 1", x.offs.lookups()-lookups)
	}
	release()
	wg.Wait()

	// Within refetchEvery of a lookup, a bad signature makes none.
	x.clk.Advance(time.Minute)
	lookups = x.offs.lookups()
	for p := range 5 {
		if s := status(from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), fmt.Sprintf("203.0.%d.1", 50+p))); s != http.StatusUnauthorized {
			t.Fatalf("forged: %d", s)
		}
	}
	x.clk.Advance(refetchEvery)
	for p := range 5 {
		if s := status(from(x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", someSignal()), fmt.Sprintf("203.0.%d.1", 60+p))); s != http.StatusUnauthorized {
			t.Fatalf("forged: %d", s)
		}
	}
	if x.offs.lookups() != lookups+1 {
		t.Fatalf("%d refetches of one domain in %v", x.offs.lookups()-lookups, refetchEvery+time.Minute)
	}
}

// A refresh that finds every slot taken waits for one instead of giving up.
func TestGatewayRefreshWaitsForASlot(t *testing.T) {
	x := newGWTest(t, func(c *Config) { behindProxy(c); c.KnownOfficeLookups = 1 })
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatal(s)
	}
	atk := x.knownOffices(1, "s.attacker%d.example")[0]
	x.clk.Advance(7 * time.Hour) // both are due for a refresh
	started, release := x.offs.holdLookupsOf(func(d string) bool { return strings.Contains(d, "attacker") })
	if s := status(from(x.signed(atk, "/v0/signal", someSignal()), "203.0.113.1")); s != http.StatusOK {
		t.Fatal(s)
	}
	<-started // its refresh holds the only slot
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatal(s)
	}
	release()
	x.gw.offices.bg.Wait()
	x.gw.offices.mu.Lock()
	fetched := x.gw.offices.known[wh.domain].fetched
	x.gw.offices.mu.Unlock()
	if !fetched.Equal(x.clk.Now()) {
		t.Fatal("the refresh gave up")
	}
}

// lockedBuffer collects log output from several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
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

// storedKeys returns the key and the past keys saved for domain.
func storedKeys(t *testing.T, store *memOffices, domain string) (key dearpost.HybridPublicKey, past []dearpost.HybridPublicKey) {
	t.Helper()
	store.mu.Lock()
	o, ok := store.m[domain]
	store.mu.Unlock()
	if !ok {
		t.Fatalf("%s not saved", domain)
	}
	if err := dearpost.Unmarshal(o.Key, &key); err != nil {
		t.Fatal(err)
	}
	for _, sp := range o.Past {
		var p dearpost.HybridPublicKey
		if err := dearpost.Unmarshal(sp.Key, &p); err != nil {
			t.Fatal(err)
		}
		past = append(past, p)
	}
	return key, past
}

func hasKey(keys []dearpost.HybridPublicKey, k dearpost.HybridPublicKey) bool {
	return slices.ContainsFunc(keys, k.Equal)
}

// The review attack on key changes: someone who controls the DNS or web
// server of a known post office for a while publishes their own key and
// signs with it. The gateway has to accept that key, which the domain
// publishes, but it keeps accepting the office's own key, also across a
// restart, and once the domain publishes the office's key again, the
// office's next request undoes the change.
func TestGatewayBriefTakeoverDoesNotLockOutTheOffice(t *testing.T) {
	store := &memOffices{}
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) {
		behindProxy(c)
		c.Offices = store
		c.Logger = slog.New(slog.NewTextHandler(logs, nil))
	})
	wh := x.office("writeme.here")
	real := wh.key.Public()
	h := x.mustRegister(wh, apnsToken)
	x.gw.SaveOffices()
	x.clk.Advance(refetchEvery)

	evil, _ := dearpost.NewSigningKey()
	x.publish(wh.domain, evil) // the takeover begins
	if s := status(from(x.signed(testOffice{domain: wh.domain, key: evil}, "/v0/signal", someSignal()), "203.0.113.5")); s != http.StatusOK {
		t.Fatalf("a key the domain publishes: %d", s)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "changed its domain key") {
		t.Fatalf("the change was not logged as a warning:\n%s", logs)
	}
	x.gw.SaveOffices()
	if _, past := storedKeys(t, store, wh.domain); !hasKey(past, real) {
		t.Fatal("the office's own key is not saved")
	}
	if _, err := x.trySignal(wh, h); err != nil {
		t.Fatalf("the office right after: %v", err)
	}
	x.restart()
	if _, err := x.trySignal(wh, h); err != nil {
		t.Fatalf("the office after a restart during the takeover: %v", err)
	}

	x.publish(wh.domain, wh.key) // the takeover ends
	x.clk.Advance(refetchEvery)
	// A request with its old key makes the gateway look again...
	if _, err := x.trySignal(wh, h); err != nil {
		t.Fatal(err)
	}
	x.gw.offices.bg.Wait()
	// ...and the next one undoes the change.
	if _, err := x.trySignal(wh, h); err != nil {
		t.Fatal(err)
	}
	x.gw.SaveOffices()
	if key, past := storedKeys(t, store, wh.domain); !key.Equal(real) || len(past) != 0 {
		t.Fatal("the change was not undone in the store")
	}
	if s := status(from(x.signed(testOffice{domain: wh.domain, key: evil}, "/v0/signal", someSignal()), "203.0.113.5")); s != http.StatusUnauthorized {
		t.Fatalf("the key of the takeover after it was undone: %d", s)
	}
}

// A lookup alone never replaces a known key: a new key it brings is
// accepted besides the known one for a while, and is taken only once a
// request verifies with it.
func TestGatewayLookupAloneDoesNotReplaceAKey(t *testing.T) {
	store := &memOffices{}
	x := newGWTest(t, func(c *Config) { c.Offices = store })
	wh := x.office("writeme.here")
	real := wh.key.Public()
	x.call(wh, "/v0/signal", someSignal(), nil)
	other, _ := dearpost.NewSigningKey()
	x.publish(wh.domain, other)
	x.clk.Advance(7 * time.Hour) // a refresh is due and brings the other key
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	x.gw.offices.bg.Wait()
	x.gw.SaveOffices()
	if key, past := storedKeys(t, store, wh.domain); !key.Equal(real) || len(past) != 0 {
		t.Fatal("a lookup replaced the saved key")
	}
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("the office's own key: %d", s)
	}
	// The other key was published for a while only; an hour later it is
	// no longer accepted without another lookup.
	x.publish(wh.domain, wh.key)
	x.clk.Advance(pendingTTL)
	if s, _ := x.call(testOffice{domain: wh.domain, key: other}, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("a key published for a while, an hour later: %d", s)
	}
}

// rotate makes o's domain publish a new key and sends a request with it,
// refetchEvery after the last lookup.
func (x *gwTest) rotate(o testOffice) testOffice {
	x.t.Helper()
	x.clk.Advance(refetchEvery)
	k, _ := dearpost.NewSigningKey()
	x.publish(o.domain, k)
	n := testOffice{domain: o.domain, key: k}
	if s, _ := x.call(n, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		x.t.Fatalf("new key: %d", s)
	}
	return n
}

// A domain changes its key at most twice within keyOverlap: a third new key
// is refused, not accepted at all, until a week after the first change.
// Going back to a past key is no change. Past keys are accepted for
// keyOverlap, not longer.
func TestGatewayKeyChangesPerWeek(t *testing.T) {
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	k1 := x.office("writeme.here")
	x.call(k1, "/v0/signal", someSignal(), nil)
	x.clk.Advance(24 * time.Hour)
	k2 := x.rotate(k1)
	x.clk.Advance(24 * time.Hour)
	k3 := x.rotate(k2)
	x.clk.Advance(refetchEvery)
	k4, _ := dearpost.NewSigningKey()
	x.publish(k1.domain, k4)
	refused := testOffice{domain: k1.domain, key: k4}
	for range 2 {
		if s, _ := x.call(refused, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
			t.Fatalf("a third change within a week: %d", s)
		}
		x.gw.offices.bg.Wait()
		x.clk.Advance(refetchEvery)
	}
	if !strings.Contains(logs.String(), "refused_until") {
		t.Fatalf("the refusal was not logged:\n%s", logs)
	}
	for _, o := range []testOffice{k1, k2, k3} {
		if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatalf("a key of the week: %d", s)
		}
	}
	// Going back is always allowed.
	x.publish(k1.domain, k2.key)
	x.clk.Advance(refetchEvery)
	x.call(k2, "/v0/signal", someSignal(), nil) // a past key: looks the domain up
	x.gw.offices.bg.Wait()
	if s, _ := x.call(k2, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	if s, _ := x.call(k3, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("the key after the one gone back to: %d", s)
	}
	// A week after the first change, one more is allowed.
	x.clk.Advance(6 * 24 * time.Hour)
	k5 := x.rotate(k2)
	if s, _ := x.call(k5, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	x.clk.Advance(keyOverlap)
	x.publish(k1.domain, k5.key)
	for _, o := range []testOffice{k1, k2} {
		if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
			t.Fatalf("a past key after keyOverlap: %d", s)
		}
	}
}

// Going back to a key drops the keys made after it, also one the post
// office moved to after a takeover: whoever holds the domain and a key of
// its own from before that move has the office's new key refused at once,
// while the office's key from before the takeover stays accepted for
// keyOverlap. The office that takes the domain back brings its new key
// back at once.
func TestGatewayRevertDropsTheOfficesNewKey(t *testing.T) {
	x := newGWTest(t, nil)
	k0 := x.office("writeme.here")
	x.call(k0, "/v0/signal", someSignal(), nil)
	x.clk.Advance(30 * 24 * time.Hour)
	ka := x.rotate(k0) // a takeover
	x.gw.offices.bg.Wait()
	x.clk.Advance(time.Hour)
	k1 := x.rotate(ka) // the office takes the domain back, with a new key
	x.gw.offices.bg.Wait()
	x.clk.Advance(time.Hour)
	x.revertTo(ka) // the domain taken again, back to the holder's key
	if s, _ := x.call(k1, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("the office's new key after the holder went back to its own: %d", s)
	}
	x.gw.offices.bg.Wait()
	if s, _ := x.call(k0, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("the office's key from before the takeover: %d", s)
	}
	x.gw.offices.bg.Wait()
	x.publish(k0.domain, k1.key) // the office takes the domain back
	x.clk.Advance(refetchEvery)
	x.call(k1, "/v0/signal", someSignal(), nil)
	x.gw.offices.bg.Wait()
	if s, _ := x.call(k1, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("the office's new key published again: %d", s)
	}
	x.clk.Advance(keyOverlap)
	if s, _ := x.call(k0, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("the office's key from before the takeover after its %v: %d", keyOverlap, s)
	}
}

// revertTo makes the domain of o publish its key again and has o sign
// with it until the gateway takes it back as the office's key.
func (x *gwTest) revertTo(o testOffice) {
	x.t.Helper()
	x.publish(o.domain, o.key)
	x.clk.Advance(refetchEvery)
	x.call(o, "/v0/signal", someSignal(), nil) // a past key: looks the domain up
	x.gw.offices.bg.Wait()
	if s, _ := x.call(o, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		x.t.Fatalf("going back: %d", s)
	}
	x.gw.offices.mu.Lock()
	defer x.gw.offices.mu.Unlock()
	if !x.gw.offices.known[o.domain].key.Equal(o.key.Public()) {
		x.t.Fatal("not taken back")
	}
}

// The review case of a short hijack: two changes of key that the office
// undid by going back to its own key took the changes it may make for a
// week, so it could not move to a new key, the prudent step after a
// hijack. Going back undoes them: the new key is accepted at once. Taking
// the domain again and again, and the office going back each time, never
// uses them up either, and the office's own key works throughout.
func TestGatewayRevertUndoesTheChanges(t *testing.T) {
	x := newGWTest(t, nil)
	k0 := x.office("writeme.here")
	x.call(k0, "/v0/signal", someSignal(), nil)
	x.clk.Advance(30 * 24 * time.Hour)
	ka := x.rotate(k0)
	x.gw.offices.bg.Wait()
	x.rotate(ka)
	x.gw.offices.bg.Wait()
	x.revertTo(k0)
	x.gw.offices.mu.Lock()
	n := len(x.gw.offices.known[k0.domain].changes)
	x.gw.offices.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d changes left after going back", n)
	}
	x.clk.Advance(time.Hour)
	k1 := x.rotate(k0) // the office's own new key, accepted at once

	// Ping-pong: taken and given back three times within a day.
	for range 3 {
		x.clk.Advance(time.Hour)
		x.rotate(k1)
		x.gw.offices.bg.Wait()
		if s, _ := x.call(k1, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatalf("the office's key while taken: %d", s)
		}
		x.revertTo(k1)
	}
	x.clk.Advance(time.Hour)
	x.rotate(k1) // its second own change within the week
	x.gw.offices.mu.Lock()
	n = len(x.gw.offices.known[k0.domain].changes)
	x.gw.offices.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d changes counted, want the office's own two", n)
	}
}

// The review attack on past keys: a takeover soon after a real change made
// two changes of its own and so pushed out the key the office had just
// changed to and kept signing with, for the rest of the takeover. Its
// second change is now refused, and the office's key stays accepted.
func TestGatewayLongTakeoverKeepsTheRecentKey(t *testing.T) {
	x := newGWTest(t, nil)
	k1 := x.office("writeme.here")
	x.call(k1, "/v0/signal", someSignal(), nil)
	x.clk.Advance(30 * 24 * time.Hour)
	k2 := x.rotate(k1) // a real change
	x.publish(k1.domain, k2.key)
	x.clk.Advance(time.Hour)
	x.gw.offices.bg.Wait()
	ka := x.rotate(k2) // the takeover
	x.gw.offices.bg.Wait()
	for range 12 {
		x.clk.Advance(refetchEvery)
		if s, _ := x.call(k2, "/v0/signal", someSignal(), nil); s != http.StatusOK {
			t.Fatalf("the office during the takeover: %d", s)
		}
		x.gw.offices.bg.Wait()
	}
	x.clk.Advance(refetchEvery)
	kb, _ := dearpost.NewSigningKey()
	x.publish(k1.domain, kb)
	second := testOffice{domain: k1.domain, key: kb}
	if s, _ := x.call(second, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("the second key of the takeover: %d", s)
	}
	x.gw.offices.bg.Wait()
	for _, c := range []struct {
		name string
		o    testOffice
		want int
	}{{"the office's key", k2, http.StatusOK}, {"the key before it", k1, http.StatusOK}, {"the takeover's key", ka, http.StatusOK}, {"its second key", second, http.StatusUnauthorized}} {
		if s, _ := x.call(c.o, "/v0/signal", someSignal(), nil); s != c.want {
			t.Errorf("%s: %d, want %d", c.name, s, c.want)
		}
	}
	x.publish(k1.domain, k2.key) // the takeover ends
	x.clk.Advance(refetchEvery)
	x.call(k2, "/v0/signal", someSignal(), nil)
	x.gw.offices.bg.Wait()
	if s, _ := x.call(k2, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	if s, _ := x.call(ka, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("the takeover's key after it ended: %d", s)
	}
}

// Of more past keys than kept, the one that verified a request least
// recently goes, however long each was current.
func TestKeepPastDropsTheLeastRecentlyUsed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	key := func() dearpost.HybridPublicKey {
		k, _ := dearpost.NewSigningKey()
		return k.Public()
	}
	long := pastKey{key: key(), since: now.Add(-300 * 24 * time.Hour), ended: now.Add(-2 * time.Hour), used: now.Add(-2 * time.Hour)}
	brief := pastKey{key: key(), since: now.Add(-2 * time.Hour), ended: now.Add(-time.Hour), used: now}
	last := pastKey{key: key(), since: now.Add(-time.Hour), ended: now, used: now.Add(-time.Minute)}
	past, _ := keepPast(nil, long)
	past, _ = keepPast(past, brief)
	kept, dropped := keepPast(past, last)
	if dropped != fingerprint(long.key) || len(kept) != 2 || !kept[0].key.Equal(brief.key) || len(past) != 2 {
		t.Fatalf("dropped %s, kept %d", dropped, len(kept))
	}
}

// The review attack on a real change of key: a takeover within keyOverlap
// of it must not lock the office out of its new key, and when the domain
// publishes that key again, the key of the takeover goes at once while the
// key from before the real change stays for the rest of its week.
func TestGatewayTakeoverSoonAfterARealChange(t *testing.T) {
	x := newGWTest(t, nil)
	k1 := x.office("writeme.here")
	x.call(k1, "/v0/signal", someSignal(), nil)
	k2 := x.rotate(k1) // a real change
	x.clk.Advance(24 * time.Hour)
	x.publish(k1.domain, k2.key)
	if s, _ := x.call(k2, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("after a day: %d", s)
	}
	x.gw.offices.bg.Wait()
	ka := x.rotate(k2) // the takeover
	if s, _ := x.call(k2, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("the office during the takeover: %d", s)
	}
	x.gw.offices.bg.Wait()
	x.clk.Advance(refetchEvery)
	if s, _ := x.call(k2, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("the office 10 minutes later: %d", s)
	}
	x.gw.offices.bg.Wait()

	x.publish(k1.domain, k2.key) // the takeover ends
	x.clk.Advance(refetchEvery)
	if s, _ := x.call(k2, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	x.gw.offices.bg.Wait() // the lookup it caused finds k2
	if s, _ := x.call(k2, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	if s, _ := x.call(ka, "/v0/signal", someSignal(), nil); s != http.StatusUnauthorized {
		t.Fatalf("the key of the takeover after k2 came back: %d", s)
	}
	if s, _ := x.call(k1, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatalf("the key from before the real change, within its week: %d", s)
	}
}

// Warnings about domain keys come at most once a minute per registrable
// domain, so a domain whose subdomains keep changing keys cannot fill the
// log; other domains are still logged.
func TestKeyWarningsAreThrottledPerDomain(t *testing.T) {
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	c := x.gw.offices
	warn := func(group, office string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.keyWarn(domOf(group), slog.LevelWarn, x.clk.Now(), "a known post office changed its domain key", "office", office)
	}
	for _, o := range []string{"a.flappy.example", "b.flappy.example", "a.flappy.example"} {
		warn("flappy.example", o)
	}
	if n := strings.Count(logs.String(), "changed its domain key"); n != 1 {
		t.Fatalf("%d warnings for one registrable domain within a minute", n)
	}
	warn("other.example", "other.example")
	x.clk.Advance(keyWarnEvery)
	warn("flappy.example", "a.flappy.example")
	out := logs.String()
	if n := strings.Count(out, "changed its domain key"); n != 3 || !strings.Contains(out, "left_out=2") {
		t.Fatalf("after a minute:\n%s", out)
	}

	// Left out with no further warning: said by the cleanup once the
	// minute is over, and only once.
	warn("flappy.example", "b.flappy.example")
	warn("flappy.example", "c.flappy.example")
	x.gw.Cleanup()
	if strings.Contains(logs.String(), "were left out") {
		t.Fatal("flushed within the minute")
	}
	x.clk.Advance(keyWarnEvery)
	x.gw.Cleanup()
	x.gw.Cleanup()
	if n := strings.Count(logs.String(), "were left out\" domain=flappy.example left_out=2"); n != 1 {
		t.Fatalf("not flushed once:\n%s", logs)
	}
}

// A store written by the version before key changes were kept gets the
// new columns, and its keys load.
func TestOfficeDBAddsColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "offices.db")
	old, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE offices (domain TEXT PRIMARY KEY, key BLOB NOT NULL, valid_until INTEGER NOT NULL,
		fetched INTEGER NOT NULL, last_used INTEGER NOT NULL) WITHOUT ROWID;
		INSERT INTO offices VALUES ('a.example', x'0102', 10, 5, 7)`); err != nil {
		t.Fatal(err)
	}
	old.Close()
	db, err := OpenOfficeDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.LoadOffices()
	if err != nil || len(got) != 1 || got[0].Past != nil || got[0].Since != 0 || got[0].FirstSeen != 0 || got[0].ProofOfName {
		t.Fatalf("%+v %v", got, err)
	}
	b := StoredOffice{Domain: "b.example", Key: []byte{3}, ValidUntil: 20, Fetched: 6, LastUsed: 8, Since: 5,
		Past: []StoredPastKey{{Key: []byte{4}, Since: 1, Ended: 5, Until: 99}}, FirstSeen: 4}
	if err := db.SaveOffices([]StoredOffice{b}, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = db.LoadOffices()
	if len(got) != 2 || !slices.ContainsFunc(got, func(o StoredOffice) bool {
		return o.Domain == "b.example" && o.Since == 5 && o.FirstSeen == 4 && len(o.Past) == 1 && o.Past[0].Until == 99 && slices.Equal(o.Past[0].Key, []byte{4})
	}) {
		t.Fatalf("%+v", got)
	}
}

// A first-time lookup from an address does not hold up the lookup of a
// known post office from the same address.
func TestGatewayKnownLookupsHaveTheirOwnAddressLimit(t *testing.T) {
	x := newGWTest(t, behindProxy)
	wh := x.office("writeme.here")
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatal(s)
	}
	x.clk.Advance(25 * time.Hour) // past valid_until
	x.publish(wh.domain, wh.key)
	started, release := x.offs.holdLookupsOf(func(d string) bool { return d == "slow.example" })
	slow := x.office("slow.example")
	req := from(x.signed(slow, "/v0/signal", someSignal()), "192.0.2.10")
	done := make(chan int, 1)
	go func() { done <- status(req) }()
	<-started
	if s := status(from(x.signed(wh, "/v0/signal", someSignal()), "192.0.2.10")); s != http.StatusOK {
		t.Fatalf("known office next to a first-time lookup from its address: %d", s)
	}
	release()
	<-done
}

// The time of use is saved about once a day, and a refresh that finds the
// same key saves only the times.
func TestGatewaySavesUseWithoutTheKey(t *testing.T) {
	store := &recordingOffices{}
	x := newGWTest(t, func(c *Config) { c.Offices = store })
	wh := x.office("writeme.here")
	x.call(wh, "/v0/signal", someSignal(), nil)
	x.gw.SaveOffices()
	if len(store.puts) != 1 || store.puts[0].Key == nil {
		t.Fatalf("first save: %+v", store.puts)
	}
	x.clk.Advance(time.Hour)
	x.call(wh, "/v0/signal", someSignal(), nil)
	x.gw.SaveOffices()
	if len(store.puts) != 1 {
		t.Fatal("saved again within the day")
	}
	x.clk.Advance(savedEvery)
	x.publish(wh.domain, wh.key) // the background refresh finds the same key
	x.call(wh, "/v0/signal", someSignal(), nil)
	x.gw.offices.bg.Wait()
	x.gw.SaveOffices()
	if len(store.puts) != 2 || store.puts[1].Key != nil || store.puts[1].LastUsed != x.clk.Now().Unix() || store.puts[1].Fetched != x.clk.Now().Unix() {
		t.Fatalf("times not saved, or the key written again: %+v", store.puts[1:])
	}
	// A new key is written in full.
	x.clk.Advance(refetchEvery)
	k2, _ := dearpost.NewSigningKey()
	x.publish(wh.domain, k2)
	wh.key = k2
	if s, _ := x.call(wh, "/v0/signal", someSignal(), nil); s != http.StatusOK {
		t.Fatal(s)
	}
	x.gw.SaveOffices()
	if len(store.puts) != 3 || store.puts[2].Key == nil {
		t.Fatalf("new key: %+v", store.puts[2:])
	}
}

// recordingOffices records what is saved.
type recordingOffices struct {
	mu   sync.Mutex
	puts []StoredOffice
}

func (r *recordingOffices) LoadOffices() ([]StoredOffice, error) { return nil, nil }

func (r *recordingOffices) SaveOffices(put []StoredOffice, _ []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.puts = append(r.puts, put...)
	return nil
}

// devToken is an APNs token of the test app for device i.
func devToken(i byte) dearpost.PushToken {
	t := apnsToken
	t.Token = bytes.Repeat([]byte{i}, 32)
	return t
}

// The review attack on establishment: the three devices of one operator
// made every domain whose post office pushed to them established. A device
// counts for the first registrable domain that reached it only, also for
// its days, until that domain is forgotten.
func TestGatewayADeviceCountsForOneDomain(t *testing.T) {
	x := newGWTest(t, nil)
	var sybils []testOffice
	handles := map[string][][]byte{}
	for i := range 5 {
		o := x.office(fmt.Sprintf("sybil%d.example", i))
		sybils = append(sybils, o)
		for d := range 3 {
			handles[o.domain] = append(handles[o.domain], x.mustRegister(o, devToken(byte(d+1))))
		}
	}
	for range 3 {
		for _, o := range sybils {
			x.signal(o, handles[o.domain]...)
		}
		x.clk.Advance(24 * time.Hour)
	}
	x.clk.Advance(establishedAge)
	var established []string
	for _, o := range sybils {
		if x.gw.offices.established(domOf(o.domain), x.clk.Now()) {
			established = append(established, o.domain)
		}
	}
	if len(established) != 1 || established[0] != sybils[0].domain {
		t.Fatalf("established with the same three devices: %v", established)
	}
	c := x.gw.offices
	c.mu.Lock()
	owned := len(c.devices)
	c.mu.Unlock()
	if owned != 3 {
		t.Fatalf("%d devices held", owned)
	}
	// Once the domain that held them is forgotten, they count for another.
	c.mu.Lock()
	c.dropKnownLocked(c.known[sybils[0].domain])
	owned = len(c.devices)
	c.mu.Unlock()
	if owned != 0 {
		t.Fatalf("%d devices held after their domain was forgotten", owned)
	}
	for range 3 {
		x.signal(sybils[1], handles[sybils[1].domain]...)
		x.clk.Advance(24 * time.Hour)
	}
	if !x.gw.offices.established(domOf(sybils[1].domain), x.clk.Now()) {
		t.Fatal("the devices of a forgotten domain do not count for another")
	}
}

// A registrable domain is established once its first known post office
// has been known for a week, across restarts and key changes, and push
// services accepted its pushes to three devices on three days. Only the
// counts are kept, in the store too.
func TestGatewayEstablishedDomains(t *testing.T) {
	store := &memOffices{}
	x := newGWTest(t, func(c *Config) { c.Offices = store })
	wh := x.office("writeme.here")
	x.call(wh, "/v0/signal", someSignal(), nil)
	now := func() time.Time { return x.clk.Now() }
	established := func() bool { return x.gw.offices.established(domOf("writeme.here"), now()) }
	var hs [][]byte
	for i := range 3 {
		hs = append(hs, x.mustRegister(wh, devToken(byte(i+1))))
	}
	// One device on three days: not enough.
	for range 3 {
		x.signal(wh, hs[0])
		x.clk.Advance(24 * time.Hour)
	}
	x.clk.Advance(establishedAge)
	if established() {
		t.Fatal("established with one device")
	}
	x.signal(wh, hs[1], hs[2])
	if !established() {
		t.Fatal("not established")
	}
	x.gw.offices.save()
	store.mu.Lock()
	o := store.m["writeme.here"]
	store.mu.Unlock()
	if o.ProofDevices != proofDevices || o.ProofDays != proofDays {
		t.Fatalf("saved %d devices, %d days", o.ProofDevices, o.ProofDays)
	}
	x.restart()
	if !established() {
		t.Fatal("not established after a restart")
	}

	// Known for a week, across key changes and restarts.
	n := x.office("new.example")
	x.call(n, "/v0/signal", someSignal(), nil)
	for i := range 3 {
		x.signal(n, x.mustRegister(n, devToken(byte(10+i))))
		x.clk.Advance(24 * time.Hour)
	}
	sub := x.office("mail.new.example")
	x.call(sub, "/v0/signal", someSignal(), nil)
	x.rotate(n)
	x.restart()
	x.clk.Advance(establishedAge - 3*24*time.Hour - time.Hour)
	if x.gw.offices.established(domOf("new.example"), now()) {
		t.Fatal("established early")
	}
	x.clk.Advance(time.Hour)
	if !x.gw.offices.established(domOf("new.example"), now()) {
		t.Fatal("not established after a week")
	}
	if x.gw.offices.established(domOf("never.example"), now()) {
		t.Fatal("an unknown domain is established")
	}

	// Kept before first_seen and the proof existed: long known, but its
	// pushes must reach devices again.
	old := x.office("old.example")
	x.call(old, "/v0/signal", someSignal(), nil)
	x.gw.offices.bg.Wait()
	if err := x.gw.offices.save(); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	o = store.m["old.example"]
	if o.FirstSeen == 0 {
		t.Error("first seen not saved")
	}
	o.FirstSeen = 0
	store.m["old.example"] = o
	store.mu.Unlock()
	x.restart()
	if x.gw.offices.established(domOf("old.example"), now()) {
		t.Fatal("established without pushes")
	}
	// Three devices on one day: not enough.
	var oh [][]byte
	for i := range 3 {
		oh = append(oh, x.mustRegister(old, devToken(byte(20+i))))
	}
	x.signal(old, oh...)
	x.clk.Advance(24 * time.Hour)
	x.signal(old, oh[0])
	if x.gw.offices.established(domOf("old.example"), now()) {
		t.Fatal("established with pushes on two days")
	}
	x.clk.Advance(24 * time.Hour)
	x.signal(old, oh[0])
	if !x.gw.offices.established(domOf("old.example"), now()) {
		t.Fatal("a post office kept before is not established")
	}
}

// Rows saved before names under a private suffix were counted apart carry
// the counts of the whole suffix: such a name does not inherit them and
// starts unproven, while a registrable domain keeps its own. What the
// gateway saves since is the name's own and is restored.
func TestGatewayNamesDoNotInheritTheSuffixsProof(t *testing.T) {
	store := &memOffices{}
	x := newGWTest(t, func(c *Config) { c.Offices = store })
	home, other := x.office("home.duckdns.org"), x.office("example.net")
	for _, o := range []testOffice{home, other} {
		x.call(o, "/v0/signal", someSignal(), nil)
	}
	x.clk.Advance(establishedAge)
	x.gw.offices.bg.Wait()
	if err := x.gw.offices.save(); err != nil {
		t.Fatal(err)
	}
	day := x.clk.Now().Unix() / 86400
	store.mu.Lock()
	for _, d := range []string{home.domain, other.domain} {
		o := store.m[d]
		o.ProofDevices, o.ProofDays, o.ProofDay, o.ProofOfName = proofDevices, proofDays, day, false
		store.m[d] = o
	}
	store.mu.Unlock()
	x.restart()
	now := x.clk.Now()
	if x.gw.offices.established(domOf(home.domain), now) {
		t.Fatal("a name inherited the proof of its suffix")
	}
	if !x.gw.offices.established(domOf(other.domain), now) {
		t.Fatal("a registrable domain lost its proof")
	}
	// The name proves itself, and that is kept.
	for i := range proofDays {
		var hs [][]byte
		for j := range proofDevices {
			hs = append(hs, x.mustRegister(home, devToken(byte(40+3*i+j))))
		}
		x.signal(home, hs...)
		x.clk.Advance(24 * time.Hour)
	}
	if !x.gw.offices.established(domOf(home.domain), x.clk.Now()) {
		t.Fatal("the name does not prove itself")
	}
	x.restart()
	if !x.gw.offices.established(domOf(home.domain), x.clk.Now()) {
		t.Fatal("the name's own proof not kept")
	}
}

// The subdomains of one registrable domain get a few first-time lookups an
// hour, whoever asks: a wildcard domain that publishes a post office for
// every name cannot spend the lookups new post offices need.
func TestGatewayFirstTimeLookupsPerDomain(t *testing.T) {
	x := newGWTest(t, func(c *Config) { behindProxy(c); c.NewOfficesPerDomain = 60 })
	limited := 0
	for i := range 20 {
		o := x.office(fmt.Sprintf("s%d.wildcard.example", i))
		switch s := status(from(x.signed(o, "/v0/signal", someSignal()), fmt.Sprintf("10.%d.0.1", i))); s {
		case http.StatusOK:
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Fatalf("%d: %d", i, s)
		}
	}
	if limited != 10 {
		t.Fatalf("%d of 20 limited, want 10 past the burst", limited)
	}
	if s := status(from(x.signed(x.office("new.example"), "/v0/signal", someSignal()), "10.200.0.1")); s != http.StatusOK {
		t.Fatalf("another domain: %d", s)
	}
	x.clk.Advance(time.Minute)
	if s := status(from(x.signed(x.office("late.wildcard.example"), "/v0/signal", someSignal()), "10.201.0.1")); s != http.StatusOK {
		t.Fatalf("a minute later: %d", s)
	}
}

// Lookups that find no post office, from as many networks as it takes,
// spend their own bucket first, not the one for new post offices.
func TestGatewayFailedLookupsHaveTheirOwnBucket(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		behindProxy(c)
		c.NewOfficesPerHour, c.NewOfficeBurst = 60, 5
		c.FailedLookupsPerHour = 60 // burst 5 as well
	})
	stranger, _ := dearpost.NewSigningKey()
	fail := func(i int) int {
		o := testOffice{domain: fmt.Sprintf("nx%d.example", i), key: stranger}
		return status(from(x.signed(o, "/v0/signal", someSignal()), fmt.Sprintf("10.%d.0.1", i)))
	}
	for i := range 5 {
		if s := fail(i); s != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i, s)
		}
	}
	for i := range 5 {
		if s := status(from(x.signed(x.office(fmt.Sprintf("o%d.example", i)), "/v0/signal", someSignal()), fmt.Sprintf("10.100.%d.1", i))); s != http.StatusOK {
			t.Fatalf("new office %d after the failures: %d", i, s)
		}
	}
	// Both are spent now: further failures, and new post offices, wait.
	if s := fail(10); s != http.StatusServiceUnavailable {
		t.Fatalf("past both buckets: %d", s)
	}
	// A minute later each bucket has one more. The first failure takes
	// its own; the second, past it, counts against new post offices.
	x.clk.Advance(time.Minute)
	for i := range 2 {
		if s := fail(11 + i); s != http.StatusUnauthorized {
			t.Fatalf("a minute later, failure %d: %d", i, s)
		}
	}
	if s := status(from(x.signed(x.office("late.example"), "/v0/signal", someSignal()), "10.150.0.1")); s != http.StatusServiceUnavailable {
		t.Fatalf("new office after failures past their bucket: %d", s)
	}
}
