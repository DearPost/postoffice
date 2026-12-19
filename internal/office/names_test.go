package office

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

func TestNamesReserved(t *testing.T) {
	file := filepath.Join(t.TempDir(), "reserved")
	os.WriteFile(file, []byte("# mailboxes on the mail server\nOwner.Name@example.net\n\nsales\n"), 0o600)
	n, err := NewNames(file, "willowme", "harbour")
	if err != nil {
		t.Fatal(err)
	}
	own := map[string]bool{
		// Mail operations, service names, look-alikes of them.
		"postmaster": true, "p0stmaster": true, "abuse": true, "admin": true, "adm1n": true,
		"no-reply": true, "no_reply": true, "noreply": true, "mailer-daemon": true, "support": true,
		// The example address of the sites and apps.
		"yourname": true, "your.name": true, "your_name": true, "y0urname": true,
		// Names for tests and examples, with digits around them, but not
		// family names that only look like them.
		"test": true, "t3st": true, "test1": true, "test4": true, "test.123": true, "123test": true,
		"tester": true, "test-user": true, "test_user_7": true, "demo": true, "demo2": true, "demo-2024": true,
		"example": true, "sample": true, "user": true, "user001": true, "guest": true, "nobody": true,
		"john.doe": true, "jane_doe": true, "temp": true, "qwerty123": true, "my.name": true,
		"testino": false, "testarossa": false, "demos.k": false, "demosthenes": false, "demon": false,
		"user.anna": false, "guestbook": false, "dev": false, "beta": false, "john": false, "name.anna": false,
		// Names the operator may need, or that would pass for the service.
		"privacy": true, "legal": true, "billing": true, "login": true, "owner": true, "mail": true,
		// Project names, inside names and made to look like them: folded
		// characters and separators, doubled letters, swapped neighbours,
		// "vv" and "cl" for "w" and "d".
		"dearpost": true, "dear.post": true, "dear-post": true, "dearp0st": true, "dear-p0st": true,
		"deaarpost": true, "dearposst": true, "dearpots": true, "daerpost": true, "clearpost": true,
		"dearposts": true, "anna.dearpost": true, "deaarpost.anna": true, "dearpots.anna": true,
		"willowme": true, "willow.me": true, "wil1owme": true, "willowrne": true, "willowmee": true,
		"vvillowme": true, "wilolwme": true, "harbour": true, "h4rbour": true, "harbuor": true, "hharbour": true,
		"harbour.anna": true, "anna.harbourr": true,
		// One other letter changed, added or left out: ordinary words.
		"harbor": false, "nearpost": false, "wallowme": false, "deerpost": false, "dearpst": false,
		"harbur": false, "harbors": false, "harborage": false, "dearest": false, "bearpost": false,
		"willowmo": false, "pillow": false,
		// Operator's mailboxes.
		"owner.name": true, "ownername": true, "sales": true,
		// Slurs, whole and inside names.
		"fuckyou": true, "anna.fuck": true, "shit": true, "cunt": true,
		// Ordinary names and words.
		"anna": false, "anna.k": false, "boris": false, "therapist": false, "scunthorpe": false,
		"slutsky": false, "rebate": false, "harborview": false, "pearlharbor": false, "shitake": false,
		"postman": false, "dearanna": false, "info.anna": false, "testa": false, "classic": false,
	}
	for local, want := range own {
		if got := n.Reserved(local+"@example.org", true); got != want {
			t.Errorf("%s on our domain: reserved=%v, want %v", local, got, want)
		}
	}
	// On a hosted domain only mail operations and slurs are reserved.
	hosted := map[string]bool{"postmaster": true, "abuse": true, "fuckyou": true, "admin": false, "dearpost": false, "sales": false, "info": false}
	for local, want := range hosted {
		if got := n.Reserved(local+"@example.org", false); got != want {
			t.Errorf("%s on a hosted domain: reserved=%v, want %v", local, got, want)
		}
	}
}

// The operator's own names are settings, and a name too short to keep
// without taking ordinary names away is refused at start.
func TestProjectNames(t *testing.T) {
	plain, err := NewNames("")
	if err != nil {
		t.Fatal(err)
	}
	for _, local := range []string{"willowme", "harbour.anna"} {
		if plain.Reserved(local+"@example.org", true) {
			t.Errorf("%s is reserved without a setting", local)
		}
	}
	for _, bad := range []string{"", "ann", "Harbour", "har-bour", "harb0ur", strings.Repeat("a", 33)} {
		if _, err := NewNames("", "willowme", bad); err == nil {
			t.Errorf("project name %q accepted", bad)
		}
	}
}

func TestLooksLike(t *testing.T) {
	for _, c := range []struct {
		s, p string
		want bool
	}{
		{"dearpost", "dearpost", true}, {"deaarpost", "dearpost", true}, {"dearpost", "deaarpost", true},
		{"daerpost", "dearpost", true}, {"dearpots", "dearpost", true}, {"ab", "ba", true},
		{"deerpost", "dearpost", false}, {"nearpost", "dearpost", false}, {"dearpst", "dearpost", false},
		{"dearposts", "dearpost", false}, {"xdearpost", "dearpost", false}, {"deerpots", "dearpost", false},
		{"abc", "cba", false}, {"", "a", false}, {"aa", "a", true},
	} {
		if got := looksLike(c.s, c.p); got != c.want {
			t.Errorf("looksLike(%q, %q) = %v", c.s, c.p, got)
		}
	}
}

func TestNameSkeletonMatchesFoldOnCommonCases(t *testing.T) {
	// The skeleton (protocol) is a subset of the folding used for reserved
	// names: names with one skeleton also fold alike.
	for _, pair := range [][2]string{{"anna.k", "annak"}, {"rnaria", "maria"}, {"b0ris", "boris"}, {"ann1", "annl"}} {
		if dearpost.NameSkeleton(pair[0]) != dearpost.NameSkeleton(pair[1]) || fold(pair[0]) != fold(pair[1]) {
			t.Errorf("%s and %s", pair[0], pair[1])
		}
	}
}

func FuzzNamesReserved(f *testing.F) {
	n, err := NewNames("")
	if err != nil {
		f.Fatal(err)
	}
	f.Add("dearpost")
	f.Add("a.b-c_d")
	f.Fuzz(func(t *testing.T, local string) {
		addr, err := dearpost.NormalizeAddress(local + "@example.org")
		if err != nil {
			return
		}
		n.Reserved(addr, true)
		n.Reserved(addr, false)
	})
}

func TestClientAddr(t *testing.T) {
	o := &Office{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("::1/128")}}}
	req := func(remote string, xff ...string) *http.Request {
		r, _ := http.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		for _, x := range xff {
			r.Header.Add("X-Forwarded-For", x)
		}
		return r
	}
	for _, c := range []struct {
		r    *http.Request
		want string
	}{
		{req("203.0.113.5:1234"), "203.0.113.5"},
		{req("203.0.113.5:1234", "198.51.100.1"), "203.0.113.5"}, // untrusted peers cannot claim another address
		{req("10.1.2.3:80", "198.51.100.1"), "198.51.100.1"},
		{req("10.1.2.3:80", "198.51.100.1, 10.9.9.9"), "198.51.100.1"},
		{req("10.1.2.3:80", "192.0.2.66, 198.51.100.1"), "198.51.100.1"}, // the client cannot prepend a fake hop
		{req("10.1.2.3:80", "198.51.100.1", "10.2.2.2"), "198.51.100.1"},
		{req("[::1]:80", "2001:db8::7"), "2001:db8::7"},
		{req("10.1.2.3:80", "not-an-ip"), "10.1.2.3"},
		{req("10.1.2.3:80"), "10.1.2.3"},
		{req("[::ffff:203.0.113.5]:1"), "203.0.113.5"},
	} {
		if got := o.clientAddr(c.r).String(); got != c.want {
			t.Errorf("%s %v: %s, want %s", c.r.RemoteAddr, c.r.Header.Values("X-Forwarded-For"), got, c.want)
		}
	}
}

func TestNetLimiter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newNetLimiter(3600, 2, 3600, 3, 4)
	a := netip.MustParseAddr("2001:db8:1:2::1")
	b := netip.MustParseAddr("2001:db8:1:2::ffff") // same /64
	c := netip.MustParseAddr("2001:db8:1:3::1")    // same /48, other /64
	if ok, _ := l.allow(a, now); !ok {
		t.Fatal("first request refused")
	}
	if ok, _ := l.allow(b, now); !ok {
		t.Fatal("second request refused")
	}
	if ok, _ := l.allow(b, now); ok {
		t.Fatal("a /64 got more than its burst")
	}
	if ok, _ := l.allow(c, now); ok {
		t.Fatal("a /48 got more than its burst") // the /48 paid for every request so far
	}
	// The table of networks is bounded, and a full table never turns a new
	// network away: it takes the place of an idle one.
	for i := range 10 {
		if ok, _ := l.allow(netip.AddrFrom4([4]byte{198, 51, byte(i), 1}), now); !ok {
			t.Fatalf("new network %d refused", i)
		}
	}
	if l.narrow.size() > 4 || l.wide.size() > 4 {
		t.Fatalf("tables grew to %d and %d", l.narrow.size(), l.wide.size())
	}
	l.cleanup(now.Add(time.Hour))
	if ok, _ := l.allow(netip.MustParseAddr("192.0.2.1"), now.Add(time.Hour)); !ok {
		t.Fatal("new network refused after cleanup")
	}
}

// TestNetLimiterFlood: an attacker with a whole /32 cannot lock out the
// other people of that provider, nor fill the tables; a /48 that sends
// from many /64s at once is counted as one network.
func TestNetLimiterFlood(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newNetLimiter(10, 2, 20, 4, 1000)
	in32 := func(site, sub int) netip.Addr { // 2001:db8:<site>:<sub>::1
		return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(site >> 8), byte(site), byte(sub >> 8), byte(sub), 0, 0, 0, 0, 0, 0, 0, 1})
	}
	// Many /48s of one /32, three rounds each.
	for round := range 3 {
		for i := range 5000 {
			l.allow(in32(i, 0), now.Add(time.Duration(round)*time.Second))
		}
	}
	if l.narrow.size() > 1000 || l.wide.size() > 1000 || len(l.sites) > 1000 {
		t.Fatalf("tables grew to %d, %d and %d", l.narrow.size(), l.wide.size(), len(l.sites))
	}
	// Nothing is grouped by /32: another /48 of the same provider gets in.
	if ok, _ := l.allow(in32(60000, 1), now.Add(3*time.Second)); !ok {
		t.Fatal("a person on the attacker's /32 was locked out")
	}
	for i := range 50 {
		if ok, _ := l.allow(netip.AddrFrom4([4]byte{203, 0, byte(i), 7}), now.Add(3*time.Second)); !ok {
			t.Fatalf("IPv4 person %d refused during the flood", i)
		}
	}

	// One /48 from many /64s: after siteAggregate of them it is one
	// network in the narrow table, so it cannot fill it, and the wide
	// bucket stops it.
	l = newNetLimiter(3600, 2, 1e6, 1e6, 1000)
	allowed := 0
	for sub := range 500 {
		if ok, _ := l.allow(in32(7, sub), now); ok {
			allowed++
		}
	}
	if l.narrow.size() > siteAggregate+1 || l.sites["2001:db8:7::/48"] != siteAggregate {
		t.Fatalf("narrow table %d entries, %d /64s of the /48", l.narrow.size(), l.sites["2001:db8:7::/48"])
	}
	if allowed != siteAggregate+2 { // one request per /64, then the /48's burst
		t.Fatalf("%d requests of the busy /48 allowed", allowed)
	}
	// Another /48 is not affected.
	if ok, _ := l.allow(in32(8, 1), now); !ok {
		t.Fatal("a quiet /48 refused")
	}
	// When its /64s go idle, the /48 counts them one by one again.
	l.cleanup(now.Add(time.Hour))
	if len(l.sites) != 0 || l.narrow.size() != 0 {
		t.Fatalf("after cleanup: %d sites, %d narrow", len(l.sites), l.narrow.size())
	}
	if ok, _ := l.allow(in32(7, 999), now.Add(time.Hour)); !ok || !l.narrow.has("2001:db8:7:3e7::/64") {
		t.Fatal("the /48 is still aggregated after its /64s went idle")
	}

	// Eviction keeps the /48 counts in step with the narrow table.
	l = newNetLimiter(3600, 2, 1e6, 1e6, 8)
	for site := range 100 {
		for sub := range 3 {
			l.allow(in32(site, sub), now)
		}
	}
	total := 0
	for _, n := range l.sites {
		total += n
	}
	if total != l.narrow.size() || l.narrow.size() > 8 {
		t.Fatalf("%d /64s counted, %d in the table", total, l.narrow.size())
	}

	// A narrow-only limiter (rebinds, challenges) never counts anyone
	// together with their neighbours.
	r := newNarrowLimiter(3600, 2, 1000)
	for sub := range 500 {
		if ok, _ := r.allow(in32(7, sub), now); !ok {
			t.Fatalf("/64 %d refused because of its neighbours", sub)
		}
	}
	for range 2 {
		r.allow(netip.MustParseAddr("192.0.2.1"), now)
	}
	if ok, _ := r.allow(netip.MustParseAddr("192.0.2.2"), now); !ok {
		t.Fatal("an IPv4 neighbour refused")
	}
	if ok, _ := r.allow(netip.MustParseAddr("192.0.2.1"), now); ok {
		t.Fatal("a narrow network got more than its burst")
	}
	narrow, wide := networkKeys(netip.MustParseAddr("2001:db8:1:2::1"), false)
	if narrow != "2001:db8:1:2::/64" || wide != "2001:db8:1::/48" {
		t.Fatalf("keys %s %s", narrow, wide)
	}
}

func TestChallengesAndTickets(t *testing.T) {
	s, err := loadOrCreateSecret(filepath.Join(t.TempDir(), "registration.key"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	c, exp := s.newChallenge(now)
	id, e, err := s.checkChallenge(c, now.Add(time.Minute))
	if err != nil || len(id) != 16 || e != exp.Unix() {
		t.Fatalf("challenge: %v", err)
	}
	if _, _, err := s.checkChallenge(c, exp); err != errChallengeExpired {
		t.Fatalf("expired: %v", err)
	}
	for i := range c {
		bad := append([]byte(nil), c...)
		bad[i] ^= 0x80
		if _, _, err := s.checkChallenge(bad, now); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	other, _ := loadOrCreateSecret(filepath.Join(t.TempDir(), "registration.key"))
	if _, _, err := other.checkChallenge(c, now); err == nil {
		t.Fatal("another office's challenge accepted")
	}
	tk := s.newTicket("a@x.test", []byte("fp"), 4, 99, now)
	if err := s.checkTicket(tk, "a@x.test", []byte("fp"), 4, 99, now); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []error{
		s.checkTicket(tk, "b@x.test", []byte("fp"), 4, 99, now),
		s.checkTicket(tk, "a@x.test", []byte("fq"), 4, 99, now),
		s.checkTicket(tk, "a@x.test", []byte("fp"), 5, 99, now),
		s.checkTicket(tk, "a@x.test", []byte("fp"), 4, 98, now),
		s.checkTicket(tk, "a@x.test", []byte("fp"), 4, 99, now.Add(ticketTTL)),
	} {
		if bad == nil {
			t.Fatal("ticket accepted for something else")
		}
	}
	if string(s.accountHash("apple", "1")) == string(s.accountHash("google", "1")) ||
		string(s.accountHash("apple", "1")) == string(other.accountHash("apple", "1")) {
		t.Fatal("account hashes collide across providers or offices")
	}
}
