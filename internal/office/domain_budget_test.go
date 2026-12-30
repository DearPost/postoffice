package office

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
)

// firstLettersFrom sends first letters of new senders at domain until one
// is refused, at most n, and returns how many were taken.
func firstLettersFrom(t *testing.T, o *testOffice, domain string, n int) int {
	t.Helper()
	for i := range n {
		rec := httptest.NewRecorder()
		_, settle, ok := o.admitRemoteLetter(rec, context.Background(), fmt.Sprintf("s%d@%s", i, domain), domain, "bob@a.test", nil)
		if !ok {
			if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
				t.Fatalf("%s: refused with %d and no time", domain, rec.Code)
			}
			return i
		}
		settle(true)
	}
	return n
}

// missesFrom looks up missing addresses for new writers at domain until one
// is refused, at most n, and returns how many were answered.
func missesFrom(o *testOffice, domain string, n int) int {
	for i := range n {
		// A writer over the floor uses only the first budget.
		writer := "w" + strconv.Itoa(i/writerMissesBurst) + "@" + domain
		if _, ok := o.takeFedMiss(httptest.NewRecorder(), domain, writer, false); !ok {
			return i
		}
	}
	return n
}

// The budgets of another post office count per registrable domain: the
// subdomains one owner can make without end share one, and a domain of
// another owner has its own (PROTOCOL.md, sections 13.2 and 13.5).
func TestDomainBudgetsPerRegistrableDomain(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	letters, misses := 0, 0
	for i := range 6 {
		d := fmt.Sprintf("m%d.evil.test", i)
		letters += firstLettersFrom(t, a, d, 2*domainBaseLetters)
		misses += missesFrom(a, d, 3*domainMissesPerDay)
	}
	if letters != domainBaseLetters {
		t.Errorf("six subdomains had %d first letters taken in a day, one domain may have %d", letters, domainBaseLetters)
	}
	if misses < domainMissesPerDay || misses > 2*domainMissesPerDay {
		t.Errorf("six subdomains were told of %d missing addresses, one domain may be told of %d and as many for quiet writers", misses, domainMissesPerDay)
	}
	if n := firstLettersFrom(t, a, "honest.test", 2*domainBaseLetters); n != domainBaseLetters {
		t.Errorf("another domain had %d first letters taken", n)
	}
	if n := missesFrom(a, "honest.test", domainMissesPerDay); n != domainMissesPerDay {
		t.Errorf("another domain was told of %d missing addresses", n)
	}
}

// Names under a private suffix cost nothing: together they stay within the
// suffix's budgets, however many they are, and a quiet post office on such
// a name still gets letters through while the others take all they can.
func TestFreeNamesShareTheSuffixBudgets(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	// Alone, a name has what a domain of its own has.
	if n := firstLettersFrom(t, a, "alone.dyndns.org", 2*domainBaseLetters); n != domainBaseLetters {
		t.Errorf("a name alone had %d first letters taken, want %d", n, domainBaseLetters)
	}
	const names = 60
	letters, misses := 0, 0
	for i := range names {
		d := fmt.Sprintf("m%d.duckdns.org", i)
		letters += firstLettersFrom(t, a, d, 2*domainBaseLetters)
		misses += missesFrom(a, d, 3*domainMissesPerDay)
	}
	if letters > suffixFirstLetters || letters < suffixFirstLetters/2 {
		t.Errorf("%d names had %d first letters taken, the suffix may have %d", names, letters, suffixFirstLetters)
	}
	if most := 2 * 4 * domainMissesPerDay; misses > most {
		t.Errorf("%d names were told of %d missing addresses, the suffix may be told of %d", names, misses, most)
	}
	if n := missesFrom(a, "home.duckdns.org", 3); n < 1 {
		t.Error("a quiet name was not answered at all")
	}
	// It goes on for days, and the quiet name writes to two new people here
	// every day.
	for day := range 4 {
		if n := firstLettersFrom(t, a, "home.duckdns.org", 2); n != 2 {
			t.Errorf("day %d: a quiet name had %d of 2 first letters taken", day, n)
		}
		letters := 0
		for range 24 {
			w.clk.Advance(time.Hour)
			for i := range names {
				letters += firstLettersFrom(t, a, fmt.Sprintf("m%d.duckdns.org", i), 2*domainBaseLetters)
			}
		}
		if letters > suffixFirstLetters {
			t.Errorf("day %d: %d names had %d first letters taken, the suffix may have %d", day, names, letters, suffixFirstLetters)
		}
	}
}

// The requests, uploads and bytes in flight of the names under a private
// suffix stay within one post office's caps, and one name cannot take them
// from the others.
func TestFreeNamesShareTheCapsInFlight(t *testing.T) {
	var f inflight
	take := func(domain string, n, limit int64) bool {
		return takeAll(n, domCaps(&f, "d:", domOf(domain), n, limit)...)
	}
	fill := func(domain string) int {
		for i := 0; ; i++ {
			if !take(domain, 1, 64) {
				return i
			}
		}
	}
	if n := fill("m1.evil.test") + fill("m2.evil.test"); n != 64 {
		t.Errorf("a registrable domain has %d uploads at once, want 64", n)
	}
	if n := fill("m0.duckdns.org"); n != 16 {
		t.Errorf("a name alone has %d uploads at once, want 16", n)
	}
	for i := range 11 {
		fill(fmt.Sprintf("m%d.duckdns.org", i+1))
	}
	if !take("home.duckdns.org", 1, 64) {
		t.Error("twelve greedy names left a quiet one nothing")
	}
	for i := range 200 {
		fill(fmt.Sprintf("n%d.duckdns.org", i))
	}
	if n := f.get("d:duckdns.org"); n > 64 {
		t.Errorf("the names of a suffix have %d uploads at once, over 64", n)
	}
	// A request of the largest size fits for a name when nothing else is
	// in flight.
	if !take("home.dyndns.org", 60, 64) {
		t.Error("a large request of a name alone was refused")
	}
}

// The rate of requests of another post office: per registrable domain, and
// under a private suffix shared so that a quiet name gets through at any
// time, also after the others have sent all they could for hours.
func TestFreeNamesShareTheRequestRate(t *testing.T) {
	l := newOfficeRate(20000, 2000)
	now := time.Unix(1_800_000_000, 0)
	use := func(domain string) int {
		for i := 0; ; i++ {
			if ok, wait := l.allow(domain, now); !ok {
				if wait <= 0 {
					t.Fatal("a refusal without a time")
				}
				return i
			}
		}
	}
	if n := use("m1.evil.test") + use("m2.evil.test"); n != 2000 {
		t.Errorf("a registrable domain made %d requests at once, want 2000", n)
	}
	total := 0
	for minute := range 180 {
		now = now.Add(time.Minute)
		for i := range 40 {
			total += use(fmt.Sprintf("m%d.duckdns.org", (i+minute)%40))
		}
		// A letter: the address, the prekeys, the envelope.
		for i := range 3 {
			if ok, wait := l.allow("home.duckdns.org", now); !ok {
				t.Fatalf("minute %d: request %d of a quiet name has to wait %v", minute, i+1, wait)
			}
		}
	}
	if most := 2000 + 3*20000; total > most {
		t.Errorf("forty names made %d requests in three hours, one domain may make %d", total, most)
	}
}

// The age and the standing of a post office are those of its registrable
// domain: a new subdomain of a known domain is no stranger, and a domain
// that was silenced cannot go on under another subdomain. Names under a
// private suffix have their own.
func TestStandingAndAgePerRegistrableDomain(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	ctx := context.Background()
	pin := func(domain string) {
		if _, err := a.store.PinDomainKey(ctx, domain, []byte("0123456789abcdef0123456789abcdef"), w.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	pin("physics.uni.test")
	pin("old.duckdns.org")
	w.clk.Advance(11 * dayWindow)
	pin("chemistry.uni.test")
	pin("new.duckdns.org")
	if n, want := firstLettersFrom(t, a, "chemistry.uni.test", 2000), domainBaseLetters+10*domainLettersPerDay; n != want {
		t.Errorf("a new department had %d first letters taken, want %d as the university is known", n, want)
	}
	if n := firstLettersFrom(t, a, "new.duckdns.org", 2000); n != domainBaseLetters {
		t.Errorf("a new name had %d first letters taken, want %d: another name's age is not its own", n, domainBaseLetters)
	}
	a.store.AddDomainStanding(ctx, "bad.test", store.Standing{Reports: domainSilenceReports}, w.clk.Now())
	if n := firstLettersFrom(t, a, "again.bad.test", 5); n != 0 {
		t.Errorf("a silenced domain had %d first letters taken under a subdomain", n)
	}
	// Reports about one name say nothing about another.
	a.store.AddDomainStanding(ctx, "bad.duckdns.org", store.Standing{Reports: domainSilenceReports}, w.clk.Now())
	if n := firstLettersFrom(t, a, "bad.duckdns.org", 5); n != 0 {
		t.Errorf("a silenced name had %d first letters taken", n)
	}
	if n := firstLettersFrom(t, a, "good.duckdns.org", 5); n != 5 {
		t.Errorf("a name was refused for the reports about another: %d taken", n)
	}
}
