package store

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// The names under a private suffix hold one domain share together, one
// name only a part of it, and however many take all they can, a quiet name
// still gets its letters in.
func TestFreeNamesShareTheDomainShare(t *testing.T) {
	s, clk, _ := openTest(t)
	// The share of a cache of 5 GiB, too much to write in a test: the
	// letters are only checked and charged.
	const share = 1280 << 20
	c := ChargeOf(5 << 20)
	take := func(sender, domain string, charge int64) error {
		return s.wtx(ctx, func(w *wtx) error {
			if err := s.checkQuota(w, Quota{DomainShare: share, Remote: true}, sender, domain, charge, clk.Now()); err != nil {
				return err
			}
			return w.chargeEnvelope(sender, domain, true, charge, clk.Now().Add(week).Unix())
		})
	}
	fill := func(name string) (held int64) {
		for i := 0; ; i++ {
			err := take(fmt.Sprintf("s%d@%s", i, name), "duckdns.org", c)
			if err == nil {
				held += c
				continue
			}
			if full := fullErr(t, err); full.Scope != ScopeDomain || full.RetryAfter < minRetry || full.RetryAfter > week+time.Hour {
				t.Fatalf("%s: %+v", name, full)
			}
			return held
		}
	}
	first := fill("m0.duckdns.org")
	if first > share/4 || first < share/4-c {
		t.Fatalf("a name alone holds %d of %d", first, share)
	}
	total := first
	for i := range 40 {
		total += fill(fmt.Sprintf("mail.m%d.duckdns.org", i+1))
	}
	if total >= share {
		t.Fatalf("41 names hold %d of %d", total, share)
	}
	// Forty names later: letters with a photo, not only words.
	for i := range 3 {
		if err := take("ann@home.duckdns.org", "duckdns.org", ChargeOf(1<<20)); err != nil {
			t.Fatalf("letter %d of a quiet name: %v", i+1, err)
		}
	}
	if _, byName, err := s.Charged(ctx, "ann@home.duckdns.org", "home.duckdns.org", true); err != nil || byName != 3*ChargeOf(1<<20) {
		t.Fatalf("the name is charged %d, %v", byName, err)
	}
	// Another registrable domain has its own share, whole.
	if err := take("bob@mail.honest.test", "honest.test", ChargeOf(30<<20)); err != nil {
		t.Fatal(err)
	}
	// The charges of a name end like any other.
	clk.Advance(week + time.Hour)
	if got := fill("m0.duckdns.org"); got != first {
		t.Fatalf("after a week a name alone holds %d, before %d", got, first)
	}
}

// An upload in flight counts for the name of its sender, is charged when it
// is accepted and leaves nothing behind when it is dropped, also in the
// recount of a start.
func TestFreeNameUploadIsCounted(t *testing.T) {
	s, clk, _ := openTest(t)
	q := Quota{DomainShare: 40 << 20, SenderDomain: "duckdns.org", Remote: true}
	usage := func() (n int64) {
		if err := s.snapshot(ctx, func(q *rsnap) (err error) {
			n, _, err = q.usageOf("d:home.duckdns.org")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: "ann@home.duckdns.org", Size: 1000, Quota: q})
	if err != nil {
		t.Fatal(err)
	}
	if got := usage(); got != ChargeOf(1000) {
		t.Fatalf("in flight %d", got)
	}
	u.Discard(ctx)
	if got := usage(); got != 0 {
		t.Fatalf("after a dropped upload %d", got)
	}
	put(t, s, envelope("ann@home.duckdns.org", 1000, clk.Now().Add(week)), q)
	if got := usage(); got != 0 {
		t.Fatalf("after an accepted one %d", got)
	}
	if _, byName, _ := s.Charged(ctx, "ann@home.duckdns.org", "home.duckdns.org", true); byName != ChargeOf(1000) {
		t.Fatalf("charged %d", byName)
	}
	checkInvariants(t, s)
}

// Return notices of the names under a private suffix share one allowance
// the same way.
func TestFreeNamesShareTheNoticeCap(t *testing.T) {
	s, clk, _ := openTest(t)
	notice := func() Item {
		return Item{Kind: KindReturn, ID: randBytes(16), Address: "a@a.test", Size: 20, Expires: clk.Now().Add(week).Unix(), Data: randBytes(20)}
	}
	total := 0
	for i := range 12 {
		for {
			err := s.PutInline(ctx, notice(), [][]byte{dev1}, InlineQuota{DomainItems: 100, Domain: "duckdns.org", Name: fmt.Sprintf("m%d.duckdns.org", i)})
			var full *FullError
			if errors.As(err, &full) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			total++
		}
		if i == 0 && total != 25 {
			t.Fatalf("a name alone left %d notices, want 25", total)
		}
	}
	if total >= 100 {
		t.Fatalf("twelve names left %d notices of 100", total)
	}
	if err := s.PutInline(ctx, notice(), [][]byte{dev1}, InlineQuota{DomainItems: 100, Domain: "duckdns.org", Name: "home.duckdns.org"}); err != nil {
		t.Fatalf("a quiet name: %v", err)
	}
	checkInvariants(t, s)
}

// The age of a domain is that of the first of its subdomains seen, also
// while that one is not written yet, and does not change when it is read
// again.
func TestDomainFirstSeenUnderTheDomain(t *testing.T) {
	s, clk, _ := openTest(t)
	day := func(d time.Time) time.Time { return time.Unix(d.Unix()-d.Unix()%86400, 0) }
	pin := func(domain string) {
		t.Helper()
		if _, err := s.PinDomainKey(ctx, domain, randBytes(32), clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	want := day(clk.Now())
	pin("one.uni.test")
	pin("notuni.test")
	if got, err := s.DomainFirstSeen(ctx, "other.test"); err != nil || !got.IsZero() {
		t.Fatalf("a domain nobody saw: %v, %v", got, err)
	}
	waitFor(t, "pins written", func() bool { return s.pinsWaiting.Load() == 0 })
	clk.Advance(40 * 24 * time.Hour)
	pin("two.uni.test")
	pin("a.new.test")
	check := func() {
		t.Helper()
		for domain, want := range map[string]time.Time{"uni.test": want, "two.uni.test": want, "new.test": day(clk.Now())} {
			if got, err := s.DomainFirstSeen(ctx, domain); err != nil || !got.Equal(want) {
				t.Fatalf("%s first seen %v, %v, want %v", domain, got, err, want)
			}
		}
	}
	check()
	waitFor(t, "pins written", func() bool { return s.pinsWaiting.Load() == 0 })
	// After a start the days come from the database.
	s.pinMu.Lock()
	s.seenDays, s.seenLoaded = map[string]int64{}, false
	s.pinMu.Unlock()
	check()
}
