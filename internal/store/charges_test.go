package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const week = 7 * 24 * time.Hour

// fullErr returns the *FullError of err, or fails.
func fullErr(t *testing.T, err error) FullError {
	t.Helper()
	var full *FullError
	if !errors.As(err, &full) {
		t.Fatalf("want a full cache, got %v", err)
	}
	return *full
}

// commitTo stores an envelope through an upload, as the post office does,
// dropping it after acceptance when blocked.
func commitTo(t *testing.T, s *Store, it Item, q Quota, blocked bool) {
	t.Helper()
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: it.Sender, Size: int64(len(it.Data)), Quota: q})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.Write(it.Data); err != nil {
		t.Fatal(err)
	}
	if err := u.Commit(ctx, Commit{Kind: it.Kind, ID: it.ID, Address: it.Address, Expires: it.Expires, Devices: [][]byte{dev1}, Discard: blocked, Sum: sumOf(it.Data)}); err != nil {
		t.Fatal(err)
	}
}

// A share counts what its party had accepted until each item's expiry,
// whatever became of the items: the answers after the share is full are
// the same whether the last letter waits, was picked up or was dropped
// for a block (section 13.4). The last letter sent again, as after a lost
// answer, is accepted at once in every case, with no charge and nothing
// stored (section 8.2).
func TestShareAnswersShowNoPickup(t *testing.T) {
	size := 300_000
	c := ChargeOf(int64(size))
	for _, share := range []struct {
		name    string
		q       Quota
		senders []string
		scope   string
	}{
		{"sender", Quota{SenderShare: 3 * c}, []string{"m@evil.test", "m@evil.test", "m@evil.test", "m@evil.test"}, ScopeSender},
		{"domain", Quota{SenderShare: 10 * c, DomainShare: 3 * c, SenderDomain: "evil.test"}, []string{"a@evil.test", "b@evil.test", "c@evil.test", "d@evil.test"}, ScopeDomain},
	} {
		t.Run(share.name, func(t *testing.T) {
			type answer struct {
				now, later, mark FullError
				repeat           error
				used, charged    int64
			}
			probe := func(fate string) answer {
				s, clk, _ := openTest(t)
				exp := clk.Now().Add(week)
				for _, snd := range share.senders[:2] {
					put(t, s, envelope(snd, size, exp), share.q)
				}
				// The last letter fills the share exactly.
				last := envelope(share.senders[2], size, exp)
				last.Address = "target@b.test"
				commitTo(t, s, last, share.q, fate == "blocked")
				if fate == "picked" {
					if err := s.Ack(ctx, last.Kind, last.ID, dev1); err != nil {
						t.Fatal(err)
					}
				}
				var a answer
				a.used = used(t, s)
				st, _ := s.Stats(ctx)
				a.charged = st.Charged
				probeOnce := func() FullError {
					return fullErr(t, s.PutItem(ctx, envelope(share.senders[3], size, exp), [][]byte{dev1}, share.q))
				}
				a.now = probeOnce()
				// The same letter again, as after a lost answer: accepted
				// at once, with the share exactly full.
				a.repeat = s.PutItem(ctx, last, [][]byte{dev1}, share.q)
				if st, _ := s.Stats(ctx); used(t, s) != a.used || st.Charged != a.charged {
					t.Fatalf("%s: a repeat was stored or charged: %+v", fate, st)
				}
				if fate == "picked" && len(pending(t, s, dev1)) != 2 {
					t.Fatalf("a repeat after pickup was stored again")
				}
				clk.Advance(2 * time.Hour)
				a.later = probeOnce()
				clk.Advance(week - 2*time.Hour - time.Second)
				a.mark = probeOnce()
				// At the 7-day mark of the letters the charges end.
				clk.Advance(time.Second)
				put(t, s, envelope(share.senders[3], size, clk.Now().Add(week)), share.q)
				checkInvariants(t, s)
				return a
			}
			waiting := probe("waiting")
			if waiting.now.Scope != share.scope || waiting.now.RetryAfter != week || waiting.later.RetryAfter != week-2*time.Hour || waiting.mark.RetryAfter != minRetry {
				t.Fatalf("refusals %+v, want %s until the 7-day mark", waiting, share.scope)
			}
			if waiting.repeat != nil {
				t.Fatalf("repeat answered %v", waiting.repeat)
			}
			for _, fate := range []string{"picked", "blocked"} {
				got := probe(fate)
				if got.now != waiting.now || got.repeat != nil || got.later != waiting.later || got.mark != waiting.mark || got.charged != waiting.charged {
					t.Fatalf("%s: %+v, waiting: %+v", fate, got, waiting)
				}
				// The space itself is free at once.
				if got.used != waiting.used-c {
					t.Fatalf("%s: %d bytes stored, %d while it waits", fate, got.used, waiting.used)
				}
			}
		})
	}
}

// A charge ends at the first full hour at or after the item's expiry: at
// its 7-day mark for one accepted on the hour, up to an hour later for one
// accepted within an hour, never before.
func TestShareChargeEndsAtExpiry(t *testing.T) {
	for _, offset := range []time.Duration{0, 30 * time.Minute, time.Hour - time.Second} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			s, clk, _ := openTest(t)
			clk.Advance(offset)
			c := ChargeOf(1000)
			q := Quota{SenderShare: c}
			it := envelope("a@a.test", 1000, clk.Now().Add(week))
			put(t, s, it, q)
			s.Ack(ctx, it.Kind, it.ID, dev1)
			end := time.Unix(chargeEnd(it.Expires), 0)
			if end.Before(time.Unix(it.Expires, 0)) || end.Sub(time.Unix(it.Expires, 0)) >= time.Hour {
				t.Fatalf("charge ends at %v for an expiry at %v", end, time.Unix(it.Expires, 0))
			}
			if full := fullErr(t, s.PutItem(ctx, envelope("a@a.test", 1000, clk.Now().Add(week)), [][]byte{dev1}, q)); full.RetryAfter != end.Sub(clk.Now()) {
				t.Fatalf("Retry-After %v, want %v", full.RetryAfter, end.Sub(clk.Now()))
			}
			clk.Advance(end.Sub(clk.Now()) - time.Second)
			fullErr(t, s.PutItem(ctx, envelope("a@a.test", 1000, clk.Now().Add(week)), [][]byte{dev1}, q))
			clk.Advance(time.Second)
			put(t, s, envelope("a@a.test", 1000, clk.Now().Add(week)), q)
		})
	}
}

// Charges and the space held back survive a crash: a restart frees no
// share and credits no total early.
func TestChargesSurviveCrash(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	c := ChargeOf(1000)
	q := Quota{SenderShare: 2 * c}
	for range 2 {
		it := envelope("a@a.test", 1000, clk.Now().Add(week))
		put(t, s, it, q)
		s.Ack(ctx, it.Kind, it.ID, dev1)
	}
	before := fullErr(t, s.PutItem(ctx, envelope("a@a.test", 1000, clk.Now().Add(week)), [][]byte{dev1}, q))
	st0, _ := s.Stats(ctx)
	s.kill()

	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	after := fullErr(t, s.PutItem(ctx, envelope("a@a.test", 1000, clk.Now().Add(week)), [][]byte{dev1}, q))
	if after != before {
		t.Fatalf("after a crash %+v, before %+v", after, before)
	}
	st1, _ := s.Stats(ctx)
	if st1.Charged != 2*c || st1.Charged != st0.Charged || st1.Held != 2*c || st1.Used != 0 {
		t.Fatalf("stats before %+v, after %+v", st0, st1)
	}
	if full := fullErr(t, s.PutItem(ctx, envelope("b@a.test", 1000, clk.Now().Add(week)), [][]byte{dev1}, Quota{Total: 2 * c})); full.Scope != ScopeTotal {
		t.Fatalf("held space forgotten in a crash: %+v", full)
	}
}

// The cache-wide limits count what is stored and what left since the last
// full hour: between two full hours their answers do not change with
// pickups, blocks or repeats, and every refusal names the next full hour.
func TestTotalCreditedHourly(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	defer func() { s.Close() }()
	clk.Advance(20 * time.Minute)
	size := 100_000
	c := ChargeOf(int64(size))
	for _, tc := range []struct {
		name  string
		q     Quota
		scope string
	}{
		{"total", Quota{Total: 4 * c}, ScopeTotal},
		{"remote", Quota{Remote: true, RemoteShare: 4 * c}, ScopeRemote},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp := clk.Now().Add(week)
			var items []Item
			for i := range 4 {
				it := envelope(fmt.Sprintf("s%d@r.test", i), size, exp)
				put(t, s, it, tc.q)
				items = append(items, it)
			}
			untilHour := time.Unix(nextCredit(clk.Now().Unix()), 0).Sub(clk.Now())
			first := fullErr(t, s.PutItem(ctx, envelope("x@r.test", size, exp), [][]byte{dev1}, tc.q))
			if first.Scope != tc.scope || first.RetryAfter != untilHour {
				t.Fatalf("refusal %+v, want %s until the full hour (%v)", first, tc.scope, untilHour)
			}
			// Two are picked up: the space is free, the limit does not
			// see it before the full hour.
			for _, it := range items[:2] {
				s.Ack(ctx, it.Kind, it.ID, dev1)
			}
			if got := fullErr(t, s.PutItem(ctx, envelope("x@r.test", size, exp), [][]byte{dev1}, tc.q)); got != first {
				t.Fatalf("after pickups %+v, before %+v", got, first)
			}
			clk.Advance(10 * time.Minute)
			if got := fullErr(t, s.PutItem(ctx, envelope("x@r.test", size, exp), [][]byte{dev1}, tc.q)); got.RetryAfter != untilHour-10*time.Minute {
				t.Fatalf("ten minutes later %+v", got)
			}
			// The full hour credits them.
			clk.Advance(untilHour - 10*time.Minute)
			put(t, s, envelope("y@r.test", size, clk.Now().Add(week)), tc.q)
			// A letter dropped for a block counts like one stored, until
			// the next full hour, and across a crash.
			commitTo(t, s, envelope("z@r.test", size, clk.Now().Add(week)), tc.q, true)
			if st, _ := s.Stats(ctx); st.Used != 3*c || st.Held != c {
				t.Fatalf("after a blocked letter: %+v", st)
			}
			s.kill()
			s = openAt(t, dir, testArea, clk)
			blockedFull := fullErr(t, s.PutItem(ctx, envelope("x@r.test", size, clk.Now().Add(week)), [][]byte{dev1}, tc.q))
			if blockedFull.Scope != tc.scope || blockedFull.RetryAfter != time.Hour {
				t.Fatalf("after a blocked letter %+v", blockedFull)
			}
			clk.Advance(time.Hour)
			put(t, s, envelope("x@r.test", size, clk.Now().Add(week)), tc.q)
			// Clean up for the next case: everything picked up and
			// credited.
			for items := pending(t, s, dev1); len(items) > 0; items = pending(t, s, dev1) {
				for _, it := range items {
					s.Ack(ctx, it.Kind, it.ID, dev1)
				}
			}
			clk.Advance(time.Hour)
			checkInvariants(t, s)
		})
	}
}

// When the limits have room but the area has no free blocks (space waits
// for a reader), the refusal names the next full hour like a cache-wide
// limit: it shows nothing of what was freed when.
func TestPhysicalFullNamesNextHour(t *testing.T) {
	s, clk, _ := openTest(t)
	clk.Advance(15 * time.Minute)
	exp := clk.Now().Add(week)
	var items []Item
	for i := 0; ; i++ {
		it := envelope(fmt.Sprintf("s%d@a.test", i), 1<<20, exp)
		err := s.PutItem(ctx, it, [][]byte{dev1}, Quota{})
		if errors.Is(err, ErrCacheFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, it)
	}
	gen := s.guard.enter() // a reader holds the blocks of what is freed now
	s.Ack(ctx, items[0].Kind, items[0].ID, dev1)
	clk.Advance(time.Hour)
	full := fullErr(t, s.PutItem(ctx, envelope("late@a.test", 1<<20, exp), [][]byte{dev1}, Quota{}))
	if full.Scope != ScopePhysical || full.RetryAfter != 45*time.Minute {
		t.Fatalf("refusal %+v, want physical until the full hour", full)
	}
	s.guard.exit(gen)
	// The freed blocks return to the free index in the background as
	// soon as the reader is done.
	waitFor(t, "freed blocks released", func() bool {
		st, _ := s.Stats(ctx)
		return st.LimboBytes == 0
	})
	put(t, s, envelope("late@a.test", 1<<20, exp), Quota{})
	checkInvariants(t, s)
}

// Return notices from one other post office count toward its cap until
// their expiry, picked up or not. A notice taken before is a repeat,
// answered at once even at the cap, with no charge.
func TestNoticeCapIsRolling(t *testing.T) {
	s, clk, _ := openTest(t)
	q := InlineQuota{DomainItems: 2, Domain: "r.test"}
	notice := func() Item {
		return Item{Kind: KindReturn, ID: randBytes(16), Address: "a@a.test", Size: 20, Expires: clk.Now().Add(week).Unix(), Data: randBytes(20)}
	}
	first := notice()
	for _, it := range []Item{first, notice()} {
		if err := s.PutInline(ctx, it, [][]byte{dev1}, q); err != nil {
			t.Fatal(err)
		}
	}
	over := fullErr(t, s.PutInline(ctx, notice(), [][]byte{dev1}, q))
	for _, it := range pending(t, s, dev1) {
		s.Ack(ctx, it.Kind, it.ID, dev1)
	}
	if got := fullErr(t, s.PutInline(ctx, notice(), [][]byte{dev1}, q)); got != over || got.Scope != ScopeDomain {
		t.Fatalf("after pickup %+v, before %+v", got, over)
	}
	if err := s.PutInline(ctx, first, [][]byte{dev1}, q); !errors.Is(err, ErrRepeat) {
		t.Fatalf("a repeat: %v", err)
	}
	if got := fullErr(t, s.PutInline(ctx, notice(), [][]byte{dev1}, q)); got != over {
		t.Fatalf("after a repeat %+v, before %+v", got, over)
	}
	// The same notice from another post office is not its repeat.
	if err := s.PutInline(ctx, first, [][]byte{dev1}, InlineQuota{Domain: "s.test"}); err != nil {
		t.Fatalf("another post office: %v", err)
	}
	clk.Advance(week)
	if err := s.PutInline(ctx, notice(), [][]byte{dev1}, q); err != nil {
		t.Fatalf("at the 7-day mark: %v", err)
	}
	checkInvariants(t, s)
}

// Charges name no envelope, no recipient and no sender, and they are
// deleted once they have ended.
func TestChargesKeepNoNames(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 1000, clk.Now().Add(week))
	it.Address = "bob@b.test"
	put(t, s, it, Quota{SenderShare: 1 << 20, DomainShare: 1 << 20, SenderDomain: "a.test"})
	if err := s.PutInline(ctx, Item{Kind: KindReturn, ID: randBytes(16), Address: "alice@a.test", Size: 3, Expires: it.Expires, Data: []byte{1, 2, 3}}, [][]byte{dev1}, InlineQuota{Domain: "r.test"}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.Query(`SELECT party, until, bytes, items FROM cache_charges`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rows.Next() {
		var party []byte
		var until, b, items int64
		if err := rows.Scan(&party, &until, &b, &items); err != nil {
			t.Fatal(err)
		}
		n++
		for _, name := range [][]byte{[]byte("alice"), []byte("a.test"), []byte("bob"), []byte("r.test"), it.ID} {
			if bytes.Contains(party, name) {
				t.Fatalf("charge %x names %q", party, name)
			}
		}
		if until%creditPeriod != 0 || items != 1 {
			t.Fatalf("charge %x until %d (%d items)", party, until, items)
		}
	}
	rows.Close()
	if n != 4 { // all, sender, domain, notices of r.test
		t.Fatalf("%d charges", n)
	}
	clk.Advance(week)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_charges`).Scan(&n)
	var held int
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_held`).Scan(&held)
	if n != 0 || held != 0 {
		t.Fatalf("%d charges and %d held rows left after they ended", n, held)
	}
}

// Items stored before the charges existed are charged once, at the first
// start after the upgrade.
func TestUpgradeChargesStoredItems(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	c := ChargeOf(1000)
	q := Quota{SenderShare: 2 * c}
	for range 2 {
		put(t, s, envelope("a@a.test", 1000, clk.Now().Add(week)), q)
	}
	// As migration 0504 leaves a database with items and no charges.
	if _, err := s.db.Exec(`DELETE FROM cache_charges; INSERT INTO cache_meta(key, value) VALUES ('charges_from_items', x'01')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	for range 2 {
		s = openAt(t, dir, testArea, clk)
		if full := fullErr(t, s.PutItem(ctx, envelope("a@a.test", 1000, clk.Now().Add(week)), [][]byte{dev1}, q)); full.Scope != ScopeSender {
			t.Fatalf("stored items not charged: %+v", full)
		}
		if st, _ := s.Stats(ctx); st.Charged != 2*c {
			t.Fatalf("charged %d, want %d (once)", st.Charged, 2*c)
		}
		checkInvariants(t, s)
		s.Close()
	}
}

// The senders of another post office are charged in remoteBuckets buckets
// of its domain: a post office that names a new sender for every envelope
// adds no charge rows beyond them. Rows per hour: the buckets, the domain
// and the total.
func TestChargeRowsBoundedPerDomain(t *testing.T) {
	s, clk, dir := openTest(t)
	size := func() int64 {
		s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		fi, _ := os.Stat(filepath.Join(dir, "postoffice.db"))
		return fi.Size()
	}
	first := envelope("x@evil.test", 100, clk.Now().Add(week))
	q := Quota{SenderShare: 1 << 30, DomainShare: 1 << 30, SenderDomain: "evil.test", Remote: true, RemoteShare: testArea * 3 / 4}
	put(t, s, first, q)
	rowsOf := func() (n int64) {
		s.db.QueryRow(`SELECT COUNT(*) FROM cache_charges`).Scan(&n)
		return n
	}
	before, rowsBefore := size(), rowsOf()
	const n = 1000
	for i := range n {
		it := first // a duplicate: accepted, charged and dropped at once
		it.Sender = fmt.Sprintf("s%07d@evil.test", i)
		it.Data = randBytes(100)
		if err := s.PutItem(ctx, it, [][]byte{dev1}, q); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	rows := rowsOf()
	if rows > remoteBuckets+2 {
		t.Fatalf("%d charge rows for one domain in one hour", rows)
	}
	var charges, tags int64
	s.db.QueryRow(`SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name IN ('cache_charges', 'cache_charges_until')`).Scan(&charges)
	s.db.QueryRow(`SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name IN ('cache_repeats', 'cache_repeats_until', 'cache_repeats_party')`).Scan(&tags)
	t.Logf("%d senders of one domain: %d charge rows (%d before) in %d bytes of pages; %d tags in %d; database +%d bytes",
		n, rows, rowsBefore, charges, n+1, tags, size()-before)
	checkInvariants(t, s)
	// The most one more domain can take: its rows in every hour a charge
	// can end in.
	if err := s.wtx(ctx, func(w *wtx) error {
		end := chargeEnd(clk.Now().Add(week).Unix())
		parties := [][]byte{s.party(partyDomain, "more.test"), s.party(partyNotices, "more.test")}
		for b := range remoteBuckets {
			parties = append(parties, s.party(partyBucket, fmt.Sprintf("more.test#%d", b)))
		}
		for until := end; until > end-169*creditPeriod; until -= creditPeriod {
			for _, p := range parties {
				if _, err := w.exec(s.ws.chargeAdd, p, until, 4096, 1); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var full int64
	s.db.QueryRow(`SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name IN ('cache_charges', 'cache_charges_until')`).Scan(&full)
	t.Logf("a domain with charges ending in each of 169 hours in each bucket: %d rows, %d bytes of pages", (remoteBuckets+2)*169, full-charges)
}

// A sender of another post office has the share of one sender in its
// bucket: it crowds only the senders of its own post office that share the
// bucket, never the others, nor senders of this or other post offices.
func TestRemoteSendersShareBuckets(t *testing.T) {
	s, clk, _ := openTest(t)
	c := ChargeOf(1000)
	q := Quota{SenderShare: c, SenderDomain: "far.test", Remote: true}
	a := "a@far.test"
	var same, other string
	for i := 0; same == "" || other == ""; i++ {
		name := fmt.Sprintf("s%d@far.test", i)
		if s.bucketOf("far.test", name) == s.bucketOf("far.test", a) {
			same = name
		} else if other == "" {
			other = name
		}
	}
	put(t, s, envelope(a, 1000, clk.Now().Add(week)), q)
	if full := fullErr(t, s.PutItem(ctx, envelope(same, 1000, clk.Now().Add(week)), [][]byte{dev1}, q)); full.Scope != ScopeSender {
		t.Fatalf("same bucket: %+v", full)
	}
	put(t, s, envelope(other, 1000, clk.Now().Add(week)), q)
	put(t, s, envelope("a@near.test", 1000, clk.Now().Add(week)), Quota{SenderShare: c, SenderDomain: "near.test", Remote: true})
	put(t, s, envelope("a@a.test", 1000, clk.Now().Add(week)), Quota{SenderShare: c})
	checkInvariants(t, s)
}

// However many post offices send, the charge rows stay bounded: the
// parties of other post offices are charged under their own names only
// while their class has room, the rest in overflow groups. 100,000 sending
// domains, each with an envelope and a return notice, charged over four
// hours, leave at most the bound per hour, and once their charges end the
// places are free again.
func TestChargeRowsBoundedPerClass(t *testing.T) {
	s, clk, _ := openTest(t)
	const domains = 100_000
	const hours = 4
	start := clk.Now()
	for from := 0; from < domains; from += 5000 {
		if err := s.wtx(ctx, func(w *wtx) error {
			for i := from; i < from+5000; i++ {
				domain := fmt.Sprintf("d%06d.test", i)
				expires := start.Add(week + time.Duration(i%hours)*time.Hour).Unix()
				if err := w.chargeEnvelope("s@"+domain, domain, true, 4096, expires); err != nil {
					return err
				}
				if err := w.chargeNoticeOf(domain, 512, expires); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	perHour := 1 + s.liveBound(partyBucket) + s.liveBound(partyDomain) + s.liveBound(partyNotices) + 3*overflowGroups
	var rows, live int64
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_charges`).Scan(&rows)
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_live`).Scan(&live)
	if rows > hours*perHour {
		t.Fatalf("%d sending domains left %d charge rows, over the bound of %d per hour", domains, rows, perHour)
	}
	t.Logf("%d sending domains: %d charge rows (bound %d per hour), %d live parties", domains, rows, perHour, live)
	checkInvariants(t, s)
	// The charges all counted: the total, and the overflow groups hold
	// what the live parties do not.
	var total, n int64
	s.db.QueryRow(`SELECT COALESCE(SUM(bytes), 0) FROM cache_charges WHERE party <> ?`, partyAll).Scan(&total)
	s.db.QueryRow(`SELECT COALESCE(SUM(bytes), 0) FROM cache_charges WHERE party = ?`, partyAll).Scan(&n)
	if n != domains*4096 || total != domains*(2*4096+512) {
		t.Fatalf("charged %d in all, %d to parties", n, total)
	}
	// After the charges end, the places free up for new parties.
	clk.Advance(week + hours*time.Hour + time.Hour)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_charges`).Scan(&rows)
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_live`).Scan(&live)
	if rows != 0 || live != 0 {
		t.Fatalf("after the charges ended: %d charge rows, %d live parties", rows, live)
	}
	checkInvariants(t, s)
}

// A domain past the bound of live domains is charged in its overflow
// group: it shares the group's share with the domains in it, and crowds
// neither a live domain nor another group. When a place frees, a new
// domain takes it with a share of its own.
func TestOverflowGroupShares(t *testing.T) {
	s, clk, _ := openTest(t)
	s.liveCap = 1
	c := ChargeOf(1000)
	quota := func(domain string) Quota {
		return Quota{SenderShare: 1 << 30, DomainShare: 2 * c, SenderDomain: domain, Remote: true}
	}
	send := func(domain string) error {
		it := envelope("a@"+domain, 1000, clk.Now().Add(week))
		return s.PutItem(ctx, it, [][]byte{dev1}, quota(domain))
	}
	if err := send("live.test"); err != nil {
		t.Fatal(err)
	}
	// Two domains in one overflow group, and one in another.
	var first, same, other string
	for i := 0; same == "" || other == ""; i++ {
		d := fmt.Sprintf("o%d.test", i)
		switch g := s.overflowOf(partyDomain, d); {
		case first == "":
			first = d
		case g == s.overflowOf(partyDomain, first) && same == "":
			same = d
		case g != s.overflowOf(partyDomain, first) && other == "":
			other = d
		}
	}
	for range 2 {
		if err := send(first); err != nil {
			t.Fatal(err)
		}
	}
	var full *FullError
	if err := send(same); !errors.As(err, &full) || full.Scope != ScopeDomain {
		t.Fatalf("a domain in a full overflow group: %v", err)
	}
	if err := send(other); err != nil {
		t.Fatalf("a domain in another overflow group: %v", err)
	}
	if err := send("live.test"); err != nil {
		t.Fatalf("the live domain: %v", err)
	}
	checkInvariants(t, s)
	clk.Advance(week + 2*time.Hour)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := send(same); err != nil {
			t.Fatalf("a domain once the live one ended: %v", err)
		}
	}
	if err := send(first); err != nil {
		t.Fatalf("the overflow group is not crowded by the live domain: %v", err)
	}
	var live int64
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_live WHERE party = ?`, s.party(partyDomain, same)).Scan(&live)
	if live != 1 {
		t.Fatal("the domain that came first after the place freed is not live")
	}
	checkInvariants(t, s)
}
