package store

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"
)

// isRepeat asks the store, as the post office does before an upload.
func isRepeat(t *testing.T, s *Store, it Item) bool {
	t.Helper()
	r, err := s.IsRepeat(ctx, it.Sender, sumOf(it.Data))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// tagRows returns the rows of the repeat tags: the hour each ends.
func tagRows(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	got := map[string]int64{}
	for tag, r := range tagParties(t, s) {
		got[tag] = r.until
	}
	return got
}

type tagRow struct {
	party []byte
	until int64
}

// tagParties returns the rows of the repeat tags with their parties.
func tagParties(t *testing.T, s *Store) map[string]tagRow {
	t.Helper()
	rows, err := s.db.Query(`SELECT * FROM cache_repeats`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if cols, _ := rows.Columns(); len(cols) != 3 {
		t.Fatalf("a tag row has columns %v", cols)
	}
	got := map[string]tagRow{}
	for rows.Next() {
		var tag []byte
		var r tagRow
		if err := rows.Scan(&tag, &r.party, &r.until); err != nil {
			t.Fatal(err)
		}
		got[string(tag)] = r
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

// finish passes an envelope of a local sender on to another post office.
func finish(t *testing.T, s *Store, it Item, tags int64) {
	t.Helper()
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: it.Sender, Size: it.Size})
	if err != nil {
		t.Fatal(err)
	}
	u.Write(it.Data)
	if err := u.Finish(ctx, sumOf(it.Data), it.Expires, tags); err != nil {
		t.Fatal(err)
	}
}

// A tag lasts as long as the charge of its envelope: to the first full
// hour at or after its expiry, picked up or not. Then the envelope is new
// again, and expiry leaves no tag behind.
func TestRepeatTagEndsWithCharge(t *testing.T) {
	for _, offset := range []time.Duration{0, 30 * time.Minute, time.Hour - time.Second} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			s, clk, _ := openTest(t)
			clk.Advance(offset)
			it := envelope("a@a.test", 1000, clk.Now().Add(week))
			put(t, s, it, Quota{})
			s.Ack(ctx, it.Kind, it.ID, dev1)
			end := chargeEnd(it.Expires)
			for _, until := range tagRows(t, s) {
				if until != end {
					t.Fatalf("tag until %d, charge ends %d", until, end)
				}
			}
			clk.Advance(time.Unix(end, 0).Sub(clk.Now()) - time.Second)
			if !isRepeat(t, s, it) {
				t.Fatal("forgotten before its charge ended")
			}
			if err := s.Maintain(ctx); err != nil {
				t.Fatal(err)
			}
			if len(tagRows(t, s)) != 1 {
				t.Fatal("expired before its time")
			}
			clk.Advance(time.Second)
			if isRepeat(t, s, it) {
				t.Fatal("remembered after its charge ended")
			}
			if err := s.Maintain(ctx); err != nil {
				t.Fatal(err)
			}
			if n := len(tagRows(t, s)); n != 0 {
				t.Fatalf("%d tags left after they ended", n)
			}
			if st, _ := s.Stats(ctx); st.Repeats != 0 {
				t.Fatalf("stats count %d tags", st.Repeats)
			}
			checkInvariants(t, s)
		})
	}
}

// A tag names nothing: no address, domain, envelope id or hash, only the
// keyed hash and its hour. It is the sender's alone: the same envelope
// from another sender is another envelope.
func TestRepeatTagsKeepNoNames(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(week)
	it := envelope("alice@a.test", 1000, exp)
	it.Address = "bob@b.test"
	put(t, s, it, Quota{})
	blocked := envelope("alice@a.test", 1000, exp)
	commitTo(t, s, blocked, Quota{}, true)
	fwd := envelope("alice@a.test", 2000, exp)
	finish(t, s, fwd, 0)
	notice := Item{Kind: KindReturn, ID: randBytes(16), Address: "alice@a.test", Size: 3, Expires: exp.Unix(), Data: []byte{1, 2, 3}}
	if err := s.PutInline(ctx, notice, [][]byte{dev1}, InlineQuota{Domain: "r.test"}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []Item{it, blocked, fwd} {
		if !isRepeat(t, s, e) {
			t.Fatal("an envelope accepted or passed on is not remembered")
		}
		other := e
		other.Sender = "mallory@a.test"
		if isRepeat(t, s, other) {
			t.Fatal("another sender matches the tag")
		}
	}
	if used(t, s) != ChargeOf(it.Size) {
		t.Fatal("a passed-on envelope holds space")
	}
	tags := tagParties(t, s)
	if len(tags) != 4 {
		t.Fatalf("%d tags", len(tags))
	}
	parties := map[string]int{}
	for tag, r := range tags {
		if len(tag) != 32 || r.until != chargeEnd(exp.Unix()) || len(r.party) != 1+partyKeyLen {
			t.Fatalf("tag %x of %x until %d", tag, r.party, r.until)
		}
		parties[string(r.party)]++
		for _, name := range [][]byte{[]byte("alice"), []byte("a.test"), []byte("bob"), []byte("r.test"), it.ID, blocked.ID, fwd.ID, notice.ID, sumOf(it.Data), sumOf(fwd.Data)} {
			if bytes.Contains([]byte(tag), name) || bytes.Contains(r.party, name) {
				t.Fatalf("tag %x of %x names %q", tag, r.party, name)
			}
		}
	}
	// Alice's three envelopes count against her; the notice against r.test.
	if parties[string(s.party(partySender, "alice@a.test"))] != 3 || parties[string(s.party(partyNotices, "r.test"))] != 1 {
		t.Fatalf("tags per party: %v", parties)
	}
	checkInvariants(t, s)
}

// Tags survive a crash with the envelope they name: both come in one
// transaction, and the count is rebuilt at start.
func TestRepeatTagsSurviveCrash(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	it := envelope("a@a.test", 1000, clk.Now().Add(week))
	put(t, s, it, Quota{})
	s.kill()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	if !isRepeat(t, s, it) {
		t.Fatal("forgotten in a crash")
	}
	if st, _ := s.Stats(ctx); st.Repeats != 1 {
		t.Fatalf("%d tags counted after a crash", st.Repeats)
	}
	// A crash while the body is written, before the commit: neither the
	// envelope nor its tag.
	torn := envelope("a@a.test", 1000, clk.Now().Add(week))
	s.testHook = func(stage string) bool { return stage == "commit" }
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: torn.Sender, Size: torn.Size})
	if err != nil {
		t.Fatal(err)
	}
	u.Write(torn.Data)
	if err := u.Commit(ctx, Commit{Kind: torn.Kind, ID: torn.ID, Address: torn.Address, Expires: torn.Expires, Devices: [][]byte{dev1}, Sum: sumOf(torn.Data)}); !errors.Is(err, errSimulatedCrash) {
		t.Fatal(err)
	}
	s.kill()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	if isRepeat(t, s, torn) {
		t.Fatal("a tag of an envelope never accepted")
	}
	checkInvariants(t, s)
}

// A party keeps at most its allowance: over it, its own oldest tags go,
// and no one else's.
func TestRepeatTagsBoundedPerParty(t *testing.T) {
	s, clk, _ := openTest(t)
	other := envelope("b@a.test", 100, clk.Now().Add(week))
	put(t, s, other, Quota{Tags: 1})
	var its []Item
	for range 6 {
		it := envelope("a@a.test", 100, clk.Now().Add(week))
		put(t, s, it, Quota{Tags: 4})
		its = append(its, it)
		clk.Advance(time.Hour)
	}
	for i, it := range its {
		if got, want := isRepeat(t, s, it), i >= 2; got != want {
			t.Fatalf("envelope %d remembered: %v", i, got)
		}
	}
	if !isRepeat(t, s, other) {
		t.Fatal("another sender lost its tag")
	}
	if st, _ := s.Stats(ctx); st.Repeats != 5 || st.RepeatsBy["local"] != 5 || st.Evicted != 2 {
		t.Fatalf("stats %+v", st)
	}
	checkInvariants(t, s)
}

// Over the bound of a class the party that holds the most loses its
// oldest tags, never taking it below the others while that is enough; a
// smaller bound (a smaller cache) is reached at the next maintenance the
// same way.
func TestRepeatTagsBoundedPerClass(t *testing.T) {
	s, clk, _ := openTest(t)
	s.repeatCap = 6
	sent := map[string][]Item{}
	send := func(sender string, n int) {
		for range n {
			it := envelope(sender, 100, clk.Now().Add(week))
			put(t, s, it, Quota{})
			sent[sender] = append(sent[sender], it)
			clk.Advance(time.Hour) // tags end on full hours
		}
	}
	send("a@a.test", 4)
	send("b@a.test", 2)
	send("c@a.test", 1)
	// kept counts the tags a sender keeps, which must be its newest.
	kept := func(sender string) int {
		its := sent[sender]
		n := 0
		for i := len(its) - 1; i >= 0 && isRepeat(t, s, its[i]); i-- {
			n++
		}
		for _, it := range its[:len(its)-n] {
			if isRepeat(t, s, it) {
				t.Fatalf("%s: a newer tag went before an older one", sender)
			}
		}
		return n
	}
	if a, b, c := kept("a@a.test"), kept("b@a.test"), kept("c@a.test"); a != 3 || b != 2 || c != 1 {
		t.Fatalf("kept %d, %d, %d", a, b, c)
	}
	checkInvariants(t, s)
	s.repeatCap = 3
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if a, b, c := kept("a@a.test"), kept("b@a.test"), kept("c@a.test"); a != 1 || b != 1 || c != 1 {
		t.Fatalf("after a shrink kept %d, %d, %d", a, b, c)
	}
	checkInvariants(t, s)
	if 170*(minRepeats*2+minRepeats) > MinAreaBytes/2 {
		t.Fatal("the least bounds of the tags take too much of the smallest cache")
	}
}

// A sender at the edge of its share keeps every tag: its allowance follows
// its share, and an envelope charges at least one block.
func TestRepeatTagsKeptAtShareEdge(t *testing.T) {
	s, clk, _ := openTest(t)
	const n = 8
	q := Quota{SenderShare: n * ChargeOf(0)}
	q.Tags = q.SenderShare / ChargeOf(0)
	var its []Item
	for range n {
		it := envelope("a@a.test", 10, clk.Now().Add(week))
		put(t, s, it, q)
		its = append(its, it)
	}
	if full := fullErr(t, s.PutItem(ctx, envelope("a@a.test", 10, clk.Now().Add(week)), [][]byte{dev1}, q)); full.Scope != ScopeSender {
		t.Fatalf("over the share: %+v", full)
	}
	for i, it := range its {
		if !isRepeat(t, s, it) {
			t.Fatalf("envelope %d forgotten at the share edge", i)
		}
		if err := s.PutItem(ctx, it, [][]byte{dev1}, q); err != nil {
			t.Fatalf("retry %d: %v", i, err)
		}
	}
	if st, _ := s.Stats(ctx); st.Evicted != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// A flood of one kind of party pushes out only its own tags: return
// notices never take a tag of this post office's senders, and one post
// office's duplicates never take another's, even at the bound of their
// class.
func TestRepeatFloodsEvictOnlyTheirOwn(t *testing.T) {
	s, clk, _ := openTest(t)
	s.repeatCap = 500
	victim := envelope("v@a.test", 1000, clk.Now().Add(week))
	vq := Quota{SenderShare: ChargeOf(victim.Size), Tags: 1}
	put(t, s, victim, vq) // fills its share exactly
	s.Ack(ctx, KindEnvelope, victim.ID, dev1)
	good := Quota{DomainShare: 1 << 30, SenderDomain: "good.test", Remote: true, RemoteShare: testArea * 3 / 4, Tags: 1 << 18}
	var honest []Item
	for range 5 {
		it := envelope("g@good.test", 100, clk.Now().Add(week))
		put(t, s, it, good)
		honest = append(honest, it)
	}
	clk.Advance(time.Hour)
	// Notices from another post office, picked up at once.
	iq := InlineQuota{Bytes: 16 << 20, DomainItems: 1 << 20, Domain: "evil.test"}
	for i := range 600 {
		it := Item{Kind: KindReturn, ID: randBytes(16), Address: "m@a.test", Size: 40, Expires: clk.Now().Add(week).Unix(), Data: randBytes(40)}
		if err := s.PutInline(ctx, it, [][]byte{dev2}, iq); err != nil {
			t.Fatalf("notice %d: %v", i, err)
		}
		s.Ack(ctx, KindReturn, it.ID, dev2)
	}
	// Envelopes under the recipient and id of one stored: accepted and
	// dropped at once, each with a tag.
	eq := Quota{DomainShare: 1 << 30, SenderDomain: "evil.test", Remote: true, RemoteShare: testArea * 3 / 4, Tags: 1 << 18}
	first := envelope("x@evil.test", 100, clk.Now().Add(week))
	put(t, s, first, eq)
	for i := range 600 {
		it := first
		it.Data = randBytes(100)
		if err := s.PutItem(ctx, it, [][]byte{dev1}, eq); err != nil {
			t.Fatalf("duplicate %d: %v", i, err)
		}
	}
	st, _ := s.Stats(ctx)
	if st.RepeatsBy["notices"] != 500 || st.RepeatsBy["remote"] != 500 || st.Evicted != 100+106 {
		t.Fatalf("stats %+v", st)
	}
	// The victim's device lost the answer and sends the letter again: it
	// is answered at once, with no charge and no wait.
	if !isRepeat(t, s, victim) {
		t.Fatal("a flood of notices pushed out a sender's tag")
	}
	if err := s.PutItem(ctx, victim, [][]byte{dev1}, vq); err != nil {
		t.Fatalf("retry of a delivered letter: %v", err)
	}
	for i, it := range honest {
		if !isRepeat(t, s, it) {
			t.Fatalf("another post office's flood pushed out envelope %d", i)
		}
	}
	checkInvariants(t, s)
}

// Envelopes passed on to other post offices count against their sender:
// over its allowance its own oldest go.
func TestFinishTagsCountForSender(t *testing.T) {
	s, clk, _ := openTest(t)
	other := envelope("b@a.test", 500, clk.Now().Add(week))
	finish(t, s, other, 10)
	var its []Item
	for range 50 {
		it := envelope("m@a.test", 500, clk.Now().Add(week))
		finish(t, s, it, 10)
		its = append(its, it)
		clk.Advance(time.Hour)
	}
	for i, it := range its {
		if got, want := isRepeat(t, s, it), i >= 40; got != want {
			t.Fatalf("envelope %d remembered: %v", i, got)
		}
	}
	if !isRepeat(t, s, other) {
		t.Fatal("another sender lost its tag")
	}
	if st, _ := s.Stats(ctx); st.RepeatsBy["local"] != 11 || st.Charged != 0 {
		t.Fatalf("stats %+v", st)
	}
	checkInvariants(t, s)
}

// A repeat of an upload that was never accepted (it broke off, or was
// refused) is a new envelope.
func TestUnacceptedIsNoRepeat(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("a@a.test", 1000, clk.Now().Add(week))
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: it.Sender, Size: it.Size})
	if err != nil {
		t.Fatal(err)
	}
	u.Write(it.Data[:500])
	u.Discard(ctx)
	if isRepeat(t, s, it) {
		t.Fatal("a broken upload is remembered")
	}
	q := Quota{SenderShare: ChargeOf(it.Size) - 1}
	if err := s.PutItem(ctx, it, [][]byte{dev1}, q); !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrCacheFull) {
		t.Fatalf("over the share: %v", err)
	}
	if isRepeat(t, s, it) {
		t.Fatal("a refused envelope is remembered")
	}
	put(t, s, it, Quota{})
	if len(pending(t, s, dev1)) != 1 {
		t.Fatal("the envelope sent again was not stored")
	}
	checkInvariants(t, s)
}
