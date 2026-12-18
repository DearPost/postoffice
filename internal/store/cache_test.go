package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var ctx = context.Background()

func put(t testing.TB, s *Store, it Item, q Quota, devices ...[]byte) {
	t.Helper()
	if len(devices) == 0 {
		devices = [][]byte{dev1}
	}
	if err := s.PutItem(ctx, it, devices, q); err != nil {
		t.Fatalf("put %d bytes: %v", len(it.Data), err)
	}
}

func pending(t testing.TB, s *Store, dev []byte) []Item {
	t.Helper()
	items, err := s.PendingFor(ctx, dev, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func used(t testing.TB, s *Store) int64 {
	t.Helper()
	n, err := s.CacheUsed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRoundTripSizes(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(7 * 24 * time.Hour)
	var want []Item
	for _, n := range []int{0, 1, 4095, 4096, 4097, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 17, 1<<20 + 5} {
		it := envelope("alice@a.test", n, exp)
		put(t, s, it, Quota{}, dev1, dev2)
		want = append(want, it)
	}
	checkInvariants(t, s)
	got := pending(t, s, dev1)
	if len(got) != len(want) {
		t.Fatalf("got %d items, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].ID, want[i].ID) || !bytes.Equal(got[i].Data, want[i].Data) {
			t.Fatalf("item %d (%d bytes) differs", i, len(want[i].Data))
		}
	}
	// Both devices must acknowledge before the space is freed.
	for _, it := range want {
		if err := s.Ack(ctx, it.Kind, it.ID, dev1); err != nil {
			t.Fatal(err)
		}
	}
	if used(t, s) == 0 {
		t.Fatal("freed before the second device acknowledged")
	}
	if n := len(pending(t, s, dev2)); n != len(want) {
		t.Fatalf("second device sees %d items", n)
	}
	for _, it := range want {
		if err := s.Ack(ctx, it.Kind, it.ID, dev2); err != nil {
			t.Fatal(err)
		}
		// Acknowledging twice, or an unknown item, is a no-op.
		if err := s.Ack(ctx, it.Kind, it.ID, dev2); err != nil {
			t.Fatal(err)
		}
	}
	if n := used(t, s); n != 0 {
		t.Fatalf("%d bytes still charged after all acks", n)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	var runs int
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_free`).Scan(&runs)
	if runs != 1 {
		t.Fatalf("empty cache has %d free runs", runs)
	}
}

// A repeat takes no space, gives no second item and is not charged: the
// post office remembers the first, whatever became of it.
func TestPutIsIdempotent(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 10_000, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{})
	before := used(t, s)
	put(t, s, it, Quota{})
	if used(t, s) != before {
		t.Fatal("a repeat takes space")
	}
	if n := len(pending(t, s, dev1)); n != 1 {
		t.Fatalf("%d items after a repeated put", n)
	}
	if st, _ := s.Stats(ctx); st.Charged != before || st.Held != 0 || st.Repeats != 1 {
		t.Fatalf("a repeat is charged or held: %+v", st)
	}
	checkInvariants(t, s)
}

func TestBodiesAreSealedAtRest(t *testing.T) {
	s, clk, dir := openTest(t)
	it := envelope("alice@a.test", 0, clk.Now().Add(time.Hour))
	it.Data = bytes.Repeat([]byte("DearPost plain marker "), 500)
	put(t, s, it, Quota{})
	raw, err := os.ReadFile(filepath.Join(dir, "cache.area"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("plain marker")) {
		t.Fatal("body is readable in the area file")
	}
}

func TestFairShares(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(30 * time.Minute)
	// Each envelope is charged 74 blocks: three fit a sender's share,
	// eight the domain's.
	q := Quota{SenderShare: 1 << 20, DomainShare: 8 * 74 * blockSize, SenderDomain: "spam.test"}
	for range 3 {
		put(t, s, envelope("a@spam.test", 300_000, exp), q)
	}
	err := s.PutItem(ctx, envelope("a@spam.test", 300_000, exp), [][]byte{dev1}, q)
	var full *FullError
	if !errors.As(err, &full) || full.Scope != ScopeSender || !errors.Is(err, ErrCacheFull) {
		t.Fatalf("sender over share: %v", err)
	}
	// The wait is until the charge of the sender's oldest envelope ends:
	// the first full hour after its expiry in 30 minutes.
	if want := time.Unix(chargeEnd(exp.Unix()), 0).Sub(clk.Now()); full.RetryAfter != want || want != time.Hour {
		t.Fatalf("Retry-After %v, want %v", full.RetryAfter, want)
	}
	// Others from the same domain continue until the domain share is used.
	for range 3 {
		put(t, s, envelope("b@spam.test", 300_000, exp), q)
	}
	for range 2 {
		put(t, s, envelope("c@spam.test", 300_000, exp), q)
	}
	err = s.PutItem(ctx, envelope("c@spam.test", 300_000, exp), [][]byte{dev1}, q)
	if !errors.As(err, &full) || full.Scope != ScopeDomain {
		t.Fatalf("domain over share: %v", err)
	}
	// Everyone else is untouched.
	put(t, s, envelope("friend@other.test", 300_000, exp), Quota{SenderShare: 1 << 20, DomainShare: 8 * 74 * blockSize, SenderDomain: "other.test"})
	checkInvariants(t, s)
}

func TestTotalCapacity(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	n := 0
	for {
		err := s.PutItem(ctx, envelope(fmt.Sprintf("s%d@a.test", n), 1<<20, exp), [][]byte{dev1}, Quota{})
		if errors.Is(err, ErrCacheFull) {
			var full *FullError
			errors.As(err, &full)
			if full.Scope != ScopeTotal {
				t.Fatalf("scope %q", full.Scope)
			}
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if u := used(t, s); u > s.capacity() {
		t.Fatalf("used %d over capacity %d", u, s.capacity())
	}
	fi, _ := os.Stat(s.area.path)
	if fi.Size() != testArea {
		t.Fatalf("area file is %d bytes, configured %d", fi.Size(), testArea)
	}
	checkInvariants(t, s)
	// Return notices of expired envelopes are never refused.
	ret := Item{Kind: KindReturn, ID: randBytes(16), Address: "alice@a.test", Data: []byte("r"), Expires: exp.Unix()}
	put(t, s, ret, Quota{Exempt: true})
}

func TestExpireBatchIsBoundedAndReturns(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	picked := envelope("a@a.test", 5000, exp)
	put(t, s, picked, Quota{}, dev1, dev2)
	s.Ack(ctx, picked.Kind, picked.ID, dev1)
	for i := range 700 {
		put(t, s, envelope(fmt.Sprintf("s%d@a.test", i%7), 5000, exp), Quota{})
	}
	put(t, s, Item{Kind: KindReturn, ID: randBytes(16), Address: "a@a.test", Data: []byte("r"), Expires: exp.Unix()}, Quota{Exempt: true})
	later := envelope("a@a.test", 5000, exp.Add(time.Hour))
	put(t, s, later, Quota{})

	clk.Advance(time.Hour)
	var unpicked []Item
	batches := 0
	for {
		u, more, err := s.ExpireBatch(ctx, clk.Now(), 100)
		if err != nil {
			t.Fatal(err)
		}
		batches++
		if len(u) > 100 {
			t.Fatalf("batch returned %d", len(u))
		}
		unpicked = append(unpicked, u...)
		if !more {
			break
		}
	}
	if batches < 7 {
		t.Fatalf("expiry ran in %d batches", batches)
	}
	if len(unpicked) != 700 {
		t.Fatalf("%d unpicked envelopes, want 700 (the picked one and the return get none)", len(unpicked))
	}
	for _, it := range unpicked {
		if it.Reason != ReasonExpired || it.Sender == "" {
			t.Fatalf("unpicked %+v", it)
		}
	}
	got := pending(t, s, dev1)
	if len(got) != 1 || !bytes.Equal(got[0].ID, later.ID) {
		t.Fatalf("left in the cache: %d items", len(got))
	}
	s.Maintain(ctx)
	checkInvariants(t, s)
}

func TestPendingPage(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	var ids [][]byte
	for i := range 25 {
		it := envelope("a@a.test", 1000*(i+1), exp)
		put(t, s, it, Quota{})
		ids = append(ids, it.ID)
	}
	var seen [][]byte
	var after int64
	for {
		page, err := s.PendingPage(ctx, dev1, after, 10, 30_000)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		var sum int64
		for _, it := range page {
			sum += it.Size
			seen = append(seen, it.ID)
			if it.Data != nil {
				t.Fatal("PendingPage must not load bodies")
			}
		}
		if len(page) > 10 || (len(page) > 1 && sum > 30_000) {
			t.Fatalf("page of %d items, %d bytes", len(page), sum)
		}
		after = page[len(page)-1].Seq
	}
	if len(seen) != len(ids) {
		t.Fatalf("paged %d of %d", len(seen), len(ids))
	}
	for i := range ids {
		if !bytes.Equal(seen[i], ids[i]) {
			t.Fatalf("item %d out of order", i)
		}
	}
}

// A crash after the body is written and synced but before the commit, and
// a crash in the middle of the write, leave no trace after a restart.
func TestCrashBeforeCommit(t *testing.T) {
	for _, stage := range []string{"write", "commit"} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			clk := newClock()
			s := openAt(t, dir, testArea, clk)
			exp := clk.Now().Add(time.Hour)
			kept := envelope("a@a.test", 200_000, exp)
			put(t, s, kept, Quota{SenderShare: 1 << 20})
			s.testHook = func(st string) bool { return st == stage }
			lost := envelope("a@a.test", 700_000, exp)
			if err := s.PutItem(ctx, lost, [][]byte{dev1}, Quota{SenderShare: 1 << 20}); !errors.Is(err, errSimulatedCrash) {
				t.Fatalf("want simulated crash, got %v", err)
			}
			// The reservation is only in memory: the database holds
			// nothing of it, and a crash loses nothing but it.
			var writing int
			s.db.QueryRow(`SELECT COUNT(*) FROM items WHERE state = 0`).Scan(&writing)
			if taken, _ := s.memStats(); writing != 0 || taken != roundUp(sealedLen(len(lost.Data)), blockSize) {
				t.Fatalf("%d reservations in the database and %d bytes in memory before the restart", writing, taken)
			}
			s.kill()

			s = openAt(t, dir, testArea, clk)
			defer s.Close()
			checkInvariants(t, s)
			got := pending(t, s, dev1)
			if len(got) != 1 || !bytes.Equal(got[0].Data, kept.Data) {
				t.Fatalf("after restart: %d items", len(got))
			}
			if u := used(t, s); u != roundUp(sealedLen(len(kept.Data)), blockSize) {
				t.Fatalf("charged %d after restart", u)
			}
			// The sender retries: accepted, within its share again.
			put(t, s, lost, Quota{SenderShare: 1 << 20})
			if n := len(pending(t, s, dev1)); n != 2 {
				t.Fatalf("%d items after the retry", n)
			}
		})
	}
}

// A reservation written to the database whose upload no request holds any
// more (its cleanup failed) is found by Maintain without a restart.
func TestMaintainDropsStaleReservations(t *testing.T) {
	s, clk, _ := openTest(t)
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: "a@a.test", Size: 9000, Expires: clk.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.wtx(ctx, func(w *wtx) error { return w.persist(u.res) }); err != nil {
		t.Fatal(err)
	}
	u.res = nil
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if used(t, s) == 0 {
		t.Fatal("a reservation being written must stay") // a request holds it
	}
	s.unclaim(u.ref)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if n := used(t, s); n != 0 {
		t.Fatalf("stale reservation still charged %d", n)
	}
	checkInvariants(t, s)
}

func TestRestartKeepsItems(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	var want []Item
	for i := range 20 {
		it := envelope("a@a.test", 1000+i*50_000, clk.Now().Add(time.Hour))
		put(t, s, it, Quota{})
		want = append(want, it)
	}
	s.Ack(ctx, want[3].Kind, want[3].ID, dev1)
	s.kill() // even without a clean close

	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	checkInvariants(t, s)
	got := pending(t, s, dev1)
	if len(got) != 19 {
		t.Fatalf("%d items after restart", len(got))
	}
	for _, g := range got {
		found := false
		for _, w := range want {
			found = found || (bytes.Equal(g.ID, w.ID) && bytes.Equal(g.Data, w.Data))
		}
		if !found {
			t.Fatal("item changed across restart")
		}
	}
}

// When the area is gone (deleted, or the database came back from a backup
// without the cache), the items are lost and their senders get returns.
func TestAreaReplacedMarksItemsLost(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	exp := clk.Now().Add(time.Hour)
	a := envelope("a@a.test", 3000, exp)
	b := envelope("b@a.test", 3000, exp)
	put(t, s, a, Quota{})
	put(t, s, b, Quota{}, dev1, dev2)
	s.Ack(ctx, b.Kind, b.ID, dev1) // b reached one device: no return for it
	ret := Item{Kind: KindReturn, ID: randBytes(16), Address: "a@a.test", Data: []byte("r"), Expires: exp.Unix()}
	put(t, s, ret, Quota{Exempt: true})
	s.Close()
	if err := os.Remove(filepath.Join(dir, "cache.area")); err != nil {
		t.Fatal(err)
	}

	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	checkInvariants(t, s)
	got := pending(t, s, dev1)
	if len(got) != 1 || got[0].Kind != KindReturn {
		t.Fatalf("after losing the area the device sees %d items", len(got))
	}
	unpicked, _, err := s.ExpireBatch(ctx, clk.Now(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(unpicked) != 1 || !bytes.Equal(unpicked[0].ID, a.ID) || unpicked[0].Reason != ReasonLost {
		t.Fatalf("unpicked %+v", unpicked)
	}
	checkInvariants(t, s)
}

func TestCorruptBodyIsLost(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("a@a.test", 50_000, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{})
	var off int64
	s.db.QueryRow(`SELECT off FROM cache_extents LIMIT 1`).Scan(&off)
	if _, err := s.area.f.WriteAt([]byte("bit rot"), off+100); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, s, dev1); len(got) != 0 {
		t.Fatal("a corrupt body was handed out")
	}
	unpicked, _, _ := s.ExpireBatch(ctx, clk.Now(), 10)
	if len(unpicked) != 1 || unpicked[0].Reason != ReasonLost {
		t.Fatalf("unpicked %+v", unpicked)
	}
	s.Maintain(ctx)
	checkInvariants(t, s)
}

func TestGrowAndShrink(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	exp := clk.Now().Add(time.Hour)
	for range 10 {
		put(t, s, envelope("a@a.test", 1<<20, exp), Quota{})
	}
	s.Close()

	// Grow: the file is extended and the new space is free at once.
	s = openAt(t, dir, 2*testArea, clk)
	checkInvariants(t, s)
	if fi, _ := os.Stat(s.area.path); fi.Size() != 2*testArea {
		t.Fatalf("grown area is %d bytes", fi.Size())
	}
	if alloc, _ := allocatedBytes(s.area.f); alloc < 2*testArea {
		t.Fatalf("grown area has only %d bytes allocated", alloc)
	}
	var tail []Item
	for range 70 {
		it := envelope("b@a.test", 1<<20, exp)
		put(t, s, it, Quota{})
		tail = append(tail, it)
	}
	s.Close()

	// Shrink while items lie beyond the new end: the file keeps its size
	// until they are gone, and no new item goes there.
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	checkInvariants(t, s)
	if fi, _ := os.Stat(s.area.path); fi.Size() != 2*testArea {
		t.Fatalf("shrunk area cut to %d bytes with items beyond the end", fi.Size())
	}
	if err := s.PutItem(ctx, envelope("c@a.test", 1<<20, exp), [][]byte{dev1}, Quota{}); !errors.Is(err, ErrCacheFull) {
		t.Fatalf("over the new capacity: %v", err)
	}
	for items := pending(t, s, dev1); len(items) > 0; items = pending(t, s, dev1) {
		for _, it := range items {
			if err := s.Ack(ctx, it.Kind, it.ID, dev1); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(s.area.path); fi.Size() != testArea {
		t.Fatalf("drained area is %d bytes, want %d", fi.Size(), int64(testArea))
	}
	checkInvariants(t, s)
	// What left counts for the cache until the next full hour.
	clk.Advance(time.Hour)
	put(t, s, envelope("c@a.test", 1<<20, exp), Quota{})
}

// Blocks freed while a reader may still read them are not reused until it
// is done.
func TestFreedBlocksWaitForReaders(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	a := envelope("a@a.test", 100_000, exp)
	put(t, s, a, Quota{})
	var aOff int64
	s.db.QueryRow(`SELECT off FROM cache_extents LIMIT 1`).Scan(&aOff)

	gen := s.guard.enter() // a reader that looked up a
	s.Ack(ctx, a.Kind, a.ID, dev1)
	b := envelope("a@a.test", 100_000, exp)
	put(t, s, b, Quota{})
	var bOff int64
	s.db.QueryRow(`SELECT off FROM cache_extents LIMIT 1`).Scan(&bOff)
	if bOff == aOff {
		t.Fatal("blocks reused while a reader may hold them")
	}
	checkInvariants(t, s)
	s.guard.exit(gen)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if len(s.limbo) != 0 {
		t.Fatal("limbo not released after the reader finished")
	}
}

func TestRemovedDeviceItemsAreReturned(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	rec := []byte("record")
	if err := s.CreateAddress(ctx, "bob@b.test", []byte("h"), rec, dev1, now); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateRecord(ctx, "bob@b.test", 1, 2, rec, [][]byte{dev1, dev2}, now); err != nil {
		t.Fatal(err)
	}
	only1 := envelope("a@a.test", 7000, now.Add(time.Hour))
	both := envelope("a@a.test", 7000, now.Add(time.Hour))
	put(t, s, only1, Quota{}, dev1)
	put(t, s, both, Quota{}, dev1, dev2)
	if err := s.UpdateRecord(ctx, "bob@b.test", 2, 3, rec, [][]byte{dev2}, now); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, s, dev2); len(got) != 1 || !bytes.Equal(got[0].ID, both.ID) {
		t.Fatalf("remaining device sees %d items", len(got))
	}
	unpicked, _, _ := s.ExpireBatch(ctx, now, 10)
	if len(unpicked) != 1 || !bytes.Equal(unpicked[0].ID, only1.ID) || unpicked[0].Reason != ReasonLost {
		t.Fatalf("unpicked %+v", unpicked)
	}
	s.Maintain(ctx)
	checkInvariants(t, s)
}

// Many writers, readers and acknowledgements at once (run with -race).
func TestConcurrentUse(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	const workers, each = 8, 25
	var wg sync.WaitGroup
	errc := make(chan error, workers*2)
	for w := range workers {
		dev := []byte(fmt.Sprintf("device-%02d-00000000000000000000000", w))
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				it := envelope(fmt.Sprintf("s%d@a.test", w), 1000+(i*7919)%300_000, exp)
				if err := s.PutItem(ctx, it, [][]byte{dev}, Quota{}); err != nil {
					errc <- err
					return
				}
				items, err := s.PendingFor(ctx, dev, 10)
				if err != nil {
					errc <- err
					return
				}
				for _, g := range items {
					if bytes.Equal(g.ID, it.ID) && !bytes.Equal(g.Data, it.Data) {
						errc <- errors.New("body changed")
						return
					}
					if err := s.Ack(ctx, g.Kind, g.ID, dev); err != nil {
						errc <- err
						return
					}
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 50 {
			if err := s.Maintain(ctx); err != nil {
				errc <- err
				return
			}
			if _, err := s.Stats(ctx); err != nil {
				errc <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Fatal(err)
	}
	s.Maintain(ctx)
	checkInvariants(t, s)
}

// An office upgraded from the schema before the area keeps its items.
func TestUpgradeFromInlineItems(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "postoffice.db")
	// Build a database the way the first release left it.
	old := migrations
	migrations = []migration{{"0001_initial", schemaInitial}}
	s0 := openAtRaw(t, path)
	migrations = old
	s0.Exec(`INSERT INTO items(kind, id, address, sender, size, expires, data) VALUES ('envelope', X'01', 'bob@b.test', 'a@a.test', 5, 2000000000, X'0102030405')`)
	s0.Exec(`INSERT INTO item_pending(kind, id, device_id) VALUES ('envelope', X'01', ?)`, dev1)
	s0.Exec(`INSERT INTO outbox_returns(envelope_id, sender, reason, next_try, expires) VALUES (X'02', 'carol@c.test', 'expired', 1800000000, 1900000000)`)
	s0.Close()

	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	defer s.Close()
	checkInvariants(t, s)
	got := pending(t, s, dev1)
	if len(got) != 1 || !bytes.Equal(got[0].Data, []byte{1, 2, 3, 4, 5}) {
		t.Fatalf("upgraded item: %+v", got)
	}
	// It stays in the database, not in the area, and apart from the return
	// notices: their reservation does not count it.
	if st, _ := s.Stats(ctx); st.Used != 0 || st.LegacyItems != 1 || st.InlineItems != 0 || st.InlineBytes != 0 {
		t.Fatalf("upgraded item charged: %+v", st)
	}
	var held int
	s.Ack(ctx, KindEnvelope, []byte{1}, dev1)
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_held`).Scan(&held)
	if st, _ := s.Stats(ctx); st.Used != 0 || st.LegacyItems != 0 || st.InlineItems != 0 || held != 0 {
		t.Fatalf("charged after ack: %+v, %d held", st, held)
	}
	checkInvariants(t, s)
	// A queued return moves to its sender domain's queue.
	if d, err := s.ReturnDomains(ctx, clk.Now(), 10, nil); err != nil || len(d) != 1 || d[0] != "c.test" {
		t.Fatalf("queues %v, %v", d, err)
	}
	due, err := s.DueReturnsFor(ctx, "c.test", clk.Now(), 10)
	if err != nil || len(due) != 1 || due[0].Sender != "carol@c.test" || due[0].Reason != "expired" {
		t.Fatalf("upgraded return %+v, %v", due, err)
	}
}

// Callers that pass no options get the smallest area next to the database.
func TestOpenWithoutOptions(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fi, err := os.Stat(filepath.Join(dir, "cache.area"))
	if err != nil || fi.Size() != MinAreaBytes {
		t.Fatalf("area: %v, %v", fi, err)
	}
}
