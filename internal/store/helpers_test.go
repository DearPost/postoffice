package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *testClock { return &testClock{t: time.Unix(1_800_000_000, 0)} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

const testArea = MinAreaBytes

// openAt opens a store in dir with an area of size bytes.
func openAt(t testing.TB, dir string, size int64, clk *testClock) *Store {
	t.Helper()
	s, err := Open(filepath.Join(dir, "postoffice.db"), Options{AreaBytes: size, Now: clk.Now, NoFullFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func openTest(t testing.TB) (*Store, *testClock, string) {
	t.Helper()
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	t.Cleanup(func() { s.Close() })
	return s, clk, dir
}

// kill stops the store the way a crash would: no cleanup, no checkpoint.
func (s *Store) kill() { s.closeDB() }

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// sumOf is the SHA-256 of a body, as a sender declares it.
func sumOf(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func envelope(sender string, size int, expires time.Time) Item {
	return Item{
		Kind:    KindEnvelope,
		ID:      randBytes(16),
		Address: "bob@b.test",
		Sender:  sender,
		Size:    int64(size),
		Expires: expires.Unix(),
		Data:    randBytes(size),
	}
}

var dev1, dev2 = []byte("device-one-000000000000000000000"), []byte("device-two-000000000000000000000")

// checkInvariants verifies that the free index and the extents of items
// tile the area exactly, that free runs are coalesced, and that the usage
// counters match the items.
func checkInvariants(t testing.TB, s *Store) {
	t.Helper()
	ctx := context.Background()
	s.wmu.Lock()
	defer s.wmu.Unlock()
	var runs []run
	q := func(query string, free bool) {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r run
			if err := rows.Scan(&r.off, &r.len); err != nil {
				t.Fatal(err)
			}
			r.free = free
			runs = append(runs, r)
		}
	}
	q(`SELECT off, len FROM cache_free`, true)
	q(`SELECT off, len FROM cache_extents`, false)
	for _, l := range s.limbo {
		for _, x := range l.exts {
			runs = append(runs, run{x.off, x.len, false})
		}
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].off < runs[j].off })
	// Below the target every block is free or in exactly one extent;
	// beyond it (a shrink draining) only extents remain, within the file.
	at := int64(areaHeader)
	for i, r := range runs {
		if r.len <= 0 || r.len%blockSize != 0 || r.off%blockSize != 0 {
			t.Fatalf("bad run %+v", r)
		}
		if r.off < at {
			t.Fatalf("runs overlap at %d (%+v)", r.off, r)
		}
		if r.off < s.target && r.off != at {
			t.Fatalf("area not tiled at %d: next run starts at %d (%+v)", at, r.off, r)
		}
		if r.free && (r.end() > s.target || (i > 0 && runs[i-1].free && runs[i-1].end() == r.off)) {
			t.Fatalf("free run %+v beyond target %d or not coalesced", r, s.target)
		}
		if r.end() > s.size {
			t.Fatalf("run %+v beyond the file (%d)", r, s.size)
		}
		at = r.end()
	}
	if at < s.target {
		t.Fatalf("area tiled to %d, target %d", at, s.target)
	}
	// What uploads in memory hold lies within free runs, without overlap.
	s.res.mu.Lock()
	for i, e := range s.res.taken {
		if i > 0 && s.res.taken[i-1].end() > e.off {
			s.res.mu.Unlock()
			t.Fatalf("extents in memory overlap at %d", e.off)
		}
		j := sort.Search(len(runs), func(j int) bool { return runs[j].end() > e.off })
		if j == len(runs) || !runs[j].free || runs[j].off > e.off || runs[j].end() < e.end() {
			s.res.mu.Unlock()
			t.Fatalf("extent %+v in memory is not free in the database", e)
		}
	}
	s.res.mu.Unlock()
	for _, c := range []struct{ key, where string }{
		{"*", "body_key IS NOT NULL"},
		{"i", "body_key IS NULL AND kind <> 'envelope'"},
		{"l", "body_key IS NULL AND kind = 'envelope'"},
		{"r", "body_key IS NOT NULL AND remote = 1"},
	} {
		var used, items, want, wantItems int64
		err := s.db.QueryRowContext(ctx, `SELECT bytes, items FROM cache_usage WHERE key = ?`, c.key).Scan(&used, &items)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(charge), 0), COUNT(*) FROM items WHERE `+c.where).Scan(&want, &wantItems); err != nil {
			t.Fatal(err)
		}
		if used != want || items != wantItems {
			t.Fatalf("usage counter %q: %d bytes/%d items, items hold %d/%d", c.key, used, items, want, wantItems)
		}
	}
	// The sender-share and domain counters hold only uploads not accepted
	// yet; accepted items count through their charges. A sender of another
	// post office counts in its bucket.
	{
		want := map[string]int64{}
		rows, err := s.db.QueryContext(ctx, `SELECT sender, sender_domain, remote, charge FROM items WHERE body_key IS NOT NULL AND state IN (0, 3)`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var sender, domain string
			var remote bool
			var charge int64
			if err := rows.Scan(&sender, &domain, &remote, &charge); err != nil {
				t.Fatal(err)
			}
			for _, k := range s.reservationKeys(sender, domain, remote) {
				want[k] += charge
			}
		}
		rows.Close()
		got := map[string]int64{}
		rows, err = s.db.QueryContext(ctx, `SELECT key, bytes FROM cache_usage WHERE substr(key, 1, 2) IN ('s:', 'b:', 'd:')`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var k string
			var b int64
			if err := rows.Scan(&k, &b); err != nil {
				t.Fatal(err)
			}
			if b != 0 {
				got[k] = b
			}
		}
		rows.Close()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("reservation counters %v, uploads %v", got, want)
		}
	}
	// The tags of each party and class match their counts, and stay
	// within their bounds.
	{
		perParty := map[string]int64{}
		rows, err := s.db.QueryContext(ctx, `SELECT party, COUNT(*) FROM cache_repeats GROUP BY party`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var p []byte
			var n int64
			if err := rows.Scan(&p, &n); err != nil {
				t.Fatal(err)
			}
			perParty[string(p)] = n
		}
		rows.Close()
		counted := map[string]int64{}
		perClass := map[byte]int64{}
		rows, err = s.db.QueryContext(ctx, `SELECT party, class, tags FROM cache_repeat_parties`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var p []byte
			var class, n int64
			if err := rows.Scan(&p, &class, &n); err != nil {
				t.Fatal(err)
			}
			if byte(class) != p[0] || n <= 0 {
				t.Fatalf("party %x of class %d holds %d", p, class, n)
			}
			counted[string(p)] = n
			perClass[p[0]] += n
		}
		rows.Close()
		if fmt.Sprint(perParty) != fmt.Sprint(counted) {
			t.Fatalf("tags per party %v, counted %v", perParty, counted)
		}
		for _, c := range tagClasses {
			var n int64
			err := s.db.QueryRowContext(ctx, `SELECT items FROM cache_usage WHERE key = ?`, classKey(c)).Scan(&n)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				t.Fatal(err)
			}
			if n != perClass[c] {
				t.Fatalf("class %c: %d tags, counted %d", c, perClass[c], n)
			}
			if n > s.maxTags(c) {
				t.Fatalf("class %c: %d tags over the bound %d", c, n, s.maxTags(c))
			}
		}
	}
	// The live parties of each class match their counter and stay within
	// their bound.
	for _, c := range []byte{partyBucket, partyDomain, partyNotices} {
		var n, counted int64
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cache_live WHERE substr(party, 1, 1) = ?`, []byte{c}).Scan(&n); err != nil {
			t.Fatal(err)
		}
		err := s.db.QueryRowContext(ctx, `SELECT items FROM cache_usage WHERE key = ?`, liveKey(c)).Scan(&counted)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
		if n != counted || n > s.liveBound(c) {
			t.Fatalf("class %c: %d live parties, counted %d, bound %d", c, n, counted, s.liveBound(c))
		}
	}
}

type run struct {
	off, len int64
	free     bool
}

func (r run) end() int64 { return r.off + r.len }

// openAtRaw opens a database and applies the registered migrations only.
func openAtRaw(t testing.TB, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

// waitFor waits up to 10 seconds for cond.
func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}
