package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A second post office on the same database stops at the start, even when
// it is given another area file: otherwise it would declare the first
// one's area lost and take its envelopes away.
func TestSecondStoreOnSameDatabaseRefused(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	db := filepath.Join(dir, "postoffice.db")
	s1, err := Open(db, Options{AreaPath: filepath.Join(dir, "a.area"), Now: clk.Now, NoFullFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	it := envelope("alice@a.test", 10000, clk.Now().Add(time.Hour))
	put(t, s1, it, Quota{})
	s2, err := Open(db, Options{AreaPath: filepath.Join(dir, "b.area"), Now: clk.Now, NoFullFsync: true})
	if err == nil {
		s2.Close()
		t.Fatal("a second store opened the same database")
	}
	if !strings.Contains(err.Error(), "in use") {
		t.Fatalf("refusal: %v", err)
	}
	if got := pending(t, s1, dev1); len(got) != 1 || !bytes.Equal(got[0].Data, it.Data) {
		t.Fatalf("first store's item after the refusal: %d items", len(got))
	}
}

// Items written around the store, as a direct INSERT would, are refused.
func TestDirectItemWritesRefused(t *testing.T) {
	s, clk, _ := openTest(t)
	_, err := s.db.Exec(`INSERT OR IGNORE INTO items(kind, id, address, sender, size, expires, data) VALUES ('rebind', x'01', 'bob@b.test', '', 1, ?, x'00')`, clk.Now().Add(time.Minute).Unix())
	if err == nil || !strings.Contains(err.Error(), "written only by the store") {
		t.Fatalf("direct item insert: %v", err)
	}
	_, err = s.db.Exec(`INSERT OR IGNORE INTO item_pending(kind, address, id, device_id) VALUES ('rebind', 'bob@b.test', x'01', ?)`, dev1)
	if err == nil || !strings.Contains(err.Error(), "written only by the store") {
		t.Fatalf("direct pending insert: %v", err)
	}
	// The way to store such an item.
	alert := Item{Kind: "rebind", ID: []byte{1}, Address: "bob@b.test", Expires: clk.Now().Add(time.Minute).Unix(), Data: []byte{0}}
	if err := s.PutInline(ctx, alert, [][]byte{dev1}, InlineQuota{}); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, s, dev1); len(got) != 1 || got[0].Kind != "rebind" {
		t.Fatalf("inline item: %+v", got)
	}
	checkInvariants(t, s)
}

// insertForeign writes an item and its pending row the way code that
// bypassed the store did before the guard existed.
func insertForeign(t *testing.T, s *Store, id byte, expires time.Time) {
	t.Helper()
	for _, q := range []string{`DROP TRIGGER IF EXISTS items_store_only`, `DROP TRIGGER IF EXISTS item_pending_store_only`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO items(kind, id, address, sender, size, expires, data) VALUES ('rebind', ?, 'bob@b.test', '', 1, ?, x'00')`, []byte{id}, expires.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO item_pending(kind, address, id, device_id) VALUES ('rebind', 'bob@b.test', ?, ?)`, []byte{id}, dev1); err != nil {
		t.Fatal(err)
	}
}

// Such a row, if one exists, does not stop the sweep: expiry removes it
// with the rest of its batch.
func TestForeignRowDoesNotStopExpiry(t *testing.T) {
	s, clk, _ := openTest(t)
	insertForeign(t, s, 1, clk.Now().Add(time.Minute))
	it := envelope("alice@a.test", 10000, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{})
	clk.Advance(2 * time.Hour)
	unpicked, more, err := s.ExpireBatch(ctx, clk.Now(), 100)
	if err != nil || more || len(unpicked) != 1 || !bytes.Equal(unpicked[0].ID, it.ID) {
		t.Fatalf("expiry with a foreign row due: %d unpicked, more %v, err %v", len(unpicked), more, err)
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d items left", n)
	}
	if st, _ := s.Stats(ctx); st.Repaired != 1 {
		t.Fatalf("repaired %d", st.Repaired)
	}
	s.Maintain(ctx)
	checkInvariants(t, s)
}

// On start the store repairs such rows, so they are delivered and expire
// like its own.
func TestForeignRowRepairedOnOpen(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	first := envelope("alice@a.test", 10000, clk.Now().Add(time.Hour))
	put(t, s, first, Quota{})
	insertForeign(t, s, 7, clk.Now().Add(time.Hour))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	page, err := s.PendingPage(ctx, dev1, 0, 10, 1<<20)
	if err != nil || len(page) != 2 || page[1].Kind != "rebind" || page[1].Seq <= page[0].Seq {
		t.Fatalf("after repair: %+v, %v", page, err)
	}
	if err := s.LoadBody(ctx, &page[1]); err != nil || !bytes.Equal(page[1].Data, []byte{0}) {
		t.Fatalf("repaired body: %v", err)
	}
	checkInvariants(t, s)
	clk.Advance(2 * time.Hour)
	if _, _, err := s.ExpireBatch(ctx, clk.Now(), 100); err != nil {
		t.Fatal(err)
	}
	s.Maintain(ctx)
	checkInvariants(t, s)
}

// The delivery order continues after the largest number in use when the
// store opens again, even if the clock went back meanwhile: a device
// paging after the last number it saw must see new items.
func TestDeliveryOrderSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	a := envelope("alice@a.test", 1000, clk.Now().Add(time.Hour))
	put(t, s, a, Quota{})
	// As if the item had been stored by a clock far ahead of this one.
	future := time.Now().Add(1000 * time.Hour).UnixNano()
	s.db.Exec(`UPDATE items SET seq = ?`, future)
	s.db.Exec(`UPDATE item_pending SET seq = ?`, future)
	s.Close()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	b := envelope("alice@a.test", 1000, clk.Now().Add(time.Hour))
	put(t, s, b, Quota{})
	page, err := s.PendingPage(ctx, dev1, future, 10, 1<<20)
	if err != nil || len(page) != 1 || !bytes.Equal(page[0].ID, b.ID) {
		t.Fatalf("items after %d: %+v, %v", future, page, err)
	}
}

// LoadBody holds no read connection while it reads a body from the disk.
func TestLoadBodyReleasesReadConnection(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s, err := Open(filepath.Join(dir, "postoffice.db"), Options{AreaBytes: testArea, Now: clk.Now, ReadConns: 1, NoFullFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	it := envelope("alice@a.test", 100_000, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{})
	page, err := s.PendingPage(ctx, dev1, 0, 10, 1<<20)
	if err != nil || len(page) != 1 {
		t.Fatal(page, err)
	}
	reading, release := make(chan struct{}), make(chan struct{})
	s.testHook = func(st string) bool {
		if st == "read" {
			close(reading)
			<-release
		}
		return false
	}
	done := make(chan error, 1)
	go func() { done <- s.LoadBody(ctx, &page[0]) }()
	<-reading
	// The only read connection must be free.
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, err = s.PendingPage(qctx, dev1, 0, 10, 1<<20)
	cancel()
	close(release)
	if err != nil {
		t.Fatalf("a read while a body is read: %v", err)
	}
	if err := <-done; err != nil || !bytes.Equal(page[0].Data, it.Data) {
		t.Fatalf("body: %v", err)
	}
}

// An item handle that no longer names its item finds nothing.
func TestLoadBodyChecksTheItem(t *testing.T) {
	s, clk, _ := openTest(t)
	a := envelope("alice@a.test", 1000, clk.Now().Add(time.Hour))
	put(t, s, a, Quota{})
	page, _ := s.PendingPage(ctx, dev1, 0, 10, 1<<20)
	stale := page[0]
	stale.ID = randBytes(16)
	if err := s.LoadBody(ctx, &stale); !errors.Is(err, ErrNotFound) || stale.Data != nil {
		t.Fatalf("mismatched handle: %v", err)
	}
	s.Ack(ctx, a.Kind, a.ID, dev1)
	if err := s.LoadBody(ctx, &page[0]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted item: %v", err)
	}
}

// A device removed while an envelope's body is written gets no pending
// row; if every device is gone, the envelope is lost and returned.
func TestCommitSkipsRemovedDevices(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	rec := []byte("record")
	dev3 := []byte("device-three-000000000000000000")
	if err := s.CreateAddress(ctx, "bob@b.test", []byte("h"), rec, dev1, now); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateRecord(ctx, "bob@b.test", 1, 2, rec, [][]byte{dev1, dev2}, now); err != nil {
		t.Fatal(err)
	}
	version := uint64(2)
	removeDuringWrite := func(keep ...[]byte) {
		s.testHook = func(st string) bool {
			if st == "commit" {
				if err := s.UpdateRecord(ctx, "bob@b.test", version, version+1, rec, keep, now); err != nil {
					t.Error(err)
				}
				version++
			}
			return false
		}
	}
	removeDuringWrite(dev2)
	one := envelope("alice@a.test", 5000, now.Add(time.Hour))
	put(t, s, one, Quota{}, dev1, dev2)
	if got := pending(t, s, dev2); len(got) != 1 || !bytes.Equal(got[0].ID, one.ID) {
		t.Fatalf("remaining device: %d items", len(got))
	}
	var rows int
	s.db.QueryRow(`SELECT COUNT(*) FROM item_pending WHERE device_id = ?`, dev1).Scan(&rows)
	if rows != 0 {
		t.Fatalf("%d pending rows for the removed device", rows)
	}

	removeDuringWrite(dev3)
	gone := envelope("alice@a.test", 5000, now.Add(time.Hour))
	put(t, s, gone, Quota{}, dev2)
	s.testHook = nil
	unpicked, _, err := s.ExpireBatch(ctx, now, 10)
	if err != nil || len(unpicked) != 2 {
		t.Fatalf("unpicked %+v, %v", unpicked, err)
	}
	for _, u := range unpicked {
		if u.Reason != ReasonLost {
			t.Fatalf("unpicked %+v", u)
		}
	}
	s.Maintain(ctx)
	checkInvariants(t, s)
}

// Inline items live apart from the area: a full area, or a broken one,
// does not refuse them, and they have caps of their own.
func TestInlineItemsApartFromArea(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	for {
		err := s.PutItem(ctx, envelope("alice@a.test", 4<<20, exp), [][]byte{dev1}, Quota{})
		if errors.Is(err, ErrCacheFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	ret := func(domain string) Item {
		return Item{Kind: KindReturn, ID: randBytes(16), Address: "alice@a.test", Expires: exp.Unix(), Data: randBytes(40)}
	}
	q := InlineQuota{Bytes: 4 * (40 + inlineOverhead), DomainItems: 2, Domain: "c.test"}
	for range 2 {
		if err := s.PutInline(ctx, ret("c.test"), [][]byte{dev1}, q); err != nil {
			t.Fatalf("return into a full cache: %v", err)
		}
	}
	var full *FullError
	if err := s.PutInline(ctx, ret("c.test"), [][]byte{dev1}, q); !errors.As(err, &full) || full.Scope != ScopeDomain {
		t.Fatalf("third from one office: %v", err)
	}
	q.Domain = "d.test"
	if err := s.PutInline(ctx, ret("d.test"), [][]byte{dev1}, q); err != nil {
		t.Fatal(err)
	}
	q.Domain = "e.test"
	s.area.sync.mu.Lock()
	s.area.sync.broken = errors.Join(ErrAreaBroken, errors.New("test"))
	s.area.sync.mu.Unlock()
	if err := s.PutItem(ctx, envelope("x@x.test", 10, exp), [][]byte{dev1}, Quota{}); !errors.Is(err, ErrAreaBroken) {
		t.Fatalf("envelope into a broken area: %v", err)
	}
	if err := s.PutInline(ctx, ret("e.test"), [][]byte{dev1}, q); err != nil {
		t.Fatalf("return with a broken area: %v", err)
	}
	if err := s.PutInline(ctx, ret("e.test"), [][]byte{dev1}, q); !errors.As(err, &full) || full.Scope != ScopeTotal {
		t.Fatalf("over the reservation: %v", err)
	}
	big := ret("e.test")
	big.Data = make([]byte, MaxInline+1)
	if err := s.PutInline(ctx, big, [][]byte{dev1}, InlineQuota{}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized inline item: %v", err)
	}
	st, _ := s.Stats(ctx)
	if st.InlineItems != 4 || st.InlineBytes != 4*(40+inlineOverhead) {
		t.Fatalf("inline usage %+v", st)
	}
	checkInvariants(t, s)
}

// An envelope larger than a share on its own is refused for good, not
// asked to wait for space that can never be enough.
func TestTooLargeForShare(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 300_000, clk.Now().Add(time.Hour))
	for _, q := range []Quota{{SenderShare: 200_000}, {DomainShare: 200_000, SenderDomain: "a.test"}, {Total: 200_000}} {
		if err := s.PutItem(ctx, it, [][]byte{dev1}, q); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("quota %+v: %v", q, err)
		}
	}
}

// Expiry queues the returns in the transaction that removes the envelopes;
// a local return is stored and taken out of the outbox in one step.
func TestExpiryQueuesReturns(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	if err := s.CreateAddress(ctx, "alice@a.test", []byte("h"), []byte("r"), dev2, now); err != nil {
		t.Fatal(err)
	}
	local := envelope("alice@a.test", 1000, now.Add(time.Hour))
	remote := envelope("carol@c.test", 1000, now.Add(time.Hour))
	put(t, s, local, Quota{})
	put(t, s, remote, Quota{})
	clk.Advance(2 * time.Hour)
	now = clk.Now()
	if _, _, err := s.ExpireBatch(ctx, now, 10); err != nil {
		t.Fatal(err)
	}
	due, err := s.DueReturns(ctx, now, 10)
	if err != nil || len(due) != 2 {
		t.Fatalf("due %+v, %v", due, err)
	}
	for _, r := range due {
		if r.Reason != ReasonExpired {
			t.Fatalf("due %+v", r)
		}
	}
	// The outbox does not name the recipient.
	var named int
	s.db.QueryRow(`SELECT COUNT(*) FROM outbox_returns WHERE instr(CAST(envelope_id AS TEXT) || sender || domain || reason, 'bob') > 0`).Scan(&named)
	if cols := columns(t, s, "outbox_returns"); named != 0 || strings.Contains(cols, "address") {
		t.Fatalf("outbox names the recipient: %s, %d rows", cols, named)
	}
	var localRet, remoteRet OutboundReturn
	for _, r := range due {
		if bytes.Equal(r.EnvelopeID, local.ID) {
			localRet = r
		} else {
			remoteRet = r
		}
	}
	if localRet.Domain != "a.test" || remoteRet.Domain != "c.test" {
		t.Fatalf("queues %q and %q", localRet.Domain, remoteRet.Domain)
	}
	// A peer that does not know a reason gets it again later, as another.
	remoteRet.Reason, remoteRet.Attempts = "rejected", 1
	if err := s.ReturnLater(ctx, remoteRet, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	ret := Item{Kind: KindReturn, ID: local.ID, Address: "alice@a.test", Expires: now.Add(time.Hour).Unix(), Data: []byte("notice")}
	if err := s.DeliverReturn(ctx, localRet, ret, [][]byte{dev2}); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, s, dev2); len(got) != 1 || got[0].Kind != KindReturn || !bytes.Equal(got[0].ID, local.ID) {
		t.Fatalf("local return: %+v", got)
	}
	if due, _ := s.DueReturns(ctx, now, 10); len(due) != 0 {
		t.Fatalf("due now: %+v", due)
	}
	due, _ = s.DueReturns(ctx, now.Add(time.Minute), 10)
	if len(due) != 1 || due[0].Reason != "rejected" || due[0].Attempts != 1 {
		t.Fatalf("rescheduled: %+v", due)
	}
	// Kept for a week after the envelope expired, then given up.
	until := time.Unix(remote.Expires, 0).Add(ReturnKeep)
	if due, _ := s.DueReturns(ctx, until.Add(-time.Second), 10); len(due) != 1 {
		t.Fatalf("within a week: %+v", due)
	}
	if due, _ := s.DueReturns(ctx, until, 10); len(due) != 0 {
		t.Fatalf("after a week: %+v", due)
	}
	if n, err := s.ExpireReturns(ctx, until, 10); err != nil || n != 1 {
		t.Fatalf("given up %d, %v", n, err)
	}
	checkInvariants(t, s)
}

// Every return is delivered or given up before the sender's device deletes
// its copy of the letter, unless the office was down for more than a week
// after the envelope expired.
func TestReturnsEndBeforeTheSendersCopy(t *testing.T) {
	accepted := time.Unix(1_900_000_000, 0)
	expires := accepted.Add(dearpost.EnvelopeTTL)
	copyEnds := accepted.Add(dearpost.SentCopyKeep)
	for down := time.Duration(0); down <= 7*24*time.Hour; down += time.Hour {
		made := expires.Add(down)
		until := time.Unix(returnUntil(expires.Unix(), made), 0)
		if until.After(copyEnds) {
			t.Fatalf("made %v after the expiry: tried until %v after the copy is gone", down, until.Sub(copyEnds))
		}
		if until.Sub(made) < dearpost.ReturnLeastTTL {
			t.Fatalf("made %v after the expiry: tried for only %v", down, until.Sub(made))
		}
	}
}

// The write-ahead log, which keeps old images of deleted rows, is emptied.
func TestWALEmptiedAfterDeletes(t *testing.T) {
	s, clk, dir := openTest(t)
	it := envelope("alice@a.test", 1000, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{})
	s.Ack(ctx, it.Kind, it.ID, dev1)
	if err := s.truncateWAL(ctx, true); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "postoffice.db-wal"))
	if err != nil || fi.Size() != 0 {
		t.Fatalf("log after truncation: %v, %v", fi, err)
	}
}

// On macOS commits reach the disk, not only the drive's cache.
func TestFullFsyncOnDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	s, err := Open(filepath.Join(t.TempDir(), "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var on int
	if err := s.db.QueryRow(`PRAGMA fullfsync`).Scan(&on); err != nil || on != 1 {
		t.Fatalf("fullfsync %d, %v", on, err)
	}
}

// columns lists the columns of a table.
func columns(t *testing.T, s *Store, table string) string {
	t.Helper()
	rows, err := s.db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return strings.Join(out, ",")
}
