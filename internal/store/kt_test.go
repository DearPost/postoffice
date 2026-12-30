package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

func sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

func rhOf(record string) []byte { h := kt.RecordHashBytes([]byte(record)); return h[:] }

func idxOf(address string) kt.Index { return kt.Index(sha256.Sum256([]byte(address))) }

func openKT(t *testing.T, admit bool) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	zero := make([]byte, 32)
	g := KTHead{Epoch: 0, Time: 1, Size: 0, Root: zero, Prev: zero, Chain: zero, Sig: []byte{0}, Cosigs: []byte{0x80}}
	if err := s.KTStart(context.Background(), KTMeta{Log: "a.test", VRFKey: zero}, g); err != nil {
		t.Fatal(err)
	}
	if admit {
		s.KTSetAdmission(testAdmission())
	}
	return s
}

func testAdmission() KTAdmission {
	return KTAdmission{Index: idxOf, PerEpoch: 2, NewPerEpoch: 1, MaxWaiting: 4, MaxChanges: 4, MaxSelfAdds: 4, Ahead: 6, FormerFor: time.Hour}
}

func epochOf(t *testing.T, s *Store, address string, version uint64) uint64 {
	t.Helper()
	idx := idxOf(address)
	var e uint64
	if err := s.db.QueryRow(`SELECT epoch FROM kt_versions WHERE idx = ? AND version = ?`, idx[:], version).Scan(&e); err != nil {
		t.Fatalf("version %d of %s: %v", version, address, err)
	}
	return e
}

// TestKTAdmitInTransaction checks that record versions enter the log in
// the transaction that stores them, with the per-epoch limits, the share
// of new addresses, the waiting limit and the ceiling of section 16.6, and
// that a version the log cannot take is not stored either.
func TestKTAdmitInTransaction(t *testing.T) {
	ctx := context.Background()
	s := openKT(t, true)
	now := time.Unix(1_900_000_000, 0)
	// One new address per epoch: three addresses take epochs 1, 2 and 3.
	for _, a := range []string{"anna@a.test", "boris@a.test", "clara@a.test"} {
		if err := s.CreateAddress(ctx, a, sum([]byte(a)), []byte("record 1 of "+a), dearpost.RandomBytes(16), now); err != nil {
			t.Fatal(err)
		}
	}
	if got := []uint64{epochOf(t, s, "anna@a.test", 1), epochOf(t, s, "boris@a.test", 1), epochOf(t, s, "clara@a.test", 1)}; got[0] != 1 || got[1] != 2 || got[2] != 3 {
		t.Fatalf("epochs of new addresses %v", got)
	}
	if items, _ := s.KTInbox(ctx, 10); len(items) != 0 {
		t.Fatalf("admitted versions left in the inbox: %+v", items)
	}
	// A change of an existing address takes the room new ones leave.
	if err := s.UpdateRecord(ctx, "anna@a.test", 1, 2, []byte("record 2"), nil, now); err != nil {
		t.Fatal(err)
	}
	if e := epochOf(t, s, "anna@a.test", 2); e != 2 {
		t.Fatalf("version 2 in epoch %d", e)
	}
	// The history chains: version 2 continues version 1.
	var prev []byte
	idx := idxOf("anna@a.test")
	s.db.QueryRow(`SELECT prev FROM kt_versions WHERE idx = ? AND version = 2`, idx[:]).Scan(&prev)
	rh := kt.RecordHashBytes([]byte("record 1 of anna@a.test"))
	first := KTVersion{Version: 1, Epoch: 1, RecordHash: rh[:], Prev: make([]byte, 32)}
	if h := first.Leaf().History(); string(prev) != string(h[:]) {
		t.Fatal("version 2 does not continue version 1")
	}
	// Nothing is published yet, so versions 1 to 4 wait; a fifth is
	// refused together with its record.
	for v := uint64(3); v <= 4; v++ {
		if err := s.UpdateRecord(ctx, "anna@a.test", v-1, v, []byte(fmt.Sprint("record ", v)), nil, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UpdateRecord(ctx, "anna@a.test", 4, 5, []byte("record 5"), nil, now); !errors.Is(err, ErrKTBusy) {
		t.Fatalf("fifth waiting version: %v", err)
	}
	if _, v, _ := s.Record(ctx, "anna@a.test"); v != 4 {
		t.Fatalf("refused version stored: now %d", v)
	}
	// Nothing is assigned beyond the published epoch plus Ahead: epochs
	// 1..6 fill up and the next new address is refused.
	for i := 0; ; i++ {
		a := fmt.Sprintf("new%d@a.test", i)
		err := s.CreateAddress(ctx, a, sum([]byte(a)), []byte("r"), dearpost.RandomBytes(16), now)
		if errors.Is(err, ErrKTFull) {
			if i != 3 { // epochs 4, 5 and 6 had room for one new address each
				t.Fatalf("full after %d new addresses", i)
			}
			if issued, _ := s.NameIssued(ctx, sum([]byte(a))); issued {
				t.Fatal("refused address was stored")
			}
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if e := epochOf(t, s, a, 1); e > 6 {
			t.Fatalf("assigned epoch %d", e)
		}
	}
	// A version that does not continue the log is refused with its record.
	b := idxOf("boris@a.test")
	if _, err := s.KTAdmitItem(ctx, KTInboxItem{Seq: -1, Address: "boris@a.test", Version: 3}, b[:], sum([]byte("x"))); !errors.Is(err, ErrKTHistory) {
		t.Fatalf("gap: %v", err)
	}
	if _, err := s.KTAdmitItem(ctx, KTInboxItem{Seq: -1, Address: "boris@a.test", Version: 1}, b[:], rhOf("record 1 of boris@a.test")); err != nil {
		t.Fatalf("repeated admission: %v", err)
	}
	if _, err := s.KTAdmitItem(ctx, KTInboxItem{Seq: -1, Address: "boris@a.test", Version: 1}, b[:], sum([]byte("other"))); !errors.Is(err, ErrKTHistory) {
		t.Fatalf("other record for an admitted version: %v", err)
	}
}

// TestKTInboxSafetyNet checks that a version stored without admission
// waits in the inbox, and that one that cannot enter the log is kept aside.
func TestKTInboxSafetyNet(t *testing.T) {
	ctx := context.Background()
	s := openKT(t, false)
	now := time.Unix(1_900_000_000, 0)
	if err := s.CreateAddress(ctx, "anna@a.test", sum([]byte("anna")), []byte("r1"), dearpost.RandomBytes(16), now); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateRecord(ctx, "anna@a.test", 1, 2, []byte("r2"), nil, now); err != nil {
		t.Fatal(err)
	}
	s.KTSetAdmission(testAdmission())
	items, err := s.KTInboxOf(ctx, "anna@a.test", 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("inbox %v %+v", err, items)
	}
	idx := idxOf("anna@a.test")
	if _, err := s.KTAdmitItem(ctx, items[1], idx[:], rhOf("r2")); !errors.Is(err, ErrKTHistory) {
		t.Fatalf("version 2 before 1: %v", err)
	}
	if err := s.KTStuck(ctx, items[1], now); err != nil {
		t.Fatal(err)
	}
	if v, err := s.KTAdmitItem(ctx, items[0], idx[:], rhOf("r1")); err != nil || v.Epoch != 1 {
		t.Fatalf("version 1: %v %+v", err, v)
	}
	if n, _ := s.KTStuckCount(ctx); n != 1 {
		t.Fatalf("stuck %d", n)
	}
	if items, _ := s.KTInbox(ctx, 10); len(items) != 0 {
		t.Fatalf("inbox %+v", items)
	}
}

// TestKTPruneInRounds checks that pruning reports what is left, so that
// the caller can prune in a loop.
func TestKTPruneInRounds(t *testing.T) {
	ctx := context.Background()
	s := openKT(t, true)
	for i := 0; i < 5; i++ {
		idx := idxOf(fmt.Sprint(i))
		s.db.Exec(`INSERT INTO kt_versions(idx, version, epoch, record_hash, prev) VALUES (?, 1, 1, ?, ?)`, idx[:], make([]byte, 32), make([]byte, 32))
		s.db.Exec(`INSERT INTO kt_expire(due, idx, version) VALUES (3, ?, 1)`, idx[:])
	}
	now := time.Unix(1_900_000_000, 0)
	rounds := 0
	for more := true; more; rounds++ {
		var err error
		if more, err = s.KTPrune(ctx, 3, 100, 100, 2, now); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM kt_versions`).Scan(&n)
	if rounds != 3 || n != 0 {
		t.Fatalf("%d rounds, %d versions left", rounds, n)
	}
}

// BenchmarkCommitSync measures one small committed transaction with the
// WAL synced at every commit (FULL) and without (NORMAL).
func BenchmarkCommitSync(b *testing.B) {
	for _, mode := range []string{"NORMAL", "FULL"} {
		b.Run(mode, func(b *testing.B) {
			s, err := Open(filepath.Join(b.TempDir(), "bench.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			ctx := context.Background()
			if _, err := s.db.ExecContext(ctx, `PRAGMA synchronous=`+mode); err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := s.tx(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `INSERT INTO kt_witness_evidence(log, epoch, evidence, found) VALUES ('b.test', ?, x'00', 0)`, i)
					return err
				}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Transactions whose results get signed commit with the log synced, as
// every commit does (synchronous=FULL), and KTSync syncs only when a
// version was admitted since the last sync.
func TestDurableTx(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	mode := func(q querier) int {
		var m int
		if err := q.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if err := s.durableTx(ctx, func(tx *sql.Tx) error {
		if m := mode(tx); m != 2 {
			t.Fatalf("synchronous in a durable transaction %d", m)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.durableTx(ctx, func(tx *sql.Tx) error { return errors.New("no") }); err == nil {
		t.Fatal("error lost")
	}
	if err := s.KTSync(ctx); err != nil || s.kt.synced.Load() != 0 {
		t.Fatalf("sync with nothing admitted: %v %d", err, s.kt.synced.Load())
	}
	s.kt.admitted.Add(2)
	if err := s.KTSync(ctx); err != nil || s.kt.synced.Load() != 2 {
		t.Fatalf("sync after admissions: %v %d", err, s.kt.synced.Load())
	}
}

// A record version is kept for 30 days after a later version replaced it,
// however old it is, and the current version always (section 16.13).
func TestPruneHistorySuperseded(t *testing.T) {
	ctx := context.Background()
	s := openKT(t, false)
	day := 24 * time.Hour
	t0 := time.Unix(1_900_000_000, 0)
	if err := s.CreateAddress(ctx, "anna@a.test", sum([]byte("anna")), []byte("record 1"), dearpost.RandomBytes(16), t0); err != nil {
		t.Fatal(err)
	}
	// Version 1 is current for 40 days, version 2 for 10, version 3 is
	// current.
	if err := s.UpdateRecord(ctx, "anna@a.test", 1, 2, []byte("record 2"), nil, t0.Add(40*day)); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateRecord(ctx, "anna@a.test", 2, 3, []byte("record 3"), nil, t0.Add(50*day)); err != nil {
		t.Fatal(err)
	}
	kept := func() (vs []uint64) {
		rows, err := s.db.QueryContext(ctx, `SELECT version FROM record_history WHERE address = 'anna@a.test' ORDER BY version`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var v uint64
			rows.Scan(&v)
			vs = append(vs, v)
		}
		return
	}
	prune := func(now time.Time) {
		if err := s.PruneHistory(ctx, now.Add(-30*day)); err != nil {
			t.Fatal(err)
		}
	}
	prune(t0.Add(69 * day)) // version 1 superseded 29 days ago
	if got := fmt.Sprint(kept()); got != "[1 2 3]" {
		t.Fatalf("after 69 days %s", got)
	}
	prune(t0.Add(71 * day))
	if got := fmt.Sprint(kept()); got != "[2 3]" {
		t.Fatalf("after 71 days %s", got)
	}
	prune(t0.Add(1000 * day))
	if got := fmt.Sprint(kept()); got != "[3]" {
		t.Fatalf("after 1000 days %s", got)
	}
}

// Migration 0201 fills in when the versions of an existing database were
// superseded.
func TestMigrateRecordSuperseded(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1_900_000_000, 0)
	if err := s.CreateAddress(ctx, "anna@a.test", sum([]byte("anna")), []byte("record 1"), dearpost.RandomBytes(16), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateRecord(ctx, "anna@a.test", 1, 2, []byte("record 2"), nil, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Back to a database from before the migration.
	for _, q := range []string{
		`DROP TRIGGER record_history_supersede`,
		`DROP INDEX record_history_superseded`,
		`ALTER TABLE record_history DROP COLUMN superseded`,
		`DELETE FROM schema_migrations WHERE name IN ('0201_record_history_superseded', '0202_record_history_superseded_trigger')`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := map[uint64]sql.NullInt64{}
	rows, err := s.db.QueryContext(ctx, `SELECT version, superseded FROM record_history`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var v uint64
		var at sql.NullInt64
		rows.Scan(&v, &at)
		got[v] = at
	}
	if got[1].Int64 != t0.Add(time.Hour).Unix() || got[2].Valid {
		t.Fatalf("superseded after the migration %+v", got)
	}
}

// Every writer of record_history marks the version before as superseded:
// the trigger does it, also for a row stored by code that does not know
// the column, like a binary from before migration 0201.
func TestSupersededTrigger(t *testing.T) {
	ctx := context.Background()
	s := openKT(t, false)
	t0 := time.Unix(1_900_000_000, 0)
	if err := s.CreateAddress(ctx, "anna@a.test", sum([]byte("anna")), []byte("record 1"), dearpost.RandomBytes(16), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateRecord(ctx, "anna@a.test", 1, 2, []byte("record 2"), nil, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// As an older binary or another writer stores a version.
	if _, err := s.db.ExecContext(ctx, `INSERT INTO record_history(address, version, record, stored) VALUES ('anna@a.test', 3, x'a0', ?)`, t0.Add(2*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	got := map[uint64]sql.NullInt64{}
	rows, err := s.db.QueryContext(ctx, `SELECT version, superseded FROM record_history`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var v uint64
		var at sql.NullInt64
		rows.Scan(&v, &at)
		got[v] = at
	}
	if got[1].Int64 != t0.Add(time.Hour).Unix() || got[2].Int64 != t0.Add(2*time.Hour).Unix() || got[3].Valid {
		t.Fatalf("superseded %+v", got)
	}
}

// TestKTBinding checks that a database is bound to no VRF key until it is
// bound, that a new binding replaces the old one, and that a generation
// binds the database to its key as it begins.
func TestKTBinding(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, ok, err := s.KTBound(ctx); err != nil || ok {
		t.Fatalf("a new database is bound: %v %v", ok, err)
	}
	for _, b := range []KTBinding{
		{VRFKeySHA256: sum([]byte("k1")), Log: "a.test"},
		{VRFKeySHA256: sum([]byte("k2")), Log: "a.test"},
	} {
		if err := s.KTBind(ctx, b); err != nil {
			t.Fatal(err)
		}
		got, ok, err := s.KTBound(ctx)
		if err != nil || !ok || string(got.VRFKeySHA256) != string(b.VRFKeySHA256) || got.Log != b.Log {
			t.Fatalf("bound to %x %q (%v %v), want %x %q", got.VRFKeySHA256, got.Log, ok, err, b.VRFKeySHA256, b.Log)
		}
	}
	b := KTBinding{VRFKeySHA256: sum([]byte("k3")), Log: "b.test"}
	if err := s.KTBeginGeneration(ctx, 4, b); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.KTBound(ctx)
	if err != nil || !ok || string(got.VRFKeySHA256) != string(b.VRFKeySHA256) || got.Log != "b.test" {
		t.Fatalf("after a new generation: bound to %x %q (%v %v)", got.VRFKeySHA256, got.Log, ok, err)
	}
	if g, err := s.KTGenerationState(ctx); err != nil || g.Seeding == nil || *g.Seeding != 4 {
		t.Fatalf("generation state %+v %v", g, err)
	}
}
