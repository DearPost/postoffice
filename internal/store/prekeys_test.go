package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func openPrekeyTest(t *testing.T) *Store {
	t.Helper()
	s, _, _ := openTest(t)
	return s
}

// prekeys makes store rows for ids from..to; the data is the id, so a
// claim tells which prekey came out.
func prekeys(dev []byte, kind string, from, to uint64, expires int64) []Prekey {
	var out []Prekey
	for id := from; id <= to; id++ {
		out = append(out, Prekey{DeviceID: dev, PrekeyID: id, Kind: kind, Expires: expires, Data: []byte(fmt.Sprint(id))})
	}
	return out
}

func claimed(t *testing.T, s *Store, dev []byte, now time.Time) uint64 {
	t.Helper()
	data, err := s.ClaimPrekey(context.Background(), dev, now)
	if err != nil {
		t.Fatal(err)
	}
	var id uint64
	fmt.Sscan(string(data), &id)
	return id
}

func newDevice(t *testing.T, s *Store, address string) []byte {
	t.Helper()
	dev := []byte(address + "-device-id")[:16]
	if err := s.CreateAddress(context.Background(), address, []byte(address), []byte("record"), dev, time.Now()); err != nil {
		t.Fatal(err)
	}
	return dev
}

func TestPrekeyStore(t *testing.T) {
	s := openPrekeyTest(t)
	ctx := context.Background()
	now := time.Now()
	dev := newDevice(t, s, "bob@b.test")
	exp := now.Add(7 * 24 * time.Hour).Unix()

	if st, err := s.PrekeyStatus(ctx, dev); err != nil || st != (PrekeyStatus{}) {
		t.Fatalf("empty status %+v, %v", st, err)
	}
	if err := s.AddPrekeys(ctx, append(prekeys(dev, "one-time", 1, 10, 0), prekeys(dev, "last-resort", 11, 11, exp)...), 200); err != nil {
		t.Fatal(err)
	}
	for want := uint64(1); want <= 3; want++ {
		if got := claimed(t, s, dev, now); got != want {
			t.Fatalf("claimed %d, want %d", got, want)
		}
	}
	st, err := s.UploadPrekeys(ctx, dev, prekeys(dev, "one-time", 12, 13, 0), 200)
	if err != nil || st != (PrekeyStatus{OneTimeLeft: 9, NextID: 14}) {
		t.Fatalf("upload %+v, %v", st, err)
	}
	// Refused whole: an id below the watermark (also a claimed one), or a
	// stock over the limit.
	for _, keys := range [][]Prekey{prekeys(dev, "one-time", 13, 14, 0), prekeys(dev, "one-time", 2, 2, 0)} {
		if _, err := s.UploadPrekeys(ctx, dev, keys, 200); !errors.Is(err, ErrPrekeyIDLow) {
			t.Fatalf("low ids: %v", err)
		}
	}
	if _, err := s.UploadPrekeys(ctx, dev, prekeys(dev, "one-time", 14, 15, 0), 10); !errors.Is(err, ErrPrekeyStockFull) {
		t.Fatalf("over the limit: %v", err)
	}
	if err := s.AddPrekeys(ctx, prekeys(dev, "one-time", 14, 15, 0), 10); !errors.Is(err, ErrPrekeyStockFull) {
		t.Fatalf("over the limit: %v", err)
	}
	if st, _ := s.PrekeyStatus(ctx, dev); st != (PrekeyStatus{OneTimeLeft: 9, NextID: 14}) {
		t.Fatalf("a refused upload changed the stock: %+v", st)
	}

	// Replace: everything older goes, the watermark rises, the hash is kept.
	h1 := []byte("hash of the first replace")
	keys := append(prekeys(dev, "one-time", 20, 22, 0), prekeys(dev, "last-resort", 23, 23, exp+60)...)
	st, repeat, err := s.ReplacePrekeys(ctx, dev, h1, keys, 200)
	if err != nil || repeat || st != (PrekeyStatus{OneTimeLeft: 3, NextID: 24}) {
		t.Fatalf("replace %+v %v %v", st, repeat, err)
	}
	if got := claimed(t, s, dev, now); got != 20 {
		t.Fatalf("after the replace claimed %d", got)
	}
	st, repeat, err = s.ReplacePrekeys(ctx, dev, h1, keys, 200)
	if err != nil || !repeat || st != (PrekeyStatus{OneTimeLeft: 2, NextID: 24}) {
		t.Fatalf("repeat %+v %v %v", st, repeat, err)
	}
	if st, repeat, err := s.RepeatedReplace(ctx, dev, h1); err != nil || !repeat || st.OneTimeLeft != 2 {
		t.Fatalf("repeated %+v %v %v", st, repeat, err)
	}
	if _, repeat, _ := s.RepeatedReplace(ctx, dev, []byte("other")); repeat {
		t.Fatal("another hash is a repeat")
	}
	if _, _, err := s.ReplacePrekeys(ctx, dev, []byte("h2"), prekeys(dev, "one-time", 23, 25, 0), 200); !errors.Is(err, ErrPrekeyIDLow) {
		t.Fatalf("replace below the watermark: %v", err)
	}
	if got := claimed(t, s, dev, now); got != 21 {
		t.Fatalf("a refused replace changed the stock: claimed %d", got)
	}
	// Last-resort: the newest two stay, the newest unexpired goes out.
	claimed(t, s, dev, now)
	if got := claimed(t, s, dev, now); got != 23 {
		t.Fatalf("last-resort %d, want 23", got)
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM prekeys WHERE device_id = ? AND kind = 'last-resort'`, dev).Scan(&n)
	if n != 2 {
		t.Fatalf("%d last-resort prekeys kept", n)
	}

	// The state goes with the device.
	if err := s.UpdateRecord(ctx, "bob@b.test", 1, 2, []byte("record 2"), [][]byte{[]byte("another-device-1")}, now); err != nil {
		t.Fatal(err)
	}
	var rows int
	s.db.QueryRow(`SELECT COUNT(*) FROM prekey_state WHERE device_id = ?`, dev).Scan(&rows)
	if rows != 0 {
		t.Fatal("prekey state kept for a removed device")
	}
}

// TestPrekeyMigration: a database from before 0700 gets each device's
// watermark from the highest id it holds.
func TestPrekeyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "office.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		schemaInitial,
		`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied INTEGER NOT NULL)`,
		`INSERT INTO schema_migrations VALUES ('0001_initial', 0)`,
		`INSERT INTO devices VALUES (x'01', 'a@b.test'), (x'02', 'c@b.test')`,
		`INSERT INTO prekeys VALUES (x'01', 7, 'one-time', 0, x''), (x'01', 9, 'last-resort', 99, x''), (x'01', 8, 'one-time', 0, x'')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if st, _ := s.PrekeyStatus(ctx, []byte{1}); st != (PrekeyStatus{OneTimeLeft: 2, NextID: 10}) {
		t.Fatalf("migrated status %+v", st)
	}
	if st, _ := s.PrekeyStatus(ctx, []byte{2}); st != (PrekeyStatus{}) {
		t.Fatalf("device without prekeys %+v", st)
	}
	if _, err := s.UploadPrekeys(ctx, []byte{1}, prekeys([]byte{1}, "one-time", 9, 9, 0), 200); !errors.Is(err, ErrPrekeyIDLow) {
		t.Fatalf("migrated watermark not enforced: %v", err)
	}
}

// TestPrekeyReplaceRace: claims racing a replace get a prekey of the old
// stock or of the new one, each at most once; old ones come out lowest
// first and only before the replace commits, new ones lowest first.
func TestPrekeyReplaceRace(t *testing.T) {
	s := openPrekeyTest(t)
	ctx := context.Background()
	now := time.Now()
	exp := now.Add(7 * 24 * time.Hour).Unix()
	dev := newDevice(t, s, "bob@b.test")
	for round := 0; round < 20; round++ {
		base := uint64(round) * 1000
		old := prekeys(dev, "one-time", base+1, base+40, 0)
		if round == 0 {
			if err := s.AddPrekeys(ctx, append(old, prekeys(dev, "last-resort", base+41, base+41, exp)...), 200); err != nil {
				t.Fatal(err)
			}
		} else if _, _, err := s.ReplacePrekeys(ctx, dev, []byte(fmt.Sprint("setup", round)), append(old, prekeys(dev, "last-resort", base+41, base+41, exp)...), 200); err != nil {
			t.Fatal(err)
		}
		fresh := append(prekeys(dev, "one-time", base+100, base+139, 0), prekeys(dev, "last-resort", base+140, base+140, exp)...)

		var mu sync.Mutex
		var got []uint64
		var afterDone []uint64 // claims that started after the replace returned
		done := make(chan struct{})
		var claims atomic.Int32
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 4; i++ { // 32 claims: the old stock never runs out
					started := false
					select {
					case <-done:
						started = true
					default:
					}
					data, err := s.ClaimPrekey(ctx, dev, now)
					if err != nil {
						t.Error(err)
						return
					}
					var id uint64
					fmt.Sscan(string(data), &id)
					claims.Add(1)
					mu.Lock()
					got = append(got, id)
					if started {
						afterDone = append(afterDone, id)
					}
					mu.Unlock()
				}
			}()
		}
		// Replace after a different number of claims each round, while
		// the others keep claiming.
		for claims.Load() < int32(round%16) {
			runtime.Gosched()
		}
		st, _, err := s.ReplacePrekeys(ctx, dev, []byte(fmt.Sprint("race", round)), fresh, 200)
		close(done)
		if err != nil {
			t.Fatal(err)
		}
		wg.Wait()

		var oldGot, newGot []uint64
		seen := map[uint64]bool{}
		for _, id := range got {
			if seen[id] {
				t.Fatalf("round %d: prekey %d handed out twice", round, id)
			}
			seen[id] = true
			switch {
			case id > base && id <= base+40:
				oldGot = append(oldGot, id)
			case id >= base+100 && id <= base+139:
				newGot = append(newGot, id)
			default:
				t.Fatalf("round %d: handed out %d, neither old nor new one-time", round, id)
			}
		}
		for _, id := range afterDone {
			if id <= base+40 {
				t.Fatalf("round %d: old prekey %d handed out after the replace returned", round, id)
			}
		}
		t.Logf("round %d: %d old, %d new claimed", round, len(oldGot), len(newGot))
		// Each stock went out lowest first: the claimed ids are its lowest.
		slices.Sort(oldGot)
		slices.Sort(newGot)
		if len(oldGot) > 0 && (oldGot[0] != base+1 || oldGot[len(oldGot)-1] != base+uint64(len(oldGot))) {
			t.Fatalf("round %d: old ones not lowest first: %v", round, oldGot)
		}
		if len(newGot) > 0 && (newGot[0] != base+100 || newGot[len(newGot)-1] != base+99+uint64(len(newGot))) {
			t.Fatalf("round %d: new ones not lowest first: %v", round, newGot)
		}
		// The status of the replace is read in its transaction: the whole
		// new stock. What is left now is that less the new ones claimed.
		if st != (PrekeyStatus{OneTimeLeft: 40, NextID: base + 141}) {
			t.Fatalf("round %d: status %+v", round, st)
		}
		if now, _ := s.PrekeyStatus(ctx, dev); now.OneTimeLeft != 40-len(newGot) {
			t.Fatalf("round %d: %d left, %d new claimed", round, now.OneTimeLeft, len(newGot))
		}
	}
}

// TestRestoredOfficeForgetsOneTimePrekeys: a database copied back from a
// backup still holds the one-time prekeys handed out after the copy was
// made; deleting all one-time prekeys before serving keeps them from going
// out twice.
func TestRestoredOfficeForgetsOneTimePrekeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "office.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now()
	dev := newDevice(t, s, "bob@b.test")
	keys := append(prekeys(dev, "one-time", 1, 10, 0), prekeys(dev, "last-resort", 11, 11, now.Add(time.Hour).Unix())...)
	if _, err := s.UploadPrekeys(ctx, dev, keys, 200); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	copyFile(t, path, filepath.Join(dir, "backup.db"))
	for want := uint64(1); want <= 3; want++ {
		if got := claimed(t, s, dev, now); got != want {
			t.Fatalf("claimed %d, want %d", got, want)
		}
	}
	s.Close()
	for _, f := range []string{path + "-wal", path + "-shm"} {
		os.Remove(f)
	}
	copyFile(t, filepath.Join(dir, "backup.db"), path)

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := claimed(t, s, dev, now); got != 1 {
		t.Fatalf("the restored copy should still hold prekey 1, got %d", got)
	}
	if n, err := s.DeleteOneTimePrekeys(ctx); err != nil || n != 9 {
		t.Fatalf("deleted %d, %v", n, err)
	}
	if got := claimed(t, s, dev, now); got != 11 {
		t.Fatalf("after the wipe claimed %d, want the last-resort prekey 11", got)
	}
	if st, _ := s.PrekeyStatus(ctx, dev); st.OneTimeLeft != 0 {
		t.Fatalf("status %+v", st)
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
