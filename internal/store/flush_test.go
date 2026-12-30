package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// flushGate stands for the disk under the write-ahead log: it can hold a
// flush, fail it, and says how much of the log is on the disk.
type flushGate struct {
	mu      sync.Mutex
	calls   int
	durable int64         // bytes of the log on the disk
	hold    chan struct{} // flushes wait for it
	fail    error
	delay   time.Duration
}

func gateFlush(s *Store) *flushGate {
	g := &flushGate{}
	real := s.wal.sync
	s.wal.sync = func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		g.mu.Lock()
		g.calls++
		hold, fail, delay := g.hold, g.fail, g.delay
		g.mu.Unlock()
		if hold != nil {
			<-hold
		}
		time.Sleep(delay)
		if fail != nil {
			return fail
		}
		if err := real(f); err != nil {
			return err
		}
		g.mu.Lock()
		g.durable = fi.Size()
		g.mu.Unlock()
		return nil
	}
	return g
}

func (g *flushGate) flushes() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

// close holds the flushes from now on; the result lets them go.
func (g *flushGate) close() (open func()) {
	hold := make(chan struct{})
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hold = hold
	return sync.OnceFunc(func() {
		g.mu.Lock()
		g.hold = nil
		g.mu.Unlock()
		close(hold)
	})
}

func (g *flushGate) failWith(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.fail = err
}

func eventually(t testing.TB, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
	}
}

// No answer that promises something leaves before the flush that covers
// it, also when it only repeats what another request did.
func TestAnswersWaitForTheFlush(t *testing.T) {
	sum := bytes.Repeat([]byte{7}, 32)
	letter := func(s *Store) Item { return envelope("alice@a.test", 5000, s.now().Add(time.Hour)) }
	first := letter(&Store{now: newClock().Now})
	for name, c := range map[string]struct {
		before func(t *testing.T, s *Store) // done and flushed
		during func(s *Store) error         // done, not flushed: its own answer waits
		ask    func(s *Store) error
	}{
		"letter": {ask: func(s *Store) error { return s.PutItem(ctx, letter(s), [][]byte{dev1}, Quota{}) }},
		"letter nobody gets": {ask: func(s *Store) error {
			it := letter(s)
			it.Discard = true
			return s.PutItem(ctx, it, [][]byte{dev1}, Quota{})
		}},
		"repeat": {
			during: func(s *Store) error { return s.PutItem(ctx, first, [][]byte{dev1}, Quota{}) },
			ask: func(s *Store) error {
				repeat, err := s.IsRepeat(ctx, first.Sender, sumOf(first.Data))
				if err == nil && !repeat {
					err = errors.New("no repeat")
				}
				return err
			},
		},
		"letter passed on": {ask: func(s *Store) error {
			u, err := s.BeginUpload(ctx, UploadSpec{Sender: "alice@a.test", Size: 10})
			if err != nil {
				return err
			}
			if _, err := u.Write(make([]byte, 10)); err != nil {
				return err
			}
			return u.Finish(ctx, sum, s.now().Add(time.Hour).Unix(), 0)
		}},
		"acknowledgement": {
			before: func(t *testing.T, s *Store) { put(t, s, first, Quota{}) },
			ask:    func(s *Store) error { return s.Ack(ctx, first.Kind, first.ID, dev1) },
		},
		"acknowledgement again": {
			before: func(t *testing.T, s *Store) { put(t, s, first, Quota{}) },
			during: func(s *Store) error { return s.Ack(ctx, first.Kind, first.ID, dev1) },
			ask:    func(s *Store) error { return s.Ack(ctx, first.Kind, first.ID, dev1) },
		},
		"claim": {ask: func(s *Store) error { _, err := s.ClaimPrekey(ctx, dev1, s.now()); return err }},
		"claim that keeps some": {ask: func(s *Store) error {
			_, err := s.ClaimPrekeyKeeping(ctx, dev1, 1, s.now())
			return err
		}},
		"upload of prekeys": {ask: func(s *Store) error {
			_, err := s.UploadPrekeys(ctx, dev1, prekeys(dev1, "one-time", 11, 12, 0), 100)
			return err
		}},
		"stock after a claim": {
			during: func(s *Store) error { _, err := s.ClaimPrekey(ctx, dev1, s.now()); return err },
			ask: func(s *Store) error {
				st, err := s.UploadPrekeys(ctx, dev1, nil, 100)
				if err == nil && st.OneTimeLeft != 9 {
					err = fmt.Errorf("%d prekeys left", st.OneTimeLeft)
				}
				return err
			},
		},
		"replaced stock": {ask: func(s *Store) error {
			_, _, err := s.ReplacePrekeys(ctx, dev1, sum, prekeys(dev1, "one-time", 11, 12, 0), 100)
			return err
		}},
		"replaced stock again": {
			during: func(s *Store) error {
				_, _, err := s.ReplacePrekeys(ctx, dev1, sum, prekeys(dev1, "one-time", 11, 12, 0), 100)
				return err
			},
			ask: func(s *Store) error {
				_, repeat, err := s.RepeatedReplace(ctx, dev1, sum)
				if err == nil && !repeat {
					err = errors.New("no repeat")
				}
				return err
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := openTest(t)
			if err := s.AddPrekeys(ctx, prekeys(dev1, "one-time", 1, 10, 0), 100); err != nil {
				t.Fatal(err)
			}
			if c.before != nil {
				c.before(t, s)
			}
			g := gateFlush(s)
			open := g.close()
			defer open()
			answers := make(chan error, 2)
			n := 1
			if c.during != nil {
				n++
				go func() { answers <- c.during(s) }()
				// Its commit is visible once the flush for it begins.
				eventually(t, "the first flush", func() bool { return g.flushes() > 0 })
			}
			go func() { answers <- c.ask(s) }()
			eventually(t, "the flush", func() bool { return g.flushes() > 0 })
			select {
			case err := <-answers:
				t.Fatalf("answered before the flush: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			open()
			for range n {
				if err := <-answers; err != nil {
					t.Error(err)
				}
			}
			if err := s.wal.settled(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Commits made while the disk is busy share the next flush.
func TestCommitsShareAFlush(t *testing.T) {
	s, _, _ := openTest(t)
	g := gateFlush(s)
	open := g.close()
	defer open()
	const n = 20
	made := s.wal.made.Load()
	done := make(chan error, n)
	for range n {
		go func() {
			done <- s.PutItem(ctx, envelope("alice@a.test", 5000, s.now().Add(time.Hour)), [][]byte{dev1}, Quota{})
		}()
	}
	eventually(t, "the commits", func() bool { return s.wal.made.Load() == made+n })
	open()
	for range n {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if got := g.flushes(); got > 2 {
		t.Fatalf("%d flushes for %d letters", got, n)
	}
}

// A transaction that is not shared begins only once all it could see is
// on the disk, and commits with a flush of its own; a shared one without.
func TestOtherTransactionsRestOnTheDisk(t *testing.T) {
	s, _, _ := openTest(t)
	addKnown(t, s, "anna@a.test", dev2)
	g := gateFlush(s)
	open := g.close()
	defer open()
	letter := make(chan error, 1)
	made := s.wal.made.Load()
	go func() {
		letter <- s.PutItem(ctx, envelope("alice@a.test", 5000, s.now().Add(time.Hour)), [][]byte{dev1}, Quota{})
	}()
	eventually(t, "the commit", func() bool { return s.wal.made.Load() > made })
	began, record := make(chan struct{}), make(chan error, 1)
	go func() {
		record <- s.wtx(ctx, func(w *wtx) error { close(began); return nil })
	}()
	select {
	case <-began:
		t.Fatal("began before the flush")
	case <-time.After(50 * time.Millisecond):
	}
	open()
	if err := errors.Join(<-letter, <-record); err != nil {
		t.Fatal(err)
	}
	mode := func(tx *sql.Tx) (m int) {
		if err := tx.QueryRow(`PRAGMA synchronous`).Scan(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for range 3 {
		for _, c := range []struct {
			tx   func(context.Context, func(*wtx) error) error
			want int
		}{{s.wtx, syncFull}, {s.sharedTx, syncShared}, {s.sharedTx, syncShared}} {
			if err := c.tx(ctx, func(w *wtx) error {
				if m := mode(w.tx); m != c.want {
					t.Errorf("synchronous is %d, not %d", m, c.want)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A connection that database/sql replaces flushes every commit.
	s.db.SetMaxIdleConns(0)
	s.db.SetMaxIdleConns(1)
	if err := s.wtx(ctx, func(w *wtx) error {
		if m := mode(w.tx); m != syncFull {
			t.Errorf("a new connection runs with synchronous=%d", m)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Records, devices and the key log never go into a shared commit.
func TestSharedTransactionsWriteTheirTablesOnly(t *testing.T) {
	s, _, _ := openTest(t)
	addKnown(t, s, "anna@a.test", dev2)
	for _, q := range []string{
		`UPDATE addresses SET version = 9`,
		`DELETE FROM devices`,
		`DELETE FROM record_history`,
		`INSERT INTO kt_witness_evidence(log, epoch, evidence, found) VALUES ('b.test', 1, x'00', 0)`,
	} {
		err := s.sharedTx(ctx, func(w *wtx) error {
			res, err := w.tx.Exec(q)
			if err != nil {
				t.Fatal(err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				t.Fatalf("%s changed nothing", q)
			}
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "a shared transaction wrote") {
			t.Errorf("%s: %v", q, err)
		}
	}
	if r, err := s.Address(ctx, "anna@a.test"); err != nil || r.Version != 1 {
		t.Fatalf("version %d, %v", r.Version, err)
	}
}

// After a failed flush the store takes no more writes, promises nothing
// that is not on the disk, and starts again with all it promised.
func TestFailedFlushStopsWrites(t *testing.T) {
	dir, clk := t.TempDir(), newClock()
	s := openAt(t, dir, testArea, clk)
	kept := envelope("alice@a.test", 5000, clk.Now().Add(time.Hour))
	put(t, s, kept, Quota{})
	g := gateFlush(s)
	g.failWith(errors.New("disk gone"))
	lost := envelope("alice@a.test", 5000, clk.Now().Add(time.Hour))
	if err := s.PutItem(ctx, lost, [][]byte{dev1}, Quota{}); !errors.Is(err, ErrAreaBroken) {
		t.Fatalf("a letter that is not on the disk: %v", err)
	}
	g.failWith(nil) // the next flush says it worked
	if repeat, err := s.IsRepeat(ctx, lost.Sender, sumOf(lost.Data)); repeat || !errors.Is(err, ErrAreaBroken) {
		t.Fatalf("a repeat of it: %v, %v", repeat, err)
	}
	for name, err := range map[string]error{
		"health":   s.Healthy(),
		"letter":   s.PutItem(ctx, envelope("alice@a.test", 5000, clk.Now().Add(time.Hour)), [][]byte{dev1}, Quota{}),
		"ack":      s.Ack(ctx, kept.Kind, kept.ID, dev1),
		"record":   s.CreateAddress(ctx, "anna@a.test", []byte("name"), []byte("record"), dev2, clk.Now()),
		"vacuum":   s.Vacuum(ctx),
		"log":      s.truncateWAL(ctx, true),
		"at close": s.Close(),
	} {
		if !errors.Is(err, ErrAreaBroken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	if err := s.Healthy(); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, it := range pending(t, s, dev1) {
		found = found || bytes.Equal(it.ID, kept.ID) && bytes.Equal(it.Data, kept.Data)
	}
	if !found {
		t.Fatal("a letter that was accepted is gone")
	}
	put(t, s, envelope("alice@a.test", 5000, clk.Now().Add(time.Hour)), Quota{})
}

// The blocks of a letter that left stay as they are until the commit that
// freed them is on the disk.
func TestFreedBlocksWaitForTheFlush(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 5000, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{})
	free := func() (n int64) {
		t.Helper()
		if err := s.rdb.QueryRow(`SELECT SUM(len) FROM cache_free`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := free()
	g := gateFlush(s)
	open := g.close()
	defer open()
	acked := make(chan error, 1)
	go func() { acked <- s.Ack(ctx, it.Kind, it.ID, dev1) }()
	eventually(t, "the flush", func() bool { return g.flushes() > 0 })
	s.releaseLater()
	if err := func() error {
		_, err := s.write(ctx, true, func(w *wtx) error { return w.releaseLimbo() })
		return err
	}(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := free(); got != before {
		t.Fatalf("%d bytes are free before the flush", got-before)
	}
	open()
	if err := <-acked; err != nil {
		t.Fatal(err)
	}
	eventually(t, "the blocks are free", func() bool { return free() == before+ChargeOf(5000) })
}

// A new log file is flushed as well, not the one that was open.
func TestFlushFollowsTheLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	w := newWALSync(path, true)
	defer w.close()
	var got []string
	w.sync = func(f *os.File) error {
		b, err := io.ReadAll(io.NewSectionReader(f, 0, 100))
		got = append(got, string(b))
		return err
	}
	for _, content := range []string{"one", "two"} {
		os.Remove(w.path)
		if err := os.WriteFile(w.path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			w.made.Add(1)
			if err := w.settled(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if fmt.Sprint(got) != "[one one two two]" {
		t.Fatalf("flushed %q", got)
	}
	os.Remove(w.path)
	w.made.Add(1)
	if err := w.settled(); !errors.Is(err, ErrAreaBroken) {
		t.Fatalf("without a log: %v", err)
	}
}

// A power cut takes what was not flushed: every page of the log after the
// last flush may be lost. Whatever was answered before is there after it,
// and nothing that came back is damaged.
func TestPowerCutKeepsWhatWasAnswered(t *testing.T) {
	s, clk, dir := openTest(t)
	addKnown(t, s, "bob@b.test", dev1)
	const stock = 3000
	if err := s.AddPrekeys(ctx, prekeys(dev1, "one-time", 1, stock, 0), stock); err != nil {
		t.Fatal(err)
	}
	// The log grows, so its size at a flush says what the flush covers.
	if _, err := s.db.Exec(`PRAGMA wal_autocheckpoint = 0`); err != nil {
		t.Fatal(err)
	}
	g := gateFlush(s)
	g.delay = 3 * time.Millisecond
	if err := s.sharedTx(ctx, func(*wtx) error { return nil }); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	sent := map[string]Item{} // every letter, by id
	accepted, leaving, left := map[string]bool{}, map[string]bool{}, map[string]bool{}
	claimed := map[string]int{}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	work := func(f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := f(); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	toAck := make(chan Item, 10000)
	for i := range 4 {
		sender := fmt.Sprintf("alice%d@a.test", i)
		n := 0
		work(func() error {
			it := envelope(sender, 3000, clk.Now().Add(time.Hour))
			mu.Lock()
			sent[string(it.ID)] = it
			mu.Unlock()
			if err := s.PutItem(ctx, it, [][]byte{dev1}, Quota{}); err != nil {
				return err
			}
			mu.Lock()
			accepted[string(it.ID)] = true
			mu.Unlock()
			if n++; n%4 != 0 { // one in four stays
				toAck <- it
			}
			return nil
		})
	}
	for range 2 {
		work(func() error {
			var it Item
			select {
			case it = <-toAck:
			case <-stop:
				return nil
			}
			mu.Lock()
			leaving[string(it.ID)] = true
			mu.Unlock()
			if err := s.Ack(ctx, it.Kind, it.ID, dev1); err != nil {
				return err
			}
			mu.Lock()
			left[string(it.ID)] = true
			mu.Unlock()
			return nil
		})
	}
	work(func() error {
		key, err := s.ClaimPrekey(ctx, dev1, clk.Now())
		if errors.Is(err, ErrNotFound) {
			time.Sleep(time.Millisecond)
			return nil
		}
		if err != nil {
			return err
		}
		mu.Lock()
		claimed[string(key)]++
		mu.Unlock()
		return nil
	})

	tails := 0
	for cut := range 4 {
		eventually(t, "more answers", func() bool {
			mu.Lock()
			defer mu.Unlock()
			n := 20 * (cut + 1)
			return len(accepted) >= n && len(left) >= n && len(claimed) >= n
		})
		to := t.TempDir()
		// No commit runs while the files are copied. An answer given
		// meanwhile rests on a flush that is counted below.
		s.wmu.Lock()
		mu.Lock()
		want, going, gone := clone(accepted), clone(leaving), clone(left)
		keys := make([]string, 0, len(claimed))
		for k := range claimed {
			keys = append(keys, k)
		}
		mu.Unlock()
		g.mu.Lock()
		durable := g.durable
		g.mu.Unlock()
		tails += copyCut(t, dir, to, durable)
		s.wmu.Unlock()

		c := openAt(t, to, testArea, clk)
		there := map[string]bool{}
		items, err := c.PendingFor(ctx, dev1, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			mu.Lock()
			orig, ok := sent[string(it.ID)]
			mu.Unlock()
			if !ok || !bytes.Equal(orig.Data, it.Data) {
				t.Fatalf("cut %d: a letter came back changed", cut)
			}
			there[string(it.ID)] = true
		}
		var waiting int
		if err := c.rdb.QueryRow(`SELECT COUNT(*) FROM item_pending WHERE device_id = ?`, dev1).Scan(&waiting); err != nil || waiting != len(there) {
			t.Fatalf("cut %d: %d letters wait, %d can be read, %v", cut, waiting, len(there), err)
		}
		for id := range want {
			if !there[id] && !going[id] {
				t.Errorf("cut %d: an accepted letter is lost", cut)
			}
			if repeat, err := c.IsRepeat(ctx, sent0(&mu, sent, id).Sender, sumOf(sent0(&mu, sent, id).Data)); err != nil || !repeat {
				t.Errorf("cut %d: an accepted letter is not remembered: %v", cut, err)
			}
		}
		for id := range gone {
			if there[id] {
				t.Errorf("cut %d: an acknowledged letter is back", cut)
			}
		}
		for _, k := range keys {
			var n int
			if err := c.rdb.QueryRow(`SELECT COUNT(*) FROM prekeys WHERE data = ?`, []byte(k)).Scan(&n); err != nil || n != 0 {
				t.Errorf("cut %d: prekey %s would be handed out again (%v)", cut, k, err)
			}
		}
		checkInvariants(t, c)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	for k, n := range claimed {
		if n != 1 {
			t.Errorf("prekey %s handed out %d times", k, n)
		}
	}
	if tails == 0 {
		t.Error("no cut lost anything: the test shows nothing")
	}
}

func clone(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sent0(mu *sync.Mutex, sent map[string]Item, id string) Item {
	mu.Lock()
	defer mu.Unlock()
	return sent[id]
}

// copyCut copies the files of a store as a power cut leaves them: of the
// log, all up to durable, and any of the pages written later. It returns
// how many of those are lost.
func copyCut(t testing.TB, from, to string, durable int64) (lost int) {
	t.Helper()
	for _, name := range []string{"postoffice.db", "cache.area", HashKeyFile} {
		in, err := os.Open(filepath.Join(from, name))
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(filepath.Join(to, name), os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(out, in); err != nil {
			t.Fatal(err)
		}
		in.Close()
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
	}
	log, err := os.ReadFile(filepath.Join(from, "postoffice.db-wal"))
	if err != nil {
		t.Fatal(err)
	}
	const page = 4096
	first := roundUp(durable, page)
	dice := make([]byte, 1)
	for off := first; off < int64(len(log)); off += page {
		if rand.Read(dice); dice[0]%2 == 0 {
			clear(log[off:min(off+page, int64(len(log)))])
			lost++
		}
	}
	if err := os.WriteFile(filepath.Join(to, "postoffice.db-wal"), log, 0o600); err != nil {
		t.Fatal(err)
	}
	return lost
}

const killedDir = "DEARPOST_TEST_KILLED"

// A process killed at any moment has kept every letter it accepted, and
// the next one flushes them before it relies on them.
func TestKilledProcessKeepsLetters(t *testing.T) {
	if dir := os.Getenv(killedDir); dir != "" {
		s, err := Open(filepath.Join(dir, "postoffice.db"), Options{AreaBytes: testArea, NoFullFsync: true})
		if err != nil {
			t.Fatal(err)
		}
		var out sync.Mutex
		for i := range 4 {
			go func() {
				for {
					it := envelope(fmt.Sprintf("alice%d@a.test", i), 3000, time.Now().Add(time.Hour))
					if err := s.PutItem(ctx, it, [][]byte{dev1}, Quota{}); err != nil {
						return
					}
					out.Lock()
					fmt.Printf("accepted %x\n", it.ID)
					out.Unlock()
				}
			}()
		}
		select {}
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestKilledProcessKeepsLetters$")
	cmd.Env = append(os.Environ(), killedDir+"="+dir)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for lines := bufio.NewScanner(out); lines.Scan(); {
		id, ok := strings.CutPrefix(lines.Text(), "accepted ")
		if !ok || len(id) != 32 {
			continue // cut off by the kill
		}
		if ids[id] = true; len(ids) == 100 {
			cmd.Process.Kill()
		}
	}
	cmd.Wait()
	if len(ids) < 100 {
		t.Fatalf("only %d letters", len(ids))
	}
	s, err := Open(filepath.Join(dir, "postoffice.db"), Options{AreaBytes: testArea, NoFullFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.wal.f == nil || !s.wal.covers(1) {
		t.Fatal("the log was not flushed at the start")
	}
	items, err := s.PendingFor(ctx, dev1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		delete(ids, hex.EncodeToString(it.ID))
	}
	if len(ids) != 0 {
		t.Fatalf("%d accepted letters are gone", len(ids))
	}
}
