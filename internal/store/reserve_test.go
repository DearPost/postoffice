package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// holdWriter keeps the database writer busy: the store's own writer lock,
// and the database's write lock from another connection, as a long
// transaction of a recipient's device would. It returns a function that
// lets go.
func holdWriter(t *testing.T, s *Store, dir string) func() {
	t.Helper()
	s.wmu.Lock()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "postoffice.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	return func() {
		conn.ExecContext(ctx, `ROLLBACK`)
		conn.Close()
		db.Close()
		s.wmu.Unlock()
	}
}

// What a request does before its body is read never waits for the
// database writer: reserving an upload, resuming one, asking about a
// retry, pinning a key of another post office, asking about an upload or
// a name. With the writer held for seconds, each takes moments.
func TestPreBodyWorkSkipsWriter(t *testing.T) {
	s, clk, dir := openTest(t)
	exp := clk.Now().Add(time.Hour)
	ru, err := s.BeginUpload(ctx, UploadSpec{Sender: "a@a.test", Size: 100_000, Resumable: true, ID: []byte("upload-one"), Expires: exp})
	if err != nil {
		t.Fatal(err)
	}
	ru.Close()
	release := holdWriter(t, s, dir)
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			u, err := s.BeginUpload(ctx, UploadSpec{Sender: "a@a.test", Size: 300_000, Quota: Quota{SenderShare: 1 << 20}})
			if err != nil {
				return fmt.Errorf("begin: %w", err)
			}
			if _, err := u.Write(randBytes(300_000)); err != nil {
				return err
			}
			r, err := s.ResumeUpload(ctx, []byte("upload-one"), "a@a.test")
			if err != nil {
				return fmt.Errorf("resume: %w", err)
			}
			if err := r.Reserve(ctx, ChunkSize, Quota{SenderShare: 1 << 20}); err != nil {
				return fmt.Errorf("reserve a part: %w", err)
			}
			if _, err := r.Write(randBytes(ChunkSize)); err != nil {
				return err
			}
			if _, err := s.IsRepeat(ctx, "a@a.test", sumOf([]byte("x"))); err != nil {
				return fmt.Errorf("repeat: %w", err)
			}
			if ok, err := s.PinDomainKey(ctx, "far.test", []byte("key"), clk.Now()); err != nil || !ok {
				return fmt.Errorf("pin: %v %v", ok, err)
			}
			if ok, err := s.PinDomainKey(ctx, "far.test", []byte("other"), clk.Now()); err != nil || ok {
				return fmt.Errorf("a second key pinned: %v %v", ok, err)
			}
			if _, err := s.UploadInfo(ctx, []byte("upload-one"), "a@a.test"); err != nil {
				return fmt.Errorf("info: %w", err)
			}
			if _, err := s.NameIssued(ctx, randBytes(32)); err != nil {
				return fmt.Errorf("name: %w", err)
			}
			u.Discard(ctx) // in memory only: no writer
			go r.Close()
			return nil
		}()
	}()
	select {
	case err := <-done:
		release()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		release()
		t.Fatal("work before the body waited for the writer")
	}
	// The pin reaches the database in the background.
	waitFor(t, "pin written", func() bool {
		var n int
		s.rdb.QueryRow(`SELECT COUNT(*) FROM domain_keys WHERE domain = 'far.test'`).Scan(&n)
		return n == 1
	})
	checkInvariants(t, s)
}

// Reservations in memory count in the shares and the cache-wide limits at
// once, exactly once while they are persisted, and not at all after they
// are discarded.
func TestReservationsInMemoryCount(t *testing.T) {
	s, clk, _ := openTest(t)
	c := ChargeOf(10_000)
	q := Quota{SenderShare: 3 * c, Total: 1 << 30}
	exp := clk.Now().Add(time.Hour)
	var ups []*Upload
	for range 3 {
		u, err := s.BeginUpload(ctx, UploadSpec{Sender: "a@a.test", Size: 10_000, Quota: q})
		if err != nil {
			t.Fatal(err)
		}
		ups = append(ups, u)
	}
	var full *FullError
	if _, err := s.BeginUpload(ctx, UploadSpec{Sender: "a@a.test", Size: 10_000, Quota: q}); !errors.As(err, &full) || full.Scope != ScopeSender {
		t.Fatalf("a fourth upload past the share: %v", err)
	}
	if used(t, s) != 3*c {
		t.Fatalf("used %d, want %d", used(t, s), 3*c)
	}
	for i, u := range ups[:2] {
		data := randBytes(10_000)
		u.Write(data)
		if err := u.Commit(ctx, Commit{Kind: KindEnvelope, ID: randBytes(16), Address: "bob@b.test", Expires: exp.Unix(), Devices: [][]byte{dev1}, Sum: sumOf(data)}); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
		if _, err := s.BeginUpload(ctx, UploadSpec{Sender: "a@a.test", Size: 10_000, Quota: q}); !errors.As(err, &full) {
			t.Fatalf("after commit %d the share has room: %v", i, err)
		}
	}
	ups[2].Discard(ctx)
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: "a@a.test", Size: 10_000, Quota: q})
	if err != nil {
		t.Fatalf("after a discard: %v", err)
	}
	u.Discard(ctx)
	if used(t, s) != 2*c {
		t.Fatalf("used %d, want %d", used(t, s), 2*c)
	}
	checkInvariants(t, s)
}

// A snapshot counts a reservation once whether or not it holds the
// commit that persisted it.
func TestReservationCountedOnceAcrossCommit(t *testing.T) {
	r := &reservations{}
	r.init()
	a := &memRes{ref: 1, charge: 4096, keys: []string{"*", "s:a"}}
	b := &memRes{ref: 2, charge: 8192, keys: []string{"*"}}
	r.take(a)
	r.take(b)
	a.seq = 7
	r.persisting = append(r.persisting, a)
	for _, c := range []struct {
		key  string
		seq  int64
		want int64
	}{
		{"*", 6, 4096 + 8192}, // the snapshot is from before the commit
		{"*", 7, 8192},        // it holds the commit
		{"s:a", 6, 4096},
		{"s:a", 8, 0},
	} {
		if got := r.adjust(c.key, c.seq); got != c.want {
			t.Errorf("%s at %d: %d, want %d", c.key, c.seq, got, c.want)
		}
	}
}

// Uploads begun, written, committed and discarded at once from many
// goroutines, with acknowledgements freeing blocks and the expiry
// running, never share a block and leave the free index and the counters
// exact.
func TestReservationsConcurrent(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	var wg sync.WaitGroup
	acks := make(chan []byte, 1024)
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rnd := rand.New(rand.NewPCG(uint64(g), 1))
			for i := range 60 {
				size := 1 + rnd.IntN(300_000)
				u, err := s.BeginUpload(ctx, UploadSpec{Sender: fmt.Sprintf("s%d@a.test", g), Size: int64(size), Quota: Quota{}})
				if errors.Is(err, ErrCacheFull) {
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				data := randBytes(size)
				if _, err := u.Write(data); err != nil {
					t.Error(err)
					return
				}
				if i%3 == 0 {
					u.Discard(ctx)
					continue
				}
				id := randBytes(16)
				if err := u.Commit(ctx, Commit{Kind: KindEnvelope, ID: id, Address: "bob@b.test", Expires: exp.Unix(), Devices: [][]byte{dev1}, Sum: sumOf(data)}); err != nil {
					t.Error(err)
					return
				}
				acks <- id
			}
		}()
	}
	stop := make(chan struct{})
	var bg sync.WaitGroup
	bg.Add(1)
	go func() {
		defer bg.Done()
		var batch []AckRef
		for {
			select {
			case id := <-acks:
				batch = append(batch, AckRef{Kind: KindEnvelope, ID: id, Device: dev1})
				if len(batch) >= 5 {
					if err := s.AckMany(ctx, batch); err != nil {
						t.Error(err)
					}
					batch = nil
				}
			case <-stop:
				s.AckMany(ctx, batch)
				return
			}
		}
	}()
	wg.Wait()
	close(stop)
	bg.Wait()
	for len(acks) > 0 {
		s.Ack(ctx, KindEnvelope, <-acks, dev1)
	}
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "freed blocks released", func() bool {
		st, _ := s.Stats(ctx)
		return st.LimboBytes == 0
	})
	checkInvariants(t, s)
	if n := used(t, s); n != 0 {
		t.Fatalf("%d bytes used after every item was acknowledged", n)
	}
	if taken, writing := s.memStats(); taken != 0 || writing != 0 {
		t.Fatalf("%d bytes and %d uploads left in memory", taken, writing)
	}
}

// AckMany acknowledges items of several devices in one transaction, as
// Ack does each: an item leaves once no device waits for it.
func TestAckMany(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	a := envelope("a@a.test", 1000, exp)
	b := envelope("a@a.test", 2000, exp)
	put(t, s, a, Quota{}, dev1, dev2)
	put(t, s, b, Quota{}, dev1)
	err := s.AckMany(ctx, []AckRef{
		{Kind: a.Kind, ID: a.ID, Device: dev1},
		{Kind: b.Kind, ID: b.ID, Device: dev1},
		{Kind: a.Kind, ID: randBytes(16), Device: dev2}, // unknown: a no-op
		{Kind: b.Kind, ID: b.ID, Device: dev2},          // not handed to dev2: a no-op
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(pending(t, s, dev1)); n != 0 {
		t.Fatalf("%d items still wait for dev1", n)
	}
	if got := pending(t, s, dev2); len(got) != 1 {
		t.Fatalf("%d items wait for dev2, want a", len(got))
	}
	if err := s.AckMany(ctx, []AckRef{{Kind: a.Kind, ID: a.ID, Device: dev2}}); err != nil {
		t.Fatal(err)
	}
	if n := used(t, s); n != 0 {
		t.Fatalf("%d bytes used after both acknowledged", n)
	}
	checkInvariants(t, s)
}

// The writer times of the last hour give their quantiles to within a
// bucket; older ones drop out.
func TestWriterLatency(t *testing.T) {
	var l latency
	now := time.Unix(1_800_000_000, 0)
	for i := range 999 {
		l.observe(now.Add(time.Duration(i)*time.Second), 2*time.Millisecond)
	}
	l.observe(now, 300*time.Millisecond)
	at := now.Add(30 * time.Minute)
	p50, n := l.quantile(at, 0.5)
	p999, _ := l.quantile(at, 0.999)
	if n != 1000 || p50 < 2*time.Millisecond || p50 > 2*time.Millisecond*110/100 {
		t.Fatalf("p50 %v of %d", p50, n)
	}
	if p999 < 2*time.Millisecond || p999 > 2200*time.Microsecond {
		t.Fatalf("p99.9 %v", p999)
	}
	if max, _ := l.quantile(at, 1); max < 300*time.Millisecond || max > 330*time.Millisecond {
		t.Fatalf("max %v", max)
	}
	if _, n := l.quantile(now.Add(2*time.Hour), 0.5); n != 0 {
		t.Fatalf("%d times counted two hours later", n)
	}
	_ = context.Background
}

// Keys of other post offices pinned while the writer is busy wait in
// memory, a bounded number of them: past it a new post office is asked
// to come back, and once the writer is free they are written.
func TestPinsWaitBounded(t *testing.T) {
	s, clk, dir := openTest(t)
	release := holdWriter(t, s, dir)
	for i := range maxPendingPins {
		if ok, err := s.PinDomainKey(ctx, fmt.Sprintf("p%d.test", i), []byte("key"), clk.Now()); err != nil || !ok {
			release()
			t.Fatalf("pin %d: %v %v", i, ok, err)
		}
	}
	// A key pinned in memory is held to: another key is refused.
	if ok, err := s.PinDomainKey(ctx, "p7.test", []byte("other"), clk.Now()); err != nil || ok {
		release()
		t.Fatalf("another key for a pinned domain: %v %v", ok, err)
	}
	_, err := s.PinDomainKey(ctx, "late.test", []byte("key"), clk.Now())
	release()
	if !errors.Is(err, ErrPinsBusy) {
		t.Fatalf("past the bound: %v", err)
	}
	waitFor(t, "pins written", func() bool { return s.pinsWaiting.Load() == 0 })
	var n int
	s.rdb.QueryRow(`SELECT COUNT(*) FROM domain_keys`).Scan(&n)
	if n != maxPendingPins {
		t.Fatalf("%d keys written, want %d", n, maxPendingPins)
	}
	if ok, err := s.PinDomainKey(ctx, "late.test", []byte("key"), clk.Now()); err != nil || !ok {
		t.Fatalf("after the writer is free: %v %v", ok, err)
	}
}
