package store

import (
	"context"
	"errors"
	"math/rand/v2"
	"sort"
	"testing"
)

// allocModel drives the allocator directly and checks it against a model
// of which blocks are taken.
type allocModel struct {
	t     testing.TB
	s     *Store
	w     *wtx       // if set, every step runs in this transaction
	taken [][]extent // live allocations
	used  int64
}

// do runs fn in the model's transaction, or in a transaction of its own.
func (m *allocModel) do(fn func(*wtx) error) error {
	if m.w != nil {
		return fn(m.w)
	}
	return m.s.wtx(context.Background(), fn)
}

func (m *allocModel) alloc(blocks int64) {
	m.t.Helper()
	need := blocks * blockSize
	var exts []extent
	err := m.do(func(w *wtx) error {
		var err error
		exts, err = w.allocate(need)
		return err
	})
	free := m.s.capacity() - m.used
	if errors.Is(err, errNoSpace) {
		if free >= need {
			m.t.Fatalf("allocation of %d refused with %d free", need, free)
		}
		return
	}
	if err != nil {
		m.t.Fatal(err)
	}
	if free < need {
		m.t.Fatalf("allocated %d with only %d free", need, free)
	}
	var sum int64
	for _, e := range exts {
		sum += e.len
	}
	if sum != need {
		m.t.Fatalf("asked for %d, got %d in %v", need, sum, exts)
	}
	m.taken = append(m.taken, exts)
	m.used += need
}

func (m *allocModel) free(i int) {
	m.t.Helper()
	exts := m.taken[i]
	m.taken = append(m.taken[:i], m.taken[i+1:]...)
	err := m.do(func(w *wtx) error {
		for _, e := range exts {
			if err := w.free(e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		m.t.Fatal(err)
	}
	for _, e := range exts {
		m.used -= e.len
	}
}

// check verifies that free runs and live allocations tile the area, and
// that free runs are maximal.
func (m *allocModel) check() {
	m.t.Helper()
	q := m.s.db.Query
	if m.w != nil {
		q = m.w.tx.Query
	}
	rows, err := q(`SELECT off, len FROM cache_free`)
	if err != nil {
		m.t.Fatal(err)
	}
	var runs []run
	for rows.Next() {
		var r run
		rows.Scan(&r.off, &r.len)
		r.free = true
		runs = append(runs, r)
	}
	rows.Close()
	for _, a := range m.taken {
		for _, e := range a {
			runs = append(runs, run{e.off, e.len, false})
		}
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].off < runs[j].off })
	at := int64(areaHeader)
	for i, r := range runs {
		if r.off != at || r.len <= 0 || r.len%blockSize != 0 {
			m.t.Fatalf("run %d %+v: expected to start at %d", i, r, at)
		}
		if r.free && i > 0 && runs[i-1].free {
			m.t.Fatalf("adjacent free runs at %d", r.off)
		}
		at = r.end()
	}
	if at != m.s.target {
		m.t.Fatalf("tiled up to %d, area ends at %d", at, m.s.target)
	}
}

func TestAllocatorAgainstModel(t *testing.T) {
	s, _, _ := openTest(t)
	m := &allocModel{t: t, s: s}
	r := rand.New(rand.NewPCG(1, 2))
	maxBlocks := s.capacity() / blockSize
	for step := range 4000 {
		switch {
		case len(m.taken) > 0 && r.IntN(100) < 45:
			m.free(r.IntN(len(m.taken)))
		case r.IntN(100) < 5:
			// Large requests that often only fit in pieces.
			m.alloc(1 + r.Int64N(maxBlocks/3))
		default:
			m.alloc(1 + r.Int64N(64))
		}
		if step%50 == 0 {
			m.check()
		}
	}
	for len(m.taken) > 0 {
		m.free(r.IntN(len(m.taken)))
	}
	m.check()
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_free`).Scan(&n)
	if n != 1 {
		t.Fatalf("empty area has %d free runs, want 1", n)
	}
}

func TestAllocatorFragmentedFit(t *testing.T) {
	s, _, _ := openTest(t)
	m := &allocModel{t: t, s: s}
	total := s.capacity() / blockSize
	for range total {
		m.alloc(1)
	}
	m.alloc(1) // full: refused
	if m.used != s.capacity() {
		t.Fatalf("used %d of %d", m.used, s.capacity())
	}
	// Free every other block: half the area free, no two blocks adjacent.
	for i := len(m.taken) - 1; i >= 0; i -= 2 {
		m.free(i)
	}
	m.check()
	// A body as large as all free space together still fits, in pieces.
	m.alloc(s.capacity()/blockSize - int64(len(m.taken)))
	m.check()
	if m.used != s.capacity() {
		t.Fatalf("used %d of %d after scatter allocation", m.used, s.capacity())
	}
}

func TestDoubleFreeRefused(t *testing.T) {
	s, _, _ := openTest(t)
	ctx := context.Background()
	var exts []extent
	s.wtx(ctx, func(w *wtx) error {
		var err error
		exts, err = w.allocate(8 * blockSize)
		return err
	})
	if err := s.wtx(ctx, func(w *wtx) error { return w.free(exts[0]) }); err != nil {
		t.Fatal(err)
	}
	for _, e := range []extent{exts[0], {exts[0].off + blockSize, blockSize}, {exts[0].off - blockSize, 2 * blockSize}} {
		if err := s.wtx(ctx, func(w *wtx) error { return w.free(e) }); !errors.Is(err, errDoubleFree) {
			t.Fatalf("free of %+v: %v, want double free", e, err)
		}
	}
}

// FuzzAllocator interprets the input as a sequence of allocations and
// frees and checks the free index against the model after each step.
func FuzzAllocator(f *testing.F) {
	f.Add([]byte{1, 2, 3, 200, 4, 129, 5, 250, 130, 7})
	f.Add([]byte{255, 255, 255, 128, 128, 128, 1, 1, 1})
	// One store for all inputs: each input runs in a transaction that is
	// rolled back, so every input starts from an empty area.
	s, _, _ := openTest(f)
	errRollback := errors.New("rollback")
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 400 {
			ops = ops[:400]
		}
		err := s.wtx(context.Background(), func(w *wtx) error {
			m := &allocModel{t: t, s: s, w: w}
			maxBlocks := s.capacity() / blockSize
			for i, op := range ops {
				switch {
				case op >= 128 && len(m.taken) > 0:
					m.free(int(op-128) % len(m.taken))
				case op >= 250:
					m.alloc(maxBlocks / int64(256-int(op)+1))
				default:
					m.alloc(int64(op)%97 + 1)
				}
				if i%10 == 0 {
					m.check()
				}
			}
			m.check()
			return errRollback
		})
		if !errors.Is(err, errRollback) {
			t.Fatal(err)
		}
	})
}
