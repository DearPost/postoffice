package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
)

// Uploads in memory (PROTOCOL.md, section 8.2).
//
// A sender's request may not wait for the database writer before its body
// has arrived. The writer is shared with the recipients' devices (an
// acknowledgement takes it), so such a wait would show, in when the body
// is read and so in when the answer comes, whether a recipient is online.
// So BeginUpload checks the shares and the cache-wide limits and takes the
// extents for a body without the writer: it reads one snapshot of the
// database through the read pool and keeps its reservation in memory. The
// writer transaction that commits the upload persists it first; a
// resumable upload is persisted by its own transaction at once, after the
// request that creates it has been read, and each part of it with the
// transaction that records the part. ResumeUpload and Reserve only read.
//
// A reservation in memory holds:
//   - its extents, which the free index still lists as free: every
//     allocation skips the extents taken in memory, and the transaction
//     that persists a reservation cuts them out of the free index;
//   - its bytes in the usage counters its persisted form adds (occupancy
//     and reservation keys), which a check adds to the persisted ones.
//
// A check reads the persisted counters in one snapshot and adds the
// reservations in memory that the snapshot does not hold yet. Each writer
// transaction that persists reservations writes its persist number
// (persist_seq in cache_meta) and gives it to them before it commits, and
// they leave memory after the commit; a snapshot holds a reservation if
// its persist number is at least the reservation's. So a reservation
// counts once, before, during and after its commit.
//
// The mutex of the reservations is never held while waiting for the
// writer: a check holds it for its reads of the snapshot, and the writer
// takes it for a moment to persist or release a reservation. A crash
// loses only the reservations in memory, whose extents are still free in
// the database.

// memRes is an upload's reservation while it is in memory.
type memRes struct {
	ref    int64
	exts   []extent
	keys   []string // the usage counters it counts in
	charge int64
	seq    int64 // persist number of the transaction persisting it; 0 before
	// What its row is persisted with.
	kind, sender, domain string
	id, key, meta        []byte
	size, expires        int64
	state                int
	remote               bool
	// part: more room for an upload that has a row, whose extents follow
	// the first ones it has.
	part  bool
	first int
}

// reservations is what the uploads in memory hold.
type reservations struct {
	mu         sync.Mutex
	taken      []extent         // extents held in memory, by offset
	use        map[string]int64 // their bytes per usage counter
	persisting []*memRes        // committing or committed, until they leave memory
	// writing holds the uploads a request writes now, and those a writer
	// transaction is about to delete: no other request may take them.
	writing map[int64]struct{}
}

func (r *reservations) init() {
	r.use = map[string]int64{}
	r.writing = map[int64]struct{}{}
}

// adjust returns what the reservations in memory add to the usage counter
// key for a snapshot that holds the persist numbers up to seq. Under mu.
func (r *reservations) adjust(key string, seq int64) int64 {
	n := r.use[key]
	for _, p := range r.persisting {
		if p.seq > 0 && p.seq <= seq && slices.Contains(p.keys, key) {
			n -= p.charge
		}
	}
	return n
}

// free returns the parts of a free run that no reservation in memory
// holds, in order. Under mu.
func (r *reservations) free(run extent) []extent {
	// The taken extents do not overlap, so their ends grow with their
	// offsets.
	i := sort.Search(len(r.taken), func(i int) bool { return r.taken[i].end() > run.off })
	var out []extent
	at := run.off
	for ; i < len(r.taken) && r.taken[i].off < run.end(); i++ {
		t := r.taken[i]
		if t.off > at {
			out = append(out, extent{at, t.off - at})
		}
		at = max(at, t.end())
	}
	if at < run.end() {
		out = append(out, extent{at, run.end() - at})
	}
	return out
}

// take adds a reservation to memory. Under mu.
func (r *reservations) take(res *memRes) {
	for _, e := range res.exts {
		i := sort.Search(len(r.taken), func(i int) bool { return r.taken[i].off > e.off })
		r.taken = slices.Insert(r.taken, i, e)
	}
	for _, k := range res.keys {
		r.use[k] += res.charge
	}
	r.writing[res.ref] = struct{}{}
}

// trimMem keeps the first keep bytes of the part of an upload that no
// transaction has persisted, and frees the rest.
func (s *Store) trimMem(res *memRes, keep int64) {
	s.res.mu.Lock()
	defer s.res.mu.Unlock()
	s.res.drop(res)
	if res.charge <= keep {
		s.res.take(res)
		return
	}
	res.charge = keep
	var kept []extent
	for _, e := range res.exts {
		if keep == 0 {
			break
		}
		e.len = min(e.len, keep)
		kept = append(kept, e)
		keep -= e.len
	}
	res.exts = kept
	if len(kept) > 0 {
		s.res.take(res)
	}
}

// drop takes a reservation out of memory, but not out of writing. Under
// mu.
func (r *reservations) drop(res *memRes) {
	for _, e := range res.exts {
		if i := slices.Index(r.taken, e); i >= 0 {
			r.taken = slices.Delete(r.taken, i, i+1)
		}
	}
	for _, k := range res.keys {
		if r.use[k] -= res.charge; r.use[k] == 0 {
			delete(r.use, k)
		}
	}
	if i := slices.Index(r.persisting, res); i >= 0 {
		r.persisting = slices.Delete(r.persisting, i, i+1)
	}
}

// ----- the snapshot a check reads -----

// rsnap is a read snapshot with the reservations in memory added. It is
// used under reservations.mu.
type rsnap struct {
	ctx context.Context
	tx  *sql.Tx
	s   *Store
	seq int64 // persist number the snapshot holds
}

func (q *rsnap) row(st *sql.Stmt, args ...any) *sql.Row {
	return q.tx.StmtContext(q.ctx, st).QueryRowContext(q.ctx, args...)
}

func (q *rsnap) usageOf(key string) (int64, int64, error) {
	b, n, err := scanUsage(q.row(q.s.rs.usageGet, key))
	return b + q.s.res.adjust(key, q.seq), n, err
}

func (q *rsnap) chargeSum(party []byte, now int64) (bytes, items int64, err error) {
	err = q.row(q.s.rs.chargeSum, party, now).Scan(&bytes, &items)
	return bytes, items, err
}

func (q *rsnap) chargeWalk(party []byte, now int64) (*sql.Rows, error) {
	return q.tx.StmtContext(q.ctx, q.s.rs.chargeWalk).QueryContext(q.ctx, party, now)
}

func (q *rsnap) heldSum(scope string, now int64) (n int64, err error) {
	err = q.row(q.s.rs.heldSum, scope, now).Scan(&n)
	return n, err
}

func (q *rsnap) liveUntil(party []byte) (int64, bool, error) {
	return scanLive(q.row(q.s.rs.liveGet, party))
}

// snapshot runs fn on a read snapshot, under reservations.mu: the
// snapshot begins after the mutex is taken, so no reservation leaves
// memory between what it reads and what memory adds.
func (s *Store) snapshot(ctx context.Context, fn func(q *rsnap) error) error {
	s.res.mu.Lock()
	defer s.res.mu.Unlock()
	tx, err := s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := &rsnap{ctx: ctx, tx: tx, s: s}
	if err := q.row(s.rs.persistSeq).Scan(&q.seq); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return fn(q)
}

// ----- reserving -----

// reserve checks need bytes against the quota and takes the extents for
// the charge of res, in memory: all of need, or the first block of a
// resumable upload that begins. It returns a *FullError when the cache or a
// share cannot take them now.
func (s *Store) reserve(ctx context.Context, res *memRes, q Quota, need int64, now time.Time) error {
	return s.snapshot(ctx, func(snap *rsnap) error {
		if !q.Exempt {
			if err := s.checkQuota(snap, q, res.sender, res.domain, need, now); err != nil {
				return err
			}
		}
		exts, err := s.allocMem(snap, res.charge)
		if errors.Is(err, errNoSpace) {
			// The limits have room, but the blocks do not: space waits
			// for readers to finish, or the operator shrank the cache.
			// The answer is that of a cache-wide limit, so it shows
			// nothing of what was freed when.
			s.releaseLater()
			return untilCredit(ScopePhysical, now)
		}
		if err != nil {
			return err
		}
		res.exts = exts
		s.res.take(res)
		return nil
	})
}

// allocMem takes need bytes, a multiple of blockSize, from the free index
// of a snapshot, skipping what memory holds: best fit from the tail of the
// smallest free part that holds the whole body, otherwise the largest
// parts until the body fits (alloc.go). Under reservations.mu.
func (s *Store) allocMem(q *rsnap, need int64) ([]extent, error) {
	if need <= 0 || need%blockSize != 0 {
		return nil, fmt.Errorf("store: bad allocation size %d", need)
	}
	r := &s.res
	rows, err := q.tx.StmtContext(q.ctx, s.rs.freeFit).QueryContext(q.ctx, need)
	if err != nil {
		return nil, err
	}
	var fit *extent
	for fit == nil && rows.Next() {
		var run extent
		if err := rows.Scan(&run.off, &run.len); err != nil {
			rows.Close()
			return nil, err
		}
		// A run with no free part large enough holds a reservation in
		// memory, so at most len(taken) runs are passed over.
		for _, f := range r.free(run) {
			if f.len >= need {
				fit = &extent{f.end() - need, need}
				break
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if fit != nil {
		return []extent{*fit}, nil
	}
	// No single part is large enough: gather the largest. Each run read
	// gives at least a block, or lies wholly under reservations in memory,
	// so need/blockSize runs more than there are reservations are enough
	// if any are.
	rows, err = q.tx.StmtContext(q.ctx, s.rs.freeRuns).QueryContext(q.ctx, need/blockSize+int64(len(r.taken)))
	if err != nil {
		return nil, err
	}
	var parts []extent
	var sum int64
	for sum < need && rows.Next() {
		var run extent
		if err := rows.Scan(&run.off, &run.len); err != nil {
			rows.Close()
			return nil, err
		}
		for _, f := range r.free(run) {
			parts = append(parts, f)
			sum += f.len
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if sum < need {
		return nil, errNoSpace
	}
	// The largest parts first; the last one gives its tail.
	slices.SortStableFunc(parts, func(a, b extent) int {
		if c := cmp.Compare(b.len, a.len); c != 0 {
			return c
		}
		return cmp.Compare(b.off, a.off)
	})
	out := make([]extent, 0, len(parts))
	left := need
	for _, p := range parts {
		if left == 0 {
			break
		}
		if p.len <= left {
			out = append(out, p)
			left -= p.len
			continue
		}
		out = append(out, extent{p.end() - left, left})
		left = 0
	}
	return out, nil
}

// releaseMem takes an upload that was never persisted out of memory: its
// extents are free again at once, and so is its room in every limit.
func (s *Store) releaseMem(res *memRes) {
	s.res.mu.Lock()
	s.res.drop(res)
	delete(s.res.writing, res.ref)
	s.res.mu.Unlock()
}

// ----- persisting -----

// persist writes a reservation in memory into the database in w: its row
// (state writing, or uploading for a resumable upload), its extents, cut
// out of the free index, and its usage counters. It leaves memory once w
// commits; if w does not commit, it stays in memory as it was. A part adds
// its extents and its charge to the row its upload has.
func (w *wtx) persist(res *memRes) error {
	s := w.s
	for _, e := range res.exts {
		if err := w.carve(e); err != nil {
			return err
		}
	}
	if res.part {
		if _, err := w.tx.ExecContext(w.ctx, `UPDATE items SET charge = charge + ? WHERE ref = ? AND state = 3`, res.charge, res.ref); err != nil {
			return err
		}
	} else if _, err := w.exec(s.ws.itemInsert, res.kind, res.id, res.sender, res.sender, res.domain, res.size, res.charge, res.expires, res.meta, res.key, res.ref, 0, res.state, sealV2, res.remote, 0, 0); err != nil {
		if isConstraint(err) {
			return errors.New("store: upload id taken")
		}
		return err
	}
	for i, e := range res.exts {
		if _, err := w.exec(s.ws.extentInsert, e.off, e.len, res.ref, res.first+i); err != nil {
			return err
		}
	}
	add := w.addUsage
	if res.part {
		add = w.growUsage
	}
	if err := add(res.keys, res.charge); err != nil {
		return err
	}
	if w.seq == 0 {
		w.seq = s.persisted.Load() + 1
		if _, err := w.exec(s.ws.persistSeqSet, w.seq); err != nil {
			w.seq = 0
			return err
		}
	}
	s.res.mu.Lock()
	res.seq = w.seq
	s.res.persisting = append(s.res.persisting, res)
	s.res.mu.Unlock()
	w.afterCommit(func() {
		s.res.mu.Lock()
		s.res.drop(res)
		s.res.mu.Unlock()
	})
	w.afterRollback(func() {
		s.res.mu.Lock()
		res.seq = 0
		if i := slices.Index(s.res.persisting, res); i >= 0 {
			s.res.persisting = slices.Delete(s.res.persisting, i, i+1)
		}
		s.res.mu.Unlock()
	})
	return nil
}

// carve takes an extent that a reservation holds in memory out of the
// free run that holds it.
func (w *wtx) carve(e extent) error {
	var off, l int64
	err := w.row(w.s.ws.freePrev, e.off+1).Scan(&off, &l)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && off+l < e.end()) {
		return fmt.Errorf("store: reserved range %d+%d is not free", e.off, e.len)
	}
	if err != nil {
		return err
	}
	if off == e.off {
		_, err = w.exec(w.s.ws.freeDelete, off)
	} else {
		_, err = w.exec(w.s.ws.freeSetLen, e.off-off, off)
	}
	if err != nil {
		return err
	}
	if rest := off + l - e.end(); rest > 0 {
		_, err = w.exec(w.s.ws.freeInsert, e.end(), rest)
	}
	return err
}

// ----- uploads a request writes -----

// claim marks an upload as written by a request, or reports that one
// already does.
func (s *Store) claim(ref int64) bool {
	s.res.mu.Lock()
	defer s.res.mu.Unlock()
	if _, busy := s.res.writing[ref]; busy {
		return false
	}
	s.res.writing[ref] = struct{}{}
	return true
}

// unclaim ends a request's hold on an upload.
func (s *Store) unclaim(ref int64) {
	s.res.mu.Lock()
	delete(s.res.writing, ref)
	s.res.mu.Unlock()
}

// busy reports whether a request writes the upload now.
func (s *Store) busy(ref int64) bool {
	s.res.mu.Lock()
	defer s.res.mu.Unlock()
	_, ok := s.res.writing[ref]
	return ok
}

// claimForDelete marks a resumable upload that w is about to delete, so no
// request resumes it meanwhile; the mark ends with w. It reports false if
// a request writes it now.
func (w *wtx) claimForDelete(ref int64) bool {
	if !w.s.claim(ref) {
		return false
	}
	w.afterCommit(func() { w.s.unclaim(ref) })
	w.afterRollback(func() { w.s.unclaim(ref) })
	return true
}

// memStats returns the bytes held in memory and in how many uploads.
func (s *Store) memStats() (taken int64, writing int) {
	s.res.mu.Lock()
	defer s.res.mu.Unlock()
	for _, e := range s.res.taken {
		taken += e.len
	}
	return taken, len(s.res.writing)
}

// memUse returns the bytes uploads in memory count in a usage counter,
// whether or not their commit has persisted them yet: for metrics.
func (s *Store) memUse(key string) int64 {
	s.res.mu.Lock()
	defer s.res.mu.Unlock()
	n := s.res.use[key]
	for _, p := range s.res.persisting {
		if p.seq > 0 && p.seq <= s.persisted.Load() && slices.Contains(p.keys, key) {
			n -= p.charge
		}
	}
	return n
}
