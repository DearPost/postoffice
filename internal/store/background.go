package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// Background writes.
//
// Some writes need not finish before a request is answered, and must not
// make it wait for the database writer, which the recipients' devices use
// as well (PROTOCOL.md, section 8.2): returning freed extents to the free
// index once no reader looks at them, pinning the key of another post
// office on first contact, and marking an item whose body does not read
// back as lost. Each is a job that runs one writer transaction at a time
// in the background when kicked, and again if it was kicked meanwhile.
// Maintain kicks them all, so one that failed runs again; Close runs what
// is pending one last time.

// job is a background writer job.
type job struct {
	running atomic.Bool
	again   atomic.Bool
	run     func(ctx context.Context) error
}

// kick makes the job run soon.
func (s *Store) kick(j *job) {
	j.again.Store(true)
	if j.running.Load() || !j.running.CompareAndSwap(false, true) {
		return
	}
	s.bgMu.Lock()
	if s.closing {
		s.bgMu.Unlock()
		j.running.Store(false)
		return
	}
	s.bg.Add(1)
	s.bgMu.Unlock()
	go func() {
		defer s.bg.Done()
		ctx := context.Background()
		for {
			j.again.Store(false)
			if err := j.run(ctx); err != nil && !s.isClosing() {
				// Run again at the next kick; Maintain kicks every job.
				s.bgErrors.Add(1)
			}
			if s.isClosing() {
				j.running.Store(false)
				return
			}
			j.running.Store(false)
			// A kick that came while it ran, and found it running.
			if !j.again.Load() || !j.running.CompareAndSwap(false, true) {
				return
			}
		}
	}()
}

func (s *Store) isClosing() bool {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	return s.closing
}

// stopJobs waits for the running jobs and keeps new ones from starting.
func (s *Store) stopJobs() {
	s.bgMu.Lock()
	s.closing = true
	s.bgMu.Unlock()
	s.bg.Wait()
}

func (s *Store) initJobs() {
	s.limboJob.run = func(ctx context.Context) error {
		// Only when the oldest extents in limbo may be released: the
		// writer is not taken to find that no reader is done yet. The
		// last reader of a generation kicks the job again.
		head := s.limboHead.Load()
		if head == 0 || !s.guard.safe(uint64(head-1)) {
			return nil
		}
		return s.wtx(ctx, func(w *wtx) error { return w.releaseLimbo() })
	}
	s.guard.idle = func() {
		if s.limboHead.Load() != 0 {
			s.kick(&s.limboJob)
		}
	}
	s.pinJob.run = s.flushPins
	s.lostJob.run = s.flushLost
}

// releaseLater returns freed extents to the free index in the background
// once no reader looks at them.
func (s *Store) releaseLater() { s.kick(&s.limboJob) }

// limboChanged records the oldest entry in limbo after a commit changed
// it, and starts its release. Under wmu.
func (s *Store) limboChanged() {
	if len(s.limbo) == 0 {
		s.limboHead.Store(0)
		return
	}
	s.limboHead.Store(int64(s.limbo[0].tag) + 1)
	s.releaseLater()
}

// ----- pinned keys of other post offices -----

// maxPendingPins bounds the keys pinned in memory and not yet written.
const maxPendingPins = 1024

// ErrPinsBusy means too many keys of other post offices wait to be
// pinned: the post office that called is asked to come back.
var ErrPinsBusy = errors.New("store: too many domain keys waiting to be pinned")

type pendingPin struct {
	fingerprint []byte
	firstSeen   int64
}

// flushPins writes the keys pinned in memory.
func (s *Store) flushPins(ctx context.Context) error {
	if s.pinsWaiting.Load() == 0 {
		return nil
	}
	return s.wtx(ctx, func(*wtx) error { return nil }) // wtx writes them first
}

// writePins writes the keys pinned in memory in w. Every writer
// transaction does so first while any wait, so nothing another post
// office's request causes is committed before its key is pinned.
func (w *wtx) writePins() error {
	s := w.s
	s.pinMu.Lock()
	batch := make(map[string]pendingPin, len(s.pins))
	for d, p := range s.pins {
		batch[d] = p
	}
	s.pinMu.Unlock()
	for d, p := range batch {
		if _, err := w.exec(s.ws.pinInsert, d, p.fingerprint, p.firstSeen); err != nil {
			return err
		}
	}
	w.afterCommit(func() {
		s.pinMu.Lock()
		for d, p := range batch {
			if q, ok := s.pins[d]; ok && string(q.fingerprint) == string(p.fingerprint) {
				delete(s.pins, d)
			}
		}
		s.pinsWaiting.Store(int32(len(s.pins)))
		s.pinMu.Unlock()
	})
	return nil
}

// ----- bodies that do not read back -----

// maxPendingLost bounds the items waiting to be marked lost; one found
// while the set is full is found again at its next read.
const maxPendingLost = 1024

// markLostLater marks an item whose body does not read back as lost, in
// the background: its sender gets a return.
func (s *Store) markLostLater(ref int64) {
	s.lostMu.Lock()
	if len(s.lost) < maxPendingLost {
		s.lost[ref] = struct{}{}
	}
	s.lostMu.Unlock()
	s.kick(&s.lostJob)
}

// flushLost marks the items found damaged as lost.
func (s *Store) flushLost(ctx context.Context) error {
	return s.wtx(ctx, func(w *wtx) error { return w.markPendingLost() })
}

// markPendingLost marks the items found damaged as lost, in w.
func (w *wtx) markPendingLost() error {
	s := w.s
	s.lostMu.Lock()
	refs := make([]int64, 0, len(s.lost))
	for ref := range s.lost {
		refs = append(refs, ref)
	}
	s.lostMu.Unlock()
	for _, ref := range refs {
		if err := w.markLostRef(ref); err != nil {
			return err
		}
	}
	if len(refs) > 0 {
		w.afterCommit(func() {
			s.lostMu.Lock()
			for _, ref := range refs {
				delete(s.lost, ref)
			}
			s.lostMu.Unlock()
		})
	}
	return nil
}

// The fields of the background jobs, embedded in Store.
type backgroundState struct {
	bgMu     sync.Mutex
	closing  bool
	bg       sync.WaitGroup
	bgErrors atomic.Int64 // background transactions that failed

	limboJob, pinJob, lostJob job
	// limboHead is the read generation of the oldest extents in limbo,
	// plus one; 0 when none wait.
	limboHead atomic.Int64

	pinMu       sync.Mutex
	pins        map[string]pendingPin // keys pinned in memory, not written yet
	pinsWaiting atomic.Int32          // len(pins)

	lostMu sync.Mutex
	lost   map[int64]struct{} // items found damaged, not marked lost yet
}

// kickAll runs every background job soon.
func (s *Store) kickAll() {
	s.releaseLater()
	s.kick(&s.pinJob)
	s.kick(&s.lostJob)
}
