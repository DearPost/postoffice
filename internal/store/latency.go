package store

import (
	"context"
	"database/sql"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// Writer latency (PROTOCOL.md, section 8.2).
//
// A request that stores something waits for the database writer, which
// the recipients' devices use as well. The post office answers such
// requests on a step that must stay above the time the writer takes, so
// the store measures it: how long each writer transaction takes, from the
// call (the wait for the writer included) to the end of its commit, and
// how long each truncation of the write-ahead log holds the writer. The
// samples of the last hour are kept in one histogram per minute, with
// buckets an eighth of an octave wide (9%), so the memory is fixed
// whatever the traffic.

const (
	latencySlots     = 60 // one per minute of the last hour
	latencyPerOctave = 8  // buckets per doubling of the time
	latencyMin       = time.Microsecond * 10
	latencyBuckets   = 27 * latencyPerOctave // 10 µs up to about 22 minutes
)

// latency is the histogram of writer times over a sliding hour.
type latency struct {
	mu    sync.Mutex
	slots [latencySlots]latencySlot
}

type latencySlot struct {
	minute int64 // Unix minute the counts belong to
	counts [latencyBuckets]uint32
	n      uint32
}

// bucketOf returns the bucket of a duration: 0 for anything up to
// latencyMin, then latencyPerOctave buckets per doubling.
func bucketOf(d time.Duration) int {
	if d <= latencyMin {
		return 0
	}
	b := int(math.Ceil(math.Log2(float64(d)/float64(latencyMin)) * latencyPerOctave))
	return min(max(b, 0), latencyBuckets-1)
}

// bucketTop is the largest duration a bucket holds.
func bucketTop(b int) time.Duration {
	return time.Duration(float64(latencyMin) * math.Exp2(float64(b)/latencyPerOctave))
}

// observe counts one writer time at now.
func (l *latency) observe(now time.Time, d time.Duration) {
	minute := now.Unix() / 60
	l.mu.Lock()
	defer l.mu.Unlock()
	s := &l.slots[minute%latencySlots]
	if s.minute != minute {
		*s = latencySlot{minute: minute}
	}
	if s.n == math.MaxUint32 {
		return
	}
	s.counts[bucketOf(d)]++
	s.n++
}

// quantile returns the q-quantile of the writer times of the hour before
// now (rounded up to the top of its bucket) and how many times were
// counted.
func (l *latency) quantile(now time.Time, q float64) (time.Duration, int64) {
	minute := now.Unix() / 60
	var counts [latencyBuckets]int64
	var n int64
	l.mu.Lock()
	for i := range l.slots {
		s := &l.slots[i]
		if s.n == 0 || s.minute <= minute-latencySlots || s.minute > minute {
			continue
		}
		for b, c := range s.counts {
			counts[b] += int64(c)
		}
		n += int64(s.n)
	}
	l.mu.Unlock()
	if n == 0 {
		return 0, 0
	}
	need := int64(math.Ceil(q * float64(n)))
	var acc int64
	for b, c := range counts {
		if acc += c; acc >= need {
			return bucketTop(b), n
		}
	}
	return bucketTop(latencyBuckets - 1), n
}

// writerLock is the mutex of the database writer. It adds up how long it was
// held: all writing goes through it, so the office can take no more when it
// is held all the time.
type writerLock struct {
	mu   sync.Mutex
	from time.Time // under mu
	busy atomic.Int64
}

func (l *writerLock) Lock() {
	l.mu.Lock()
	l.from = time.Now()
}

func (l *writerLock) Unlock() {
	l.busy.Add(int64(time.Since(l.from)))
	l.mu.Unlock()
}

// WriterBusy returns how long the database writer was busy since the start.
func (s *Store) WriterBusy() time.Duration { return time.Duration(s.wmu.busy.Load()) }

// WriterLatency returns the q-quantile of the time a writer transaction
// took, from the call to the end of its commit, or a truncation of the
// log held the writer, over the last hour, and how many were counted.
func (s *Store) WriterLatency(q float64) (time.Duration, int64) {
	return s.lat.quantile(s.now(), q)
}

// AnswerStep returns the answer step the post office last chose, and
// when; ok is false if it never chose one.
func (s *Store) AnswerStep(ctx context.Context) (step time.Duration, since time.Time, ok bool, err error) {
	var ns, at sql.NullInt64
	err = s.rdb.QueryRowContext(ctx, `SELECT
		(SELECT value FROM cache_meta WHERE key = 'answer_step'),
		(SELECT value FROM cache_meta WHERE key = 'answer_step_since')`).Scan(&ns, &at)
	if err != nil || !ns.Valid || !at.Valid {
		return 0, time.Time{}, false, err
	}
	return time.Duration(ns.Int64), time.Unix(at.Int64, 0), true, nil
}

// SetAnswerStep records the answer step the post office chose at since.
func (s *Store) SetAnswerStep(ctx context.Context, step time.Duration, since time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		for k, v := range map[string]int64{"answer_step": int64(step), "answer_step_since": since.Unix()} {
			if _, err := w.tx.ExecContext(w.ctx, `INSERT INTO cache_meta(key, value) VALUES (?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}
