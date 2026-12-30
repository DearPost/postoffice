package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
)

// One flush of the write-ahead log for several commits.
//
// A commit is durable once the log is on the disk (synchronous=FULL), and
// commits run one after another, so a busy post office would wait for the
// disk once per letter. The frequent operations, those of letters and
// prekeys, are shared transactions instead (sharedTx): they commit without
// a flush, let the next writer in, and then wait together for one flush.
//
// A shared commit is visible before it is on the disk, and a power cut may
// take it back. These rules keep anybody from relying on it before:
//
//   - A shared transaction returns, with a result or an error, only once
//     everything it could see is on the disk: the answer is given after.
//   - A read of the pool whose answer promises something waits for the
//     flush as well (settled): a repeat answered as accepted, and the
//     prekeys a device believes were handed out.
//   - Every other transaction is as before, with a flush of its own
//     (synchronous=FULL), and begins only once all earlier commits are on
//     the disk. So whatever it decides, frees or signs rests on nothing
//     that can be lost. That holds above all for the key log: a head or a
//     promise that a client saw and the post office lost would prove
//     deceit against it. A shared transaction may not write its tables
//     (sharedTables).
//   - The blocks of a letter that left are not used again before the
//     commit that freed them is on the disk (releaseLimbo): otherwise the
//     letter could come back with another one's bytes.
//
// After a failed flush no later one can be trusted: the kernel may have
// dropped the pages and forgotten the error. The store then refuses every
// write until the process starts again and reads the log anew, as for the
// cache area (groupSync). The flush has a file descriptor of its own,
// since the kernel reports an error once to each: SQLite ignores one that
// its own checkpoint meets.

// sharedTables are the tables a shared transaction may write, besides
// those of the cache (cache_*).
var sharedTables = map[string]bool{
	"items":        true,
	"item_pending": true,
	"prekeys":      true,
	"prekey_state": true,
	"domain_keys":  true, // pins, which wait in memory anyway (writePins)
	// The wake-up for a letter, by a trigger: it comes and goes with the
	// letter's own commit.
	"push_outbox": true,
}

// walSync counts the shared commits and flushes the log for them.
type walSync struct {
	path string               // of the log
	sync func(*os.File) error // flushes a file
	f    *os.File             // the log; used by the running flush only

	// committing is held while a shared transaction commits, so a flush
	// covers every commit counted when it starts.
	committing sync.Mutex
	made       atomic.Uint64 // shared commits, counted before they are visible

	mu      sync.Mutex
	cond    *sync.Cond
	flushed uint64 // the first commits that are on the disk
	running bool
	broken  error

	// Under wmu.
	mode   int    // PRAGMA synchronous of the writer; 0: not known
	shared bool   // the transaction running now is a shared one
	strays string // a table it wrote that it may not
}

const (
	syncShared = 1 // synchronous=NORMAL
	syncFull   = 2 // synchronous=FULL
)

func newWALSync(path string, noFull bool) *walSync {
	w := &walSync{path: path + "-wal", sync: walSyncer(noFull)}
	w.cond = sync.NewCond(&w.mu)
	// What a process that was killed committed last may not be on the disk
	// yet. It counts as the first shared commit, so it is flushed before
	// anything relies on it.
	w.made.Store(1)
	return w
}

// wait returns once the first n shared commits are on the disk.
func (w *walSync) wait(n uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.broken == nil && w.flushed < n {
		if w.running {
			w.cond.Wait()
			continue
		}
		w.running = true
		w.mu.Unlock()
		w.committing.Lock()
		made := w.made.Load()
		w.committing.Unlock()
		err := w.flush()
		w.mu.Lock()
		w.running = false
		if err != nil {
			w.broken = fmt.Errorf("%w: sync of the database log failed: %w", ErrAreaBroken, err)
		} else {
			w.flushed = max(w.flushed, made)
		}
		w.cond.Broadcast()
	}
	if w.flushed >= n {
		return nil
	}
	return w.broken
}

// settled waits until every commit visible now is on the disk.
func (w *walSync) settled() error { return w.wait(w.made.Load()) }

// covers reports whether the first n shared commits are on the disk.
func (w *walSync) covers(n uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.flushed >= n
}

// Broken returns the error that broke the log, if any.
func (w *walSync) Broken() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.broken
}

// flush flushes the log. SQLite makes a new file only once the whole log
// is in the database and on the disk.
func (w *walSync) flush() error {
	cur, err := os.Stat(w.path)
	if err != nil {
		return err
	}
	if w.f != nil {
		if had, err := w.f.Stat(); err != nil || !os.SameFile(cur, had) {
			w.f.Close()
			w.f = nil
		}
	}
	if w.f == nil {
		if w.f, err = os.Open(w.path); err != nil {
			return err
		}
		if err := syncDir(filepath.Dir(w.path)); err != nil {
			return err
		}
	}
	return w.sync(w.f)
}

func (w *walSync) close() {
	if w.f != nil {
		w.f.Close()
	}
}

// rowChanged sees every row the writer changes (writerConnector).
func (w *walSync) rowChanged(u sqlite.SQLitePreUpdateData) {
	if w.shared && !sharedTables[u.TableName] && !strings.HasPrefix(u.TableName, "cache_") {
		w.strays = u.TableName
	}
}

// begin prepares the writer connection for a transaction, or for a
// statement outside of one. Under wmu.
func (s *Store) begin(ctx context.Context, shared bool) error {
	w := s.wal
	w.shared, w.strays = shared, ""
	mode := syncShared
	if !shared {
		mode = syncFull
		if err := w.settled(); err != nil {
			return err
		}
	}
	if err := w.Broken(); err != nil {
		return err
	}
	if w.mode == mode {
		return nil
	}
	// A connection that database/sql opens anew flushes every commit.
	w.mode = 0
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`PRAGMA synchronous = %d`, mode)); err != nil {
		return err
	}
	var is int
	if err := s.db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&is); err != nil {
		return err
	}
	if is != mode {
		return fmt.Errorf("store: the database runs with synchronous=%d, not %d", is, mode)
	}
	w.mode = mode
	return nil
}

// commit commits a writer transaction. Under wmu.
func (s *Store) commit(tx *sql.Tx) error {
	w := s.wal
	if !w.shared {
		return tx.Commit()
	}
	if w.strays != "" {
		return fmt.Errorf("store: a shared transaction wrote %s", w.strays)
	}
	w.committing.Lock()
	defer w.committing.Unlock()
	w.made.Add(1)
	return tx.Commit()
}

// sharedTx is wtx for the frequent operations: it shares the flush of its
// commit with others, and returns once everything it did or saw is on the
// disk.
func (s *Store) sharedTx(ctx context.Context, fn func(*wtx) error) error {
	start := time.Now()
	defer func() { s.lat.observe(s.now(), time.Since(start)) }()
	seen, err := s.write(ctx, true, fn)
	if ferr := s.wal.wait(seen); ferr != nil {
		return ferr
	}
	return err
}
