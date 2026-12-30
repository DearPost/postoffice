package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// The envelope cache (PROTOCOL.md, sections 8.2, 8.3 and 13.4).
//
// An envelope is stored in three steps, so that a crash at any point loses
// nothing that was acknowledged to the sender and leaks nothing:
//
//  1. Reserve (BeginUpload): in one writer transaction, check the fair
//     shares, take extents from the free index and insert the item in
//     state "writing" (or "uploading", for a resumable upload), charged
//     to its sender at once. The item has no pending devices yet, so no
//     reader can see it.
//  2. Write (Upload.Write): seal the body chunk by chunk with a fresh
//     per-item key into the extents as it arrives, then fsync the area
//     (one fsync covers all concurrent writers).
//  3. Commit (Upload.Commit): in a second transaction, give the item its
//     kind, id and recipient, mark it ready and add one pending row per
//     device. Only now does the sender get 202.
//
// On start the store deletes items still in state "writing" and rebuilds
// the free index as the complement of the extents of ready items and
// resumable uploads, so a crash between the steps only returns space.
//
// Freed extents do not go back to the free index at once: a reader that
// looked up an item before it was deleted may still be reading its blocks.
// They wait in limbo until every read that started before the free has
// finished (a read generation counter) and the free is on the disk, then
// the next writer transaction puts them back.

// Item states.
const (
	stateWriting   = 0
	stateReady     = 1
	stateLost      = 2
	stateUploading = 3 // a resumable upload; kind KindUpload
)

// KindUpload is the kind of an item that is a resumable upload; its id is
// the upload id.
const KindUpload = "upload"

// Return reasons for unpicked items.
const (
	ReasonExpired = "expired" // no device picked the envelope up in time
	ReasonLost    = "lost"    // the post office could not keep the envelope
	ReasonClosed  = "closed"  // the address closed when its hosted domain passed to another owner
)

// Fair-share scopes reported in a FullError.
const (
	ScopeTotal  = "total"
	ScopeSender = "sender"
	ScopeDomain = "domain"
	ScopeRemote = "remote" // all senders on other post offices together
	// ScopePhysical: the area has too few free blocks, although the
	// limits above have room (space still waiting for readers to finish).
	ScopePhysical = "physical"
	ScopeBusy     = "busy"
)

// Bounds for Retry-After. Below the minimum, retries cost more than they
// save. A cache-wide limit credits what left every hour, so its wait is
// at most the maximum; a share's wait is until enough of its charges end,
// which may be days (charges.go).
const (
	minRetry = 10 * time.Second
	maxRetry = time.Hour
)

// FullError says the cache cannot take an item now. It matches ErrCacheFull.
type FullError struct {
	Scope      string        // which limit was hit
	RetryAfter time.Duration // when enough space is expected to be free
}

func (e *FullError) Error() string {
	return fmt.Sprintf("store: cache full (%s), retry after %s", e.Scope, e.RetryAfter)
}

// Is makes errors.Is(err, ErrCacheFull) true.
func (e *FullError) Is(target error) bool { return target == ErrCacheFull }

// Item is an envelope or a return notice waiting for devices.
type Item struct {
	Kind    string
	ID      []byte
	Address string
	Sender  string
	Size    int64
	Expires int64 // Unix time; the charges of an accepted item last until then
	Data    []byte
	Seq     int64  // delivery order, for paging (PendingPage)
	Reason  string // why an unpicked item left the cache (Expired)
	// Meta is what the devices get with an envelope besides it, as the
	// post office encoded it (its report tag and acceptances); empty if
	// nothing. It is kept with the item and returned by PendingPage.
	Meta []byte
	// Discard drops the item once it is charged, as for a letter to a
	// recipient who blocked its sender (Commit.Discard): PutItem only.
	Discard bool
	// Warns marks an inline item that warns the person (notices.go): each
	// device that has not fetched it after a while gets a visible notice.
	Warns bool

	ref int64
}

// Quota limits what one item may take from the cache. The shares count
// what a sender or domain had accepted over the expiry of its items, the
// totals what is stored (charges.go).
type Quota struct {
	Total       int64 // whole cache; 0 means the area capacity
	SenderShare int64 // max bytes for one sender address (0 = no limit)
	DomainShare int64 // max bytes for one sending domain (0 = no limit)
	// SenderDomain is the domain the domain share counts (the caller may
	// name the registrable domain); empty: the domain of the sender.
	SenderDomain string
	// Remote marks a sender on another post office: the item also counts
	// toward RemoteShare, the most all such senders may hold together
	// (0 = no limit), so local senders always keep room.
	Remote      bool
	RemoteShare int64
	// Tags is the most repeat tags the party of the envelope keeps: the
	// sender, or for a sender of another post office its sending domain
	// (repeats.go). The caller sizes it from the share, so that a party
	// within its share never loses a tag; 0: only the bound of the class.
	Tags int64
	// Exempt skips all checks.
	Exempt bool
}

// InlineQuota limits the small items a post office makes itself or takes
// from other post offices: return notices and alerts. They are kept in the
// database, not in the cache area, so a full cache never refuses them;
// they have a small reservation of their own instead.
type InlineQuota struct {
	Bytes int64 // all inline items together; 0 = no limit
	// DomainItems caps the items accepted from the post office of Domain
	// over their expiry, and so its repeat tags; 0 = no limit.
	DomainItems int64
	Domain      string // the other post office's domain; "" for items this office makes
	// Name is the other post office's name if Domain is a private suffix,
	// else "": it gets a part of DomainItems (names.go).
	Name string
}

// MaxInline is the largest inline item.
const MaxInline = 64 << 10

// inlineOverhead is about what an inline item takes in the database beyond
// its data; it is charged with the data.
const inlineOverhead = 256

// inlineRetry is the Retry-After for an inline item over its cap. Only
// post offices send them, and they keep refused ones in their outbox.
const inlineRetry = 10 * time.Minute

// itemMeta describes an item without its body.
type itemMeta struct {
	ref     int64
	kind    string
	id      []byte
	address string
	sender  string
	domain  string
	size    int64
	charge  int64
	expires int64
	acked   bool
	state   int
	inline  bool
	remote  bool
	seal    int
	written int64
}

// scanMeta reads itemCols. A row without a ref was written around the
// store (see repairForeign); it gets ref 0, which no extent uses.
func scanMeta(sc interface{ Scan(...any) error }, m *itemMeta) error {
	var ref sql.NullInt64
	err := sc.Scan(&ref, &m.kind, &m.id, &m.address, &m.sender, &m.domain, &m.size, &m.charge, &m.expires, &m.acked, &m.state, &m.inline, &m.remote, &m.seal, &m.written)
	m.ref = ref.Int64
	return err
}

func domainOf(address string) string {
	if i := strings.LastIndexByte(address, '@'); i >= 0 {
		return address[i+1:]
	}
	return ""
}

// ----- writer transactions -----

// wtx is a writer transaction with what it frees.
type wtx struct {
	tx       *sql.Tx
	ctx      context.Context
	s        *Store
	freed    []extent // extents to put in limbo after commit
	released int      // limbo entries returned to the free index
	seq      int64    // persist number of this transaction, once it persists reservations (reserve.go)
	// Run after the commit, or after a rollback, still holding the
	// writer.
	committed, rolledBack []func()
}

// afterCommit runs f once the transaction committed; afterRollback runs f
// if it did not. Both run before the next writer transaction starts.
func (w *wtx) afterCommit(f func())   { w.committed = append(w.committed, f) }
func (w *wtx) afterRollback(f func()) { w.rolledBack = append(w.rolledBack, f) }

func (w *wtx) exec(st *sql.Stmt, args ...any) (sql.Result, error) {
	return w.tx.StmtContext(w.ctx, st).ExecContext(w.ctx, args...)
}

func (w *wtx) row(st *sql.Stmt, args ...any) *sql.Row {
	return w.tx.StmtContext(w.ctx, st).QueryRowContext(w.ctx, args...)
}

func (w *wtx) query(st *sql.Stmt, args ...any) (*sql.Rows, error) {
	return w.tx.StmtContext(w.ctx, st).QueryContext(w.ctx, args...)
}

// wtx runs fn in a writer transaction. Writer transactions are serialised;
// the fields of Store marked "under wmu" are only touched inside them.
//
// Its time, from the call to the end of the commit, is counted for the
// answer step (latency.go): what a request that stores something waits
// for, the queue for the writer included.
//
// It is on the disk when wtx returns, and all it rests on was before it
// began. The frequent operations use sharedTx (flush.go).
func (s *Store) wtx(ctx context.Context, fn func(*wtx) error) error {
	start := time.Now()
	defer func() { s.lat.observe(s.now(), time.Since(start)) }()
	_, err := s.write(ctx, false, fn)
	return err
}

// write runs fn in a writer transaction, a shared one or not, and returns
// how many shared commits were visible at its end.
func (s *Store) write(ctx context.Context, shared bool, fn func(*wtx) error) (seen uint64, err error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	defer func() { seen = s.wal.made.Load() }()
	if err := s.begin(ctx, shared); err != nil {
		return 0, err
	}
	defer s.known.ended()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	w := &wtx{tx: tx, ctx: ctx, s: s}
	committed := false
	defer func() {
		if committed {
			return
		}
		// fn failed or panicked, or the commit failed: the single writer
		// connection must not stay inside a transaction.
		tx.Rollback()
		for _, f := range w.rolledBack {
			f()
		}
	}()
	if s.pinsWaiting.Load() > 0 {
		if err := w.writePins(); err != nil {
			return 0, err
		}
	}
	if err := fn(w); err != nil {
		return 0, err
	}
	if err := s.commit(tx); err != nil {
		return 0, err
	}
	committed = true
	if w.seq != 0 {
		s.persisted.Store(w.seq)
	}
	for _, f := range w.committed {
		f()
	}
	if w.released > 0 {
		s.limbo = append(s.limbo[:0:0], s.limbo[w.released:]...)
	}
	if len(w.freed) > 0 {
		s.limbo = append(s.limbo, limboEntry{tag: s.guard.advance(), commit: s.wal.made.Load(), exts: w.freed})
	}
	if w.released > 0 || len(w.freed) > 0 {
		s.limboChanged()
	}
	return 0, nil
}

// ----- read generations and limbo -----

// readGuard counts body reads by generation. A free is tagged with the
// generation current at its commit; its blocks may be reused once no read
// of that generation or an older one is running.
type readGuard struct {
	mu     sync.Mutex
	gen    uint64
	active map[uint64]int
	// idle runs when the last read of a generation ends, outside mu.
	idle func()
}

func (g *readGuard) enter() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == nil {
		g.active = map[uint64]int{}
	}
	g.active[g.gen]++
	return g.gen
}

func (g *readGuard) exit(gen uint64) {
	g.mu.Lock()
	last := false
	if g.active[gen]--; g.active[gen] <= 0 {
		delete(g.active, gen)
		last = true
	}
	idle := g.idle
	g.mu.Unlock()
	if last && idle != nil {
		idle()
	}
}

// advance closes the current generation and returns it.
func (g *readGuard) advance() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.gen
	g.gen++
	return t
}

// safe reports whether no read of generation tag or older is running.
func (g *readGuard) safe(tag uint64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for gen := range g.active {
		if gen <= tag {
			return false
		}
	}
	return true
}

type limboEntry struct {
	tag    uint64
	commit uint64 // the shared commits up to the one that freed them
	exts   []extent
}

// releaseLimbo returns to the free index the freed extents no reader can
// still be looking at, once the commit that freed them is on the disk
// (flush.go). Tags and commits grow with each entry, so these are a
// prefix.
func (w *wtx) releaseLimbo() error {
	for _, e := range w.s.limbo[w.released:] {
		if !w.s.guard.safe(e.tag) || !w.s.wal.covers(e.commit) {
			break
		}
		for _, x := range e.exts {
			if err := w.free(x); err != nil {
				return err
			}
		}
		w.released++
	}
	return nil
}

// ----- storing -----

// errSimulatedCrash stops PutItem the way a crash would: nothing after the
// hook point runs, nothing is cleaned up.
var errSimulatedCrash = errors.New("store: simulated crash")

// PutItem stores an item for the given devices, within the quota, as the
// post office stores an envelope sent in one request whose body is
// it.Data. The same item from the same sender again is a repeat while its
// tag is remembered (repeats.go): a success at once, with no check, no
// charge and nothing stored. Another item under the kind, recipient and
// id of one stored is accepted and dropped (Commit). When the cache
// cannot take the item it returns a *FullError, which matches
// ErrCacheFull; an item that can never fit gets ErrTooLarge.
//
// The body goes to the cache area as an upload that is written at once.
// Return notices (KindReturn) are stored inline as PutInline does, without
// caps; new code calls PutInline.
func (s *Store) PutItem(ctx context.Context, it Item, devices [][]byte, q Quota) error {
	if len(devices) == 0 {
		return errors.New("store: item without devices")
	}
	if it.Kind == KindReturn {
		err := s.PutInline(ctx, it, devices, InlineQuota{Domain: q.SenderDomain})
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrRepeat) {
			return nil // no device left to give it to, or given before
		}
		return err
	}
	sum := sha256.Sum256(it.Data)
	if repeat, err := s.IsRepeat(ctx, it.Sender, sum[:]); err != nil || repeat {
		return err
	}
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: it.Sender, Size: int64(len(it.Data)), Quota: q, Expires: time.Unix(it.Expires, 0)})
	if err != nil {
		return err
	}
	if _, err := u.Write(it.Data); err != nil {
		return u.fail(ctx, err)
	}
	err = u.Commit(ctx, Commit{Kind: it.Kind, ID: it.ID, Address: it.Address, Expires: it.Expires, Devices: devices, Discard: it.Discard, Sum: sum[:], Tags: q.Tags, Meta: it.Meta})
	if errors.Is(err, ErrRepeat) {
		return nil
	}
	return err
}

// maxBody bounds one stored body; the protocol limit with room for framing.
const maxBody = 33 << 20

// PutInline stores a small item in the database, for the devices of the
// address that still exist, within the inline quota. An item from another
// post office (q.Domain set) is remembered like an envelope (repeats.go):
// the same item from that domain again returns ErrRepeat at once, with no
// check and no charge. Another item under the kind, address and id of one
// stored is accepted and dropped, and so is one from another post office
// for an address nobody has or without a device left; for an item of this
// post office that is ErrNotFound. It returns a *FullError over a cap, and
// ErrTooLarge for an item over MaxInline or over the whole reservation. It
// never touches the cache area, so it works while the area is full or
// broken.
func (s *Store) PutInline(ctx context.Context, it Item, devices [][]byte, q InlineQuota) error {
	return s.wtx(ctx, func(w *wtx) error { return w.putInline(it, devices, q) })
}

// putInline is PutInline inside a writer transaction, for operations that
// store an item together with other changes.
func (w *wtx) putInline(it Item, devices [][]byte, q InlineQuota) error {
	s := w.s
	if len(devices) == 0 && q.Domain == "" {
		return errors.New("store: item without devices")
	}
	if it.Kind == KindEnvelope {
		return errors.New("store: envelopes are stored in the cache area")
	}
	if len(it.Data) > MaxInline {
		return fmt.Errorf("%w: inline item of %d bytes is over the %d limit", ErrTooLarge, len(it.Data), MaxInline)
	}
	place, gone, err := w.placeOf(it.Address)
	if err != nil {
		return err
	}
	if gone {
		if q.Domain == "" {
			return ErrNotFound
		}
		devices = nil
	}
	it.Address = place
	var tag []byte
	party := tagParty{allow: q.DomainItems}
	if q.Domain != "" {
		party.key = s.party(partyNotices, q.Domain)
		tag = s.repeatTag(q.Domain, noticeSum(it))
		if repeat, err := w.repeated(tag); err != nil || repeat {
			if err != nil {
				return err
			}
			return ErrRepeat
		}
	}
	charge := int64(len(it.Data)) + inlineOverhead
	if err := w.checkInline(q, charge, s.now()); err != nil {
		return err
	}
	// Accepted and dropped at once, with the charges and the space it
	// holds back of an item stored and picked up.
	drop := func() error {
		if err := w.chargeNotice(q, charge, it.Expires); err != nil {
			return err
		}
		if err := w.rememberNotice(tag, party, it.Expires); err != nil {
			return err
		}
		return w.hold(occupancyKeys(true, false), charge)
	}
	var cur itemMeta
	err = scanMeta(w.row(s.ws.itemByKey, it.Kind, it.Address, it.ID), &cur)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		return drop() // another item under the name of one stored
	}
	present, err := w.presentDevices(it.Address, devices)
	if err != nil {
		return err
	}
	if len(present) == 0 {
		if q.Domain == "" {
			return ErrNotFound
		}
		// Nobody has the address, or no device: neither the answer nor
		// what is left of the post office's cap tells it.
		return drop()
	}
	if err := w.rememberNotice(tag, party, it.Expires); err != nil {
		return err
	}
	ref, seq := w.newRef(), s.nextSeq()
	data := it.Data
	if data == nil {
		data = []byte{}
	}
	if _, err := w.exec(s.ws.itemInsert, it.Kind, it.ID, it.Address, it.Sender, q.Domain, int64(len(it.Data)), charge, it.Expires, data, nil, ref, seq, stateReady, sealV2, false, 0, warningDue(it, s.now())); err != nil {
		return err
	}
	if err := w.addUsage(occupancyKeys(true, false), charge); err != nil {
		return err
	}
	if err := w.chargeNotice(q, charge, it.Expires); err != nil {
		return err
	}
	return w.addPending(it.Kind, it.Address, it.ID, present, seq)
}

// rememberNotice remembers an accepted inline item from another post
// office by its tag (nil for an item of this post office).
func (w *wtx) rememberNotice(tag []byte, p tagParty, expires int64) error {
	if tag == nil {
		return nil
	}
	return w.remember(tag, p, expires)
}

// chargeNotice charges an accepted inline item to the other post office
// that left it, until its expiry.
func (w *wtx) chargeNotice(q InlineQuota, charge, expires int64) error {
	if q.Domain == "" {
		return nil
	}
	if q.Name != "" {
		if err := w.chargeNoticeOf(q.Name, charge, expires); err != nil {
			return err
		}
	}
	return w.chargeNoticeOf(q.Domain, charge, expires)
}

func (w *wtx) chargeNoticeOf(domain string, charge, expires int64) error {
	until := chargeEnd(expires)
	p, err := w.partyCharge(partyNotices, domain, true, until)
	if err != nil {
		return err
	}
	_, err = w.exec(w.s.ws.chargeAdd, p, until, charge, 1)
	return err
}

// checkInline applies the inline reservation (what is stored, and what
// left since the last full hour) and the cap per other post office (the
// items it left whose expiry has not passed). Its refusals all name the
// same wait: only post offices send these items, and they keep refused
// ones in their outbox.
func (w *wtx) checkInline(q InlineQuota, charge int64, now time.Time) error {
	if q.Bytes > 0 {
		if charge > q.Bytes {
			return ErrTooLarge
		}
		var full *FullError
		if err := checkTotal(w, ScopeTotal, "i", q.Bytes, charge, now); errors.As(err, &full) {
			return &FullError{Scope: ScopeTotal, RetryAfter: inlineRetry}
		} else if err != nil {
			return err
		}
	}
	if q.DomainItems > 0 && q.Domain != "" {
		p, err := w.s.chargedParty(w, partyNotices, q.Domain, true)
		if err != nil {
			return err
		}
		_, n, err := w.chargeSum(p, now.Unix())
		if err != nil {
			return err
		}
		if n >= q.DomainItems {
			return &FullError{Scope: ScopeDomain, RetryAfter: inlineRetry}
		}
		if q.Name != "" {
			p, err := w.s.chargedParty(w, partyNotices, q.Name, true)
			if err != nil {
				return err
			}
			_, own, err := w.chargeSum(p, now.Unix())
			if err != nil {
				return err
			}
			if own > 0 && float64(own+1) > nameLimit(q.DomainItems, n-own, 1) {
				return &FullError{Scope: ScopeDomain, RetryAfter: inlineRetry}
			}
		}
	}
	return nil
}

// newRef returns a ref no item has had while the store is open: a reader
// may still hold the ref of an item deleted a moment ago.
func (w *wtx) newRef() int64 { return w.s.newRef() }

func (s *Store) newRef() int64 { return s.refs.Add(1) }

// presentDevices keeps the devices that still belong to the address. An
// address this store has no record of (items of tests and of components
// that keep their own addresses) keeps all of them.
func (w *wtx) presentDevices(address string, devices [][]byte) ([][]byte, error) {
	rows, err := w.query(w.s.ws.devicesOfAddress, address)
	if err != nil {
		return nil, err
	}
	known := false
	have := map[string]bool{}
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		known = true
		if id != nil {
			have[string(id)] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !known {
		return devices, nil
	}
	out := make([][]byte, 0, len(devices))
	for _, d := range devices {
		if have[string(d)] {
			out = append(out, d)
		}
	}
	return out, nil
}

func (w *wtx) addPending(kind, address string, id []byte, devices [][]byte, seq int64) error {
	for _, d := range devices {
		if _, err := w.exec(w.s.ws.pendingInsert, kind, address, id, d, seq); err != nil {
			return err
		}
	}
	return nil
}

// nextSeq returns the next delivery order number. It grows in commit order
// (writer transactions are serialised), so a device that has seen seq n
// has seen every item committed before it.
func (s *Store) nextSeq() int64 {
	s.lastSeq = max(s.lastSeq+1, time.Now().UnixNano())
	return s.lastSeq
}

// abortPut removes a reservation whose body was not committed. No reader
// can have seen it, so its extents go straight back to the free index.
func (s *Store) abortPut(ctx context.Context, ref int64) error {
	defer s.unclaim(ref)
	return s.wtx(ctx, func(w *wtx) error { return w.dropUnready(ref) })
}

// dropUnready deletes an upload that was never accepted (state "writing"
// or "uploading"): no reader can have seen it, so its extents are free at
// once, and so is its room in every limit.
func (w *wtx) dropUnready(ref int64) error {
	m, ok, err := w.removeUnready(ref)
	if err != nil || !ok {
		return err
	}
	if err := w.subUsage(occupancyKeys(false, m.remote), m.charge); err != nil {
		return err
	}
	return w.subUsage(w.s.reservationKeys(m.sender, m.domain, m.remote), m.charge)
}

// dropAccepted deletes an upload that was accepted and is not kept (a
// repeat, or an envelope the recipient does not want; see Commit) once
// accept has charged it. Its extents are free at once; the cache-wide
// limits count it until the next full hour, like any accepted item that
// leaves.
func (w *wtx) dropAccepted(ref int64) error {
	m, ok, err := w.removeUnready(ref)
	if err != nil || !ok {
		return err
	}
	return w.leave(m)
}

// removeUnready deletes the row and the extents of an upload.
func (w *wtx) removeUnready(ref int64) (itemMeta, bool, error) {
	var m itemMeta
	err := scanMeta(w.row(w.s.ws.itemByRef, ref), &m)
	if errors.Is(err, sql.ErrNoRows) {
		return m, false, nil
	}
	if err != nil || (m.state != stateWriting && m.state != stateUploading) {
		return m, false, err
	}
	exts, err := w.extentsOf(ref)
	if err != nil {
		return m, false, err
	}
	if _, err := w.exec(w.s.ws.extentsDelete, ref); err != nil {
		return m, false, err
	}
	for _, e := range exts {
		if err := w.free(e); err != nil {
			return m, false, err
		}
	}
	if _, err := w.exec(w.s.ws.itemDelete, ref); err != nil {
		return m, false, err
	}
	return m, true, nil
}

func (w *wtx) extentsOf(ref int64) ([]extent, error) {
	rows, err := w.query(w.s.ws.extentsOf, ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []extent
	for rows.Next() {
		var e extent
		if err := rows.Scan(&e.off, &e.len); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// checkQuota applies the fair shares and the cache-wide limits (charges.go).
func (s *Store) checkQuota(db quotaDB, q Quota, sender, domain string, charge int64, now time.Time) error {
	total := s.capacity()
	if q.Total > 0 && q.Total < total {
		total = q.Total
	}
	// Above a limit on its own, the item could never be stored: waiting
	// would not help the sender.
	if charge > total || (q.SenderShare > 0 && sender != "" && charge > q.SenderShare) ||
		(q.DomainShare > 0 && domain != "" && charge > q.DomainShare) ||
		(q.Remote && q.RemoteShare > 0 && charge > q.RemoteShare) {
		return ErrTooLarge
	}
	// The shares first: when one is full, its wait is the one that counts.
	if q.SenderShare > 0 && sender != "" {
		party, resKey, err := s.senderParty(db, sender, domain, q.Remote)
		if err != nil {
			return err
		}
		if err := checkShare(db, ScopeSender, party, resKey, q.SenderShare, charge, now); err != nil {
			return err
		}
	}
	if q.DomainShare > 0 && domain != "" {
		party, err := s.chargedParty(db, partyDomain, domain, q.Remote)
		if err != nil {
			return err
		}
		if err := checkShare(db, ScopeDomain, party, "d:"+domain, q.DomainShare, charge, now); err != nil {
			return err
		}
		if name := suffixName(sender, domain); q.Remote && name != "" {
			if err := s.checkName(db, name, domain, party, q.DomainShare, charge, now); err != nil {
				return err
			}
		}
	}
	if err := checkTotal(db, ScopeTotal, "*", total, charge, now); err != nil {
		return err
	}
	if q.Remote && q.RemoteShare > 0 {
		return checkTotal(db, ScopeRemote, "r", q.RemoteShare, charge, now)
	}
	return nil
}

// ----- picking up -----

// PendingPage returns, without bodies, the items a device has not
// acknowledged, in delivery order after the given seq: at most maxItems,
// and no more than maxBytes of bodies unless the first item alone is larger.
func (s *Store) PendingPage(ctx context.Context, deviceID []byte, after int64, maxItems int, maxBytes int64) ([]Item, error) {
	rows, err := s.rs.pendingPage.QueryContext(ctx, deviceID, after, maxItems)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	var total int64
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.Seq, &it.ref, &it.Kind, &it.ID, &it.Address, &it.Sender, &it.Size, &it.Expires, &it.Meta); err != nil {
			return nil, err
		}
		if len(out) > 0 && total+it.Size > maxBytes {
			break
		}
		total += it.Size
		out = append(out, it)
	}
	return out, rows.Err()
}

// LoadBody reads the body of an item returned by PendingPage into it.Data.
// It returns ErrNotFound if the item left the cache meanwhile, or if its
// body cannot be read back; such an item is marked lost and its sender gets
// a return.
func (s *Store) LoadBody(ctx context.Context, it *Item) error {
	// The read generation, entered before the item is looked up, keeps
	// its blocks from reuse until the read ends, even if the item is
	// deleted meanwhile. So the database read ends before the body is
	// read, and no read connection waits on the disk.
	gen := s.guard.enter()
	defer s.guard.exit(gen)
	src, err := s.bodySource(ctx, it.ref)
	if err != nil {
		return err
	}
	if src.state != stateReady || src.kind != it.Kind || !bytes.Equal(src.id, it.ID) {
		return ErrNotFound
	}
	if src.key == nil {
		it.Data = src.data
		return nil
	}
	if s.testHook != nil {
		s.testHook("read")
	}
	sl, err := newSealer(src.seal, src.key, it.ref, src.kind, src.id)
	if err != nil {
		return err
	}
	s.area.pace((src.size + ChunkSize - 1) / ChunkSize)
	body, err := readBody(s.area.f, src.exts, src.size, sl)
	if errors.Is(err, ErrBodyDamaged) {
		// Marked lost in the background: a device's read never waits
		// for the writer.
		s.markLostLater(it.ref)
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	it.Data = body
	return nil
}

// bodySource is where and how the body of an item is stored.
type bodySource struct {
	state   int
	key, id []byte
	data    []byte // inline items
	size    int64
	kind    string
	seal    int
	exts    []extent
}

// bodySource looks up an item and its extents in one read transaction.
func (s *Store) bodySource(ctx context.Context, ref int64) (bodySource, error) {
	var src bodySource
	tx, err := s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return src, err
	}
	defer tx.Rollback()
	err = tx.StmtContext(ctx, s.rs.itemBody).QueryRowContext(ctx, ref).Scan(&src.state, &src.key, &src.data, &src.size, &src.kind, &src.id, &src.seal)
	if errors.Is(err, sql.ErrNoRows) {
		return src, ErrNotFound
	}
	if err != nil || src.key == nil {
		return src, err
	}
	rows, err := tx.StmtContext(ctx, s.rs.extentsOf).QueryContext(ctx, ref)
	if err != nil {
		return src, err
	}
	defer rows.Close()
	for rows.Next() {
		var e extent
		if err := rows.Scan(&e.off, &e.len); err != nil {
			return src, err
		}
		src.exts = append(src.exts, e)
	}
	return src, rows.Err()
}

// PendingFor returns the items a device has not acknowledged yet, with
// their bodies: at most limit items and about 64 MiB.
func (s *Store) PendingFor(ctx context.Context, deviceID []byte, limit int) ([]Item, error) {
	page, err := s.PendingPage(ctx, deviceID, 0, limit, 64<<20)
	if err != nil {
		return nil, err
	}
	out := page[:0]
	for _, it := range page {
		err := s.LoadBody(ctx, &it)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, nil
}

// Ack records that a device has stored an item. The item is deleted, and
// its blocks freed, once no device is waiting for it. Acknowledging an
// unknown item is a no-op.
//
// Only an item handed to that device counts: the device's own pending row
// names the item, so an acknowledgement can never touch an item of another
// address or one the device was not given.
func (s *Store) Ack(ctx context.Context, kind string, id, deviceID []byte) error {
	return s.AckMany(ctx, []AckRef{{Kind: kind, ID: id, Device: deviceID}})
}

// AckRef is an item a device acknowledges.
type AckRef struct {
	Kind   string
	ID     []byte
	Device []byte
}

// AckMany records acknowledgements, of any devices, in one writer
// transaction, as Ack does each.
func (s *Store) AckMany(ctx context.Context, acks []AckRef) error {
	if len(acks) == 0 {
		return nil
	}
	return s.sharedTx(ctx, func(w *wtx) error {
		if err := w.ackedPast(acks); err != nil {
			return err
		}
		for _, a := range acks {
			if err := w.ack(a.Kind, a.ID, a.Device); err != nil {
				return err
			}
		}
		return nil
	})
}

func (w *wtx) ack(kind string, id, deviceID []byte) error {
	rows, err := w.query(w.s.ws.pendingAddrOf, deviceID, kind, id)
	if err != nil {
		return err
	}
	var addrs []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return err
		}
		addrs = append(addrs, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, address := range addrs {
		if err := w.ackOne(kind, address, id, deviceID); err != nil {
			return err
		}
	}
	return nil
}

// ackOne removes one device from an item and drops the item when no
// device waits for it any more.
func (w *wtx) ackOne(kind, address string, id, deviceID []byte) error {
	s := w.s
	if _, err := w.exec(s.ws.pendingDelete, kind, address, id, deviceID); err != nil {
		return err
	}
	var x int
	err := w.row(s.ws.pendingAny, kind, address, id).Scan(&x)
	if err == nil {
		_, err = w.exec(s.ws.itemAcked, kind, address, id)
		return err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var m itemMeta
	err = scanMeta(w.row(s.ws.itemByKey, kind, address, id), &m)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return w.drop(m)
}

// drop deletes an item; its extents wait in limbo for running readers. The
// cache-wide limits count it until the next full hour (charges.go).
func (w *wtx) drop(m itemMeta) error {
	if m.ref == 0 {
		// Written around the store since it opened: never charged, no
		// extents. Remove it so it cannot stop the sweep.
		if _, err := w.exec(w.s.ws.pendingDropItem, m.kind, m.address, m.id); err != nil {
			return err
		}
		if _, err := w.exec(w.s.ws.itemDeleteKey, m.kind, m.address, m.id); err != nil {
			return err
		}
		w.s.repaired.Add(1)
		return nil
	}
	if !m.inline {
		exts, err := w.extentsOf(m.ref)
		if err != nil {
			return err
		}
		if _, err := w.exec(w.s.ws.extentsDelete, m.ref); err != nil {
			return err
		}
		w.freed = append(w.freed, exts...)
	}
	if _, err := w.exec(w.s.ws.pendingDropItem, m.kind, m.address, m.id); err != nil {
		return err
	}
	if _, err := w.exec(w.s.ws.itemDelete, m.ref); err != nil {
		return err
	}
	return w.leave(m)
}

// markLost takes an item away from its devices and frees its blocks; the
// row stays until the sweep, which sends the sender a return unless some
// device already has the envelope.
func (w *wtx) markLost(m itemMeta) error {
	if !m.inline {
		exts, err := w.extentsOf(m.ref)
		if err != nil {
			return err
		}
		if _, err := w.exec(w.s.ws.extentsDelete, m.ref); err != nil {
			return err
		}
		w.freed = append(w.freed, exts...)
	}
	if _, err := w.exec(w.s.ws.pendingDropItem, m.kind, m.address, m.id); err != nil {
		return err
	}
	_, err := w.exec(w.s.ws.itemMarkLost, m.ref)
	return err
}

// markLostRef marks the item ref lost, if it is still ready.
func (w *wtx) markLostRef(ref int64) error {
	var m itemMeta
	err := scanMeta(w.row(w.s.ws.itemByRef, ref), &m)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil || m.state != stateReady {
		return err
	}
	return w.markLost(m)
}

// dropDevice removes a device from every item waiting for it. Items no
// other device waits for are marked lost: unless a device already took
// them, their senders get a return and can send again to the current
// devices.
func (w *wtx) dropDevice(device []byte) error {
	rows, err := w.query(w.s.ws.pendingOfDevice, device)
	if err != nil {
		return err
	}
	type key struct {
		kind, address string
		id            []byte
	}
	var keys []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.kind, &k.address, &k.id); err != nil {
			rows.Close()
			return err
		}
		keys = append(keys, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := w.exec(w.s.ws.pendingDeviceDelete, device); err != nil {
		return err
	}
	for _, k := range keys {
		var x int
		err := w.row(w.s.ws.pendingAny, k.kind, k.address, k.id).Scan(&x)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var m itemMeta
		err = scanMeta(w.row(w.s.ws.itemByKey, k.kind, k.address, k.id), &m)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if m.state == stateReady {
			if err := w.markLost(m); err != nil {
				return err
			}
		}
	}
	return nil
}

// ----- expiry -----

// ExpireBatch removes at most limit items that expired or were lost, and
// resumable uploads that expired unfinished. For each envelope among them
// that no device picked up, it queues a return to its sender in the outbox
// (see DueReturns) in the same transaction, so no return is lost to a
// crash or a shutdown. It returns those envelopes with the reason, for
// counting. more reports whether the limit was reached.
func (s *Store) ExpireBatch(ctx context.Context, now time.Time, limit int) (unpicked []Item, more bool, err error) {
	err = s.wtx(ctx, func(w *wtx) error {
		unpicked, more = nil, false
		// Bodies found damaged since are lost now, so this batch returns
		// them.
		if err := w.markPendingLost(); err != nil {
			return err
		}
		var batch []itemMeta
		var reasons []string
		busy := 0
		for _, q := range []struct {
			st     *sql.Stmt
			args   []any
			reason string
		}{
			{s.ws.lostBatch, []any{limit}, ReasonLost},
			{s.ws.expiredBatch, []any{now.Unix(), limit}, ReasonExpired},
			{s.ws.uploadsExpired, []any{now.Unix(), limit}, ""},
		} {
			if len(batch) >= limit {
				break
			}
			q.args[len(q.args)-1] = limit - len(batch)
			rows, err := w.query(q.st, q.args...)
			if err != nil {
				return err
			}
			for rows.Next() {
				var m itemMeta
				if err := scanMeta(rows, &m); err != nil {
					rows.Close()
					return err
				}
				if m.state == stateUploading && !w.claimForDelete(m.ref) {
					busy++ // a request is writing it; the next batch takes it
					continue
				}
				batch = append(batch, m)
				reasons = append(reasons, q.reason)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		for i, m := range batch {
			if m.state == stateUploading {
				if err := w.dropUnready(m.ref); err != nil {
					return err
				}
				continue
			}
			if err := w.drop(m); err != nil {
				return err
			}
			if m.kind == KindEnvelope && !m.acked {
				unpicked = append(unpicked, Item{Kind: m.kind, ID: m.id, Address: m.address, Sender: m.sender, Size: m.size, Expires: m.expires, Reason: reasons[i]})
				if m.sender != "" {
					if err := w.queueReturn(m, reasons[i], now); err != nil {
						return err
					}
				}
			}
		}
		more = len(batch)+busy >= limit && len(batch) > 0
		return nil
	})
	return unpicked, more, err
}

// queueReturn puts the return for an envelope that left unpicked into the
// outbox, in the same transaction that removes the envelope, so each
// envelope queues one return. The outbox row does not name the recipient.
//
// A sender of this post office is named by the first address the person had
// here; the return goes to the one they have now (change.go). There is none
// for a sender who deleted the address since.
func (w *wtx) queueReturn(m itemMeta, reason string, now time.Time) error {
	sender := m.sender
	if !m.remote {
		var gone bool
		var err error
		if sender, gone, err = w.placeOf(m.sender); err != nil || gone {
			return err
		}
	}
	domain := domainOf(sender)
	if _, err := w.exec(w.s.ws.outboxInsert, m.id, sender, domain, reason, now.Unix(), returnUntil(m.expires, now)); err != nil {
		return err
	}
	return w.queueDomain(domain, now)
}

// Expired removes every item past its expiry (and every lost item) and
// returns the envelopes that no device picked up, so the caller can send
// returns. It works in bounded batches.
func (s *Store) Expired(ctx context.Context, now time.Time) ([]Item, error) {
	var all []Item
	for {
		batch, more, err := s.ExpireBatch(ctx, now, 512)
		all = append(all, batch...)
		if err != nil || !more {
			return all, err
		}
	}
}

// ----- state -----

// capacity is the number of bytes items may be charged. Under wmu.
func (s *Store) capacity() int64 { return s.target - areaHeader }

// CacheUsed returns the bytes items in the cache area take now.
func (s *Store) CacheUsed(ctx context.Context) (int64, error) {
	var b, n int64
	err := s.rs.usageGet.QueryRowContext(ctx, "*").Scan(&b, &n)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return b + s.memUse("*"), err
}

// Stats describes the cache in aggregate.
type Stats struct {
	AreaBytes   int64            // size of the area file on disk
	Capacity    int64            // bytes items may be charged
	Used        int64            // bytes items in the area take now
	Items       int64            // items in the area
	Charged     int64            // bytes of envelopes accepted whose charges have not ended (the shares count these)
	Held        int64            // bytes that left the area since the last full hour (the cache-wide limits count these too)
	Repeats     int64            // repeat tags held: envelopes and notices accepted or passed on whose charges have not ended
	RepeatsBy   map[string]int64 // repeat tags per class: "local" senders, "remote" post offices, "notices"
	Evicted     int64            // repeat tags pushed out over a bound since the store opened
	InlineBytes int64            // bytes charged to inline items (returns, alerts)
	InlineItems int64            // inline items
	Repaired    int64            // rows written around the store that it repaired or removed
	FreeBytes   int64            // bytes in the free index
	FreeRuns    int64            // runs in the free index
	LargestFree int64            // largest free run
	LimboBytes  int64            // freed bytes waiting for readers
	Writing     int64            // bodies being written now
}

// Stats returns aggregate figures of the cache. It scans the free index,
// so it is for metrics, not for hot paths.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	s.wmu.Lock()
	st.AreaBytes = s.size
	st.Capacity = s.capacity()
	for _, e := range s.limbo {
		for _, x := range e.exts {
			st.LimboBytes += x.len
		}
	}
	s.wmu.Unlock()
	taken, writing := s.memStats()
	st.Writing = int64(writing)
	st.Used += s.memUse("*")
	st.Repaired = s.repaired.Load()
	err := s.rs.usageGet.QueryRowContext(ctx, "*").Scan(&st.Used, &st.Items)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, err
	}
	err = s.rs.usageGet.QueryRowContext(ctx, "i").Scan(&st.InlineBytes, &st.InlineItems)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, err
	}
	now := s.now().Unix()
	var n int64
	if err := s.rs.chargeSum.QueryRowContext(ctx, partyAll, now).Scan(&st.Charged, &n); err != nil {
		return st, err
	}
	if err := s.rs.heldSum.QueryRowContext(ctx, "*", now).Scan(&st.Held); err != nil {
		return st, err
	}
	var b int64
	st.RepeatsBy = map[string]int64{}
	for c, name := range map[byte]string{partySender: "local", partyDomain: "remote", partyNotices: "notices"} {
		var n int64
		err = s.rs.usageGet.QueryRowContext(ctx, classKey(c)).Scan(&b, &n)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return st, err
		}
		st.RepeatsBy[name] = n
		st.Repeats += n
	}
	st.Evicted = s.repeatsEvicted.Load()
	err = s.rdb.QueryRowContext(ctx, `SELECT COALESCE(SUM(len), 0), COUNT(*), COALESCE(MAX(len), 0) FROM cache_free`).Scan(&st.FreeBytes, &st.FreeRuns, &st.LargestFree)
	// What uploads in memory hold is listed free until they are persisted.
	st.FreeBytes -= taken
	return st, err
}

// Healthy returns an error if the store can no longer store safely.
func (s *Store) Healthy() error {
	if err := s.area.sync.Broken(); err != nil {
		return err
	}
	return s.wal.Broken()
}

// Maintain returns freed space to the free index, removes reservations
// left by failed cleanups, after the operator shrank the cache cuts the
// area file once its tail is empty, deletes charges and repeat tags whose
// time has passed, and about once a minute empties the write-ahead log
// (truncateWAL). It runs from the periodic sweep.
func (s *Store) Maintain(ctx context.Context) error {
	s.kickAll()
	if err := s.maintainCache(ctx); err != nil {
		return err
	}
	if err := s.expireCharges(ctx); err != nil {
		return err
	}
	if err := s.expireRepeats(ctx); err != nil {
		return err
	}
	return s.truncateWAL(ctx, false)
}

// walEvery is how often Maintain empties the write-ahead log.
const walEvery = time.Minute

// truncateWAL copies the write-ahead log into the database and empties the
// log file. The database overwrites deleted rows (secure_delete), but the
// log keeps older images of the pages they were on, with the keys of
// envelopes that have left, until it is emptied. If readers hold old
// pages, it gives up after a moment and the next call tries again.
func (s *Store) truncateWAL(ctx context.Context, force bool) error {
	start := time.Now()
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if !force && time.Since(s.walTruncated) < walEvery {
		return nil
	}
	// A writer may wait for it as for another writer: its time counts
	// for the answer step too.
	defer func() { s.lat.observe(s.now(), time.Since(start)) }()
	if err := s.begin(ctx, false); err != nil {
		return err
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout = 200`); err != nil {
		return err
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), `PRAGMA busy_timeout = 10000`)
	var busy, frames, done int
	if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &done); err != nil {
		return err
	}
	if busy == 0 {
		s.walTruncated = time.Now()
	}
	return nil
}

func (s *Store) maintainCache(ctx context.Context) error {
	return s.wtx(ctx, func(w *wtx) error {
		if err := w.releaseLimbo(); err != nil {
			return err
		}
		rows, err := w.query(s.ws.writingRefs)
		if err != nil {
			return err
		}
		var stale []int64
		for rows.Next() {
			var ref int64
			if err := rows.Scan(&ref); err != nil {
				rows.Close()
				return err
			}
			if !s.busy(ref) {
				stale = append(stale, ref)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, ref := range stale {
			if err := w.dropUnready(ref); err != nil {
				return err
			}
		}
		if _, err := w.exec(s.ws.uploadsDoneExpire, s.now().Unix(), chargeBatch); err != nil {
			return err
		}
		return w.shrinkFile()
	})
}

// shrinkFile cuts the area file down to the target once no extent, in use
// or in limbo, lies beyond it.
func (w *wtx) shrinkFile() error {
	s := w.s
	if s.size <= s.target {
		return nil
	}
	for _, e := range s.limbo[w.released:] {
		for _, x := range e.exts {
			if x.end() > s.target {
				return nil
			}
		}
	}
	var off, l int64
	err := w.row(s.ws.extentLastBefore, s.target).Scan(&off, &l)
	if err == nil && off+l > s.target {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	err = w.row(s.ws.extentFrom, s.target).Scan(&off)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err := s.area.truncate(s.target); err != nil {
		return fmt.Errorf("store: shrink cache area: %w", err)
	}
	s.size = s.target
	return nil
}
