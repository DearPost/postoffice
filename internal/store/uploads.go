package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Uploads: bodies stream into the cache area as they arrive.
//
// BeginUpload reserves the extents for the declared size and counts them
// in the sender's shares at once, so what a sender holds in reservations
// counts like what it had accepted. It does so in memory, without the
// database writer (reserve.go). Upload.Write seals each chunk of
// ChunkSize as soon as it is complete and writes it to its place, so an
// upload holds one chunk of memory however large its body is and however
// slowly it arrives. Upload.Commit makes the body durable, persists the
// reservation and gives the body to the recipient's devices in one
// transaction (or drops it, for an envelope the recipient does not want),
// so the sender is answered only once the envelope is on stable storage.
// From then on the envelope is charged to its sender and domain until its
// expiry, whatever becomes of it (charges.go).
//
// A resumable upload (UploadSpec.Resumable) is persisted at once and kept
// across requests and restarts in state "uploading" until it completes or
// expires; Sync records how much of it is durable, and ResumeUpload
// continues from there. It holds room only for what arrived: Reserve takes
// the room of a part before the part is read, and Sync gives back what the
// part did not fill. So an upload its sender has left takes no room from
// anyone, and may wait a day for the rest.

// Errors of uploads.
var (
	// ErrBusy means a request is writing the upload right now.
	ErrBusy = errors.New("store: upload busy")
	// ErrIncomplete means a body was committed before all of it arrived,
	// or more arrived than was declared.
	ErrIncomplete = errors.New("store: body does not have the declared size")
	// ErrUploads means the sender has UploadSpec.Open unfinished uploads.
	ErrUploads = errors.New("store: too many unfinished uploads")
)

// UploadSpec describes a body about to stream into the cache.
type UploadSpec struct {
	Sender string // charged for the reservation
	Size   int64  // exact length of the body
	Quota  Quota
	// Resumable keeps the upload, under ID, across requests and restarts
	// until Expires; Meta is the caller's description of it.
	Resumable bool
	ID        []byte
	Expires   time.Time
	Meta      []byte
	Open      int // most unfinished resumable uploads of the sender, this one included; 0: any number
	// Reserved, if set, is called once the room is reserved in memory,
	// before anything is written to the database: what took as long as
	// the size is done, and the database writer comes next.
	Reserved func()
}

// Upload is a body being written into the cache area. It is used by one
// goroutine at a time.
type Upload struct {
	s       *Store
	res     *memRes // the reservation, or that of the part being written, while it is only in memory
	ref     int64
	size    int64
	exts    []extent
	sl      *sealer
	off     int64  // plaintext bytes sealed and written
	buf     []byte // the current chunk, not complete yet
	written int64  // durable bytes of a resumable upload, as recorded
	synced  int64  // bytes made durable in the area (MakeDurable)
	sender  string
	domain  string
	remote  bool
	meta    []byte
	expires int64
	resum   bool
	closed  bool
}

// ChargeOf is what a body of size bytes takes in the cache, and what it is
// charged to its shares: its sealed size in whole blocks.
func ChargeOf(size int64) int64 { return roundUp(sealedLen(int(size)), blockSize) }

// roomFor is what the first end bytes of a body of size bytes take: the
// whole body, or the whole chunks in them, which alone are written.
func roomFor(end, size int64) int64 {
	if end >= size {
		return ChargeOf(size)
	}
	return roundUp(end/ChunkSize*(ChunkSize+sealTag), blockSize)
}

func extentsLen(exts []extent) (n int64) {
	for _, e := range exts {
		n += e.len
	}
	return n
}

// BeginUpload reserves room for a body of spec.Size bytes and charges it to
// the sender at once; for a resumable upload it only checks that there is
// room now and takes one block, and Reserve takes the room of each part. It
// returns a *FullError when the cache or a share cannot take it now,
// ErrTooLarge when it never can, and ErrAreaBroken when the area cannot
// store safely. The caller must end the upload with Commit, Discard or, for
// a resumable upload, Close.
//
// A one-request upload is reserved in memory, without the database
// writer, so a request may begin it before its body is read. A resumable
// upload is also written to the database before BeginUpload returns, or
// ErrUploads if the sender has spec.Open of them.
func (s *Store) BeginUpload(ctx context.Context, spec UploadSpec) (*Upload, error) {
	if err := s.Healthy(); err != nil {
		return nil, err
	}
	if spec.Size < 0 || spec.Size > maxBody {
		return nil, fmt.Errorf("%w: body of %d bytes is over the %d limit", ErrTooLarge, spec.Size, maxBody)
	}
	if spec.Resumable && (len(spec.ID) == 0 || spec.Expires.IsZero()) {
		return nil, errors.New("store: a resumable upload needs an id and an expiry")
	}
	q := spec.Quota
	res := &memRes{
		kind: KindUpload, sender: spec.Sender, domain: q.SenderDomain,
		id: spec.ID, key: make([]byte, bodyKey), meta: spec.Meta,
		size: spec.Size, charge: ChargeOf(spec.Size), state: stateUploading, remote: q.Remote,
	}
	if res.domain == "" {
		res.domain = domainOf(spec.Sender)
	}
	if _, err := rand.Read(res.key); err != nil {
		return nil, err
	}
	need := res.charge
	if spec.Resumable {
		res.charge = blockSize
	} else {
		// A one-request upload gets its kind and id at Commit; until then
		// it is named by a random id no reader looks for.
		res.id, res.state = make([]byte, 16), stateWriting
		if _, err := rand.Read(res.id); err != nil {
			return nil, err
		}
	}
	if res.meta == nil {
		res.meta = []byte{}
	}
	res.expires = spec.Expires.Unix()
	if spec.Expires.IsZero() {
		res.expires = s.now().Add(dearpost.EnvelopeTTL).Unix()
	}
	res.keys = append(occupancyKeys(false, q.Remote), s.reservationKeys(spec.Sender, res.domain, q.Remote)...)
	res.ref = s.newRef()
	if err := s.reserve(ctx, res, q, need, s.now()); err != nil {
		return nil, err
	}
	u := &Upload{s: s, res: res, ref: res.ref, size: spec.Size, exts: res.exts, sender: spec.Sender, domain: res.domain, remote: res.remote, meta: spec.Meta, expires: res.expires, resum: spec.Resumable}
	if spec.Reserved != nil {
		spec.Reserved()
	}
	if spec.Resumable {
		err := s.wtx(ctx, func(w *wtx) error {
			if spec.Open > 0 {
				// Counted by the writer, so requests at once count each other.
				if n, err := countUploads(ctx, w.tx, spec.Sender); err != nil || n >= spec.Open {
					return cmp.Or(err, ErrUploads)
				}
			}
			return w.persist(res)
		})
		if err != nil {
			s.releaseMem(res)
			return nil, err
		}
		u.res = nil
	}
	var err error
	if u.sl, err = newSealer(sealV2, res.key, u.ref, "", nil); err != nil {
		return nil, errors.Join(err, u.Discard(context.WithoutCancel(ctx)))
	}
	if spec.Size == 0 {
		// The one sealed chunk of an empty body.
		sealed := u.sl.seal(make([]byte, 0, sealTag), 0, true)
		if err := writeAtExtents(s.area.f, u.exts, sealed, 0); err != nil {
			return nil, u.fail(ctx, fmt.Errorf("store: write cache area: %w", err))
		}
	}
	return u, nil
}

// Reserve takes the room for the next n bytes of a resumable upload, in
// memory, before they are read. It returns a *FullError if the cache or a
// share cannot take them now; what arrived before stays. Sync or Commit
// persists what the bytes fill, and Close gives back the rest.
func (u *Upload) Reserve(ctx context.Context, n int64, q Quota) error {
	if u.closed || !u.resum || u.res != nil {
		return errors.New("store: no upload to reserve a part of")
	}
	// An upload begun by an earlier version has all of its room.
	need := roomFor(u.off+n, u.size) - extentsLen(u.exts)
	if need <= 0 {
		return nil
	}
	res := &memRes{ref: u.ref, part: true, first: len(u.exts), sender: u.sender, domain: u.domain, remote: u.remote, charge: need}
	res.keys = append(occupancyKeys(false, u.remote), u.s.reservationKeys(u.sender, u.domain, u.remote)...)
	if err := u.s.reserve(ctx, res, q, need, u.s.now()); err != nil {
		return err
	}
	u.res = res
	u.exts = append(u.exts[:res.first:res.first], res.exts...)
	return nil
}

// fit gives back what the part being written does not fill.
func (u *Upload) fit() {
	if u.res == nil || !u.res.part {
		return
	}
	keep := roomFor(u.off, u.size) - extentsLen(u.exts[:u.res.first])
	u.s.trimMem(u.res, max(keep, 0))
	u.exts = append(u.exts[:u.res.first:u.res.first], u.res.exts...)
	if len(u.res.exts) == 0 {
		u.res = nil
	}
}

// dropPart gives back the room of a part that was not persisted.
func (u *Upload) dropPart() {
	if u.res != nil && u.res.part {
		u.exts = u.exts[:u.res.first]
		u.s.trimMem(u.res, 0)
		u.res = nil
	}
}

// ResumeUpload continues a resumable upload of the sender from what Sync
// recorded. It returns ErrNotFound for an upload that does not exist or is
// not the sender's, and ErrBusy while another request writes it. It only
// reads the database, so a request may resume an upload before its body
// is read.
func (s *Store) ResumeUpload(ctx context.Context, id []byte, sender string) (*Upload, error) {
	if err := s.Healthy(); err != nil {
		return nil, err
	}
	var m itemMeta
	err := scanMeta(s.rs.itemByKeyR.QueryRowContext(ctx, KindUpload, sender, id), &m)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (m.state != stateUploading || m.sender != sender)) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !s.claim(m.ref) {
		return nil, ErrBusy
	}
	// Read it again now that no writer transaction may delete it: one
	// may have just done so.
	u, err := s.openUpload(ctx, m.ref, id, sender)
	if err != nil {
		s.unclaim(m.ref)
		return nil, err
	}
	return u, nil
}

// openUpload reads a resumable upload and its extents in one snapshot.
func (s *Store) openUpload(ctx context.Context, ref int64, id []byte, sender string) (*Upload, error) {
	tx, err := s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var kind, address, who string
	var gotID, key, meta []byte
	var state int
	u := &Upload{s: s, ref: ref, resum: true}
	err = tx.StmtContext(ctx, s.rs.uploadOf).QueryRowContext(ctx, ref).
		Scan(&kind, &address, &gotID, &state, &who, &u.domain, &u.remote, &u.size, &u.written, &u.expires, &key, &meta)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (kind != KindUpload || address != sender || who != sender ||
		state != stateUploading || !bytes.Equal(gotID, id))) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.StmtContext(ctx, s.rs.extentsOf).QueryContext(ctx, ref)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e extent
		if err := rows.Scan(&e.off, &e.len); err != nil {
			rows.Close()
			return nil, err
		}
		u.exts = append(u.exts, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if u.sl, err = newSealer(sealV2, key, ref, "", nil); err != nil {
		return nil, err
	}
	u.off, u.synced, u.sender, u.meta = u.written, u.written, who, meta
	return u, nil
}

// UploadInfo describes a resumable upload.
type UploadInfo struct {
	Size    int64
	Durable int64 // bytes recorded by Sync
	Expires time.Time
	Meta    []byte
	Busy    bool // a request writes it now
}

// UploadInfo returns a resumable upload of the sender, or ErrNotFound.
func (s *Store) UploadInfo(ctx context.Context, id []byte, sender string) (UploadInfo, error) {
	var info UploadInfo
	var ref, expires int64
	var state int
	var who string
	err := s.rdb.QueryRowContext(ctx, `SELECT ref, state, sender, size, written, expires, data FROM items WHERE kind = ? AND address = ? AND id = ?`, KindUpload, sender, id).
		Scan(&ref, &state, &who, &info.Size, &info.Durable, &expires, &info.Meta)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (state != stateUploading || who != sender)) {
		return info, ErrNotFound
	}
	if err != nil {
		return info, err
	}
	info.Expires = time.Unix(expires, 0)
	info.Busy = s.busy(ref)
	return info, nil
}

// DropUpload deletes a resumable upload of the sender. It returns
// ErrNotFound for an upload that does not exist or is not the sender's,
// and ErrBusy while a request writes it.
func (s *Store) DropUpload(ctx context.Context, id []byte, sender string) error {
	return s.wtx(ctx, func(w *wtx) error {
		var m itemMeta
		err := scanMeta(w.row(s.ws.itemByKey, KindUpload, sender, id), &m)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (m.state != stateUploading || m.sender != sender)) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !w.claimForDelete(m.ref) {
			return ErrBusy
		}
		return w.dropUnready(m.ref)
	})
}

// countUploads counts the resumable uploads a sender holds.
func countUploads(ctx context.Context, q rowQuerier, sender string) (n int, err error) {
	err = q.QueryRowContext(ctx, `SELECT COUNT(*) FROM items WHERE kind = '`+KindUpload+`' AND address = ? AND state = 3`, sender).Scan(&n)
	return n, err
}

// Size is the declared length of the body.
func (u *Upload) Size() int64 { return u.size }

// Offset is how many bytes of the body are written: whole chunks, or the
// whole body.
func (u *Upload) Offset() int64 { return u.off }

// Durable is how many bytes of a resumable upload Sync recorded.
func (u *Upload) Durable() int64 { return u.written }

// Meta is the caller's description of a resumable upload.
func (u *Upload) Meta() []byte { return u.meta }

// Expires is when an unfinished resumable upload is dropped.
func (u *Upload) Expires() time.Time { return time.Unix(u.expires, 0) }

// Complete reports whether the whole body is written.
func (u *Upload) Complete() bool { return u.off == u.size && u.buf == nil }

// Write seals and writes the bytes of p after those written before. A
// chunk is written once it is complete; until then its bytes wait in one
// chunk of memory. Bytes past the declared size fail with ErrIncomplete.
func (u *Upload) Write(p []byte) (int, error) {
	if u.closed {
		return 0, errors.New("store: upload closed")
	}
	n := 0
	for len(p) > 0 {
		pending := u.off + int64(len(u.buf))
		if pending >= u.size {
			return n, ErrIncomplete
		}
		if u.buf == nil {
			u.buf = make([]byte, 0, ChunkSize+sealTag)
		}
		k := min(int64(len(p)), ChunkSize-int64(len(u.buf)), u.size-pending)
		u.buf = append(u.buf, p[:k]...)
		p, n = p[k:], n+int(k)
		if err := u.flushChunk(); err != nil {
			return n, err
		}
	}
	return n, nil
}

// flushChunk writes the current chunk once it is complete.
func (u *Upload) flushChunk() error {
	end := u.off + int64(len(u.buf))
	if int64(len(u.buf)) < ChunkSize && end < u.size {
		return nil
	}
	c := u.off / ChunkSize
	if roomFor(end, u.size) > extentsLen(u.exts) {
		return errors.New("store: no room reserved for this part")
	}
	sealed := u.sl.seal(u.buf, c, end == u.size)
	if err := writeAtExtents(u.s.area.f, u.exts, sealed, c*u.sl.stride()); err != nil {
		return fmt.Errorf("store: write cache area: %w", err)
	}
	u.off = end
	u.buf = u.buf[:0]
	if end == u.size {
		u.buf = nil // nothing more comes; drop the memory
	}
	return nil
}

// Rewind forgets the bytes written after the last Sync, as after a request
// whose body did not check out.
func (u *Upload) Rewind() {
	u.off = u.written
	u.synced = min(u.synced, u.off)
	if u.buf != nil {
		u.buf = u.buf[:0]
	}
}

// MakeDurable makes the chunks written so far durable in the area,
// without the database writer: it takes as long as they are large. Sync
// and Commit then do not sync them again.
func (u *Upload) MakeDurable(ctx context.Context) error {
	if u.closed {
		return errors.New("store: upload closed")
	}
	if u.synced == u.off {
		return u.s.area.sync.Broken()
	}
	if err := u.s.area.sync.Sync(); err != nil {
		return err
	}
	u.synced = u.off
	return nil
}

// Sync makes the whole chunks written so far durable and records them, so
// a resumed upload continues after them.
func (u *Upload) Sync(ctx context.Context) error {
	if !u.resum {
		return errors.New("store: only a resumable upload is synced")
	}
	if u.off == u.written {
		u.dropPart()
		return nil
	}
	if err := u.MakeDurable(ctx); err != nil {
		return err
	}
	u.fit()
	err := u.s.wtx(context.WithoutCancel(ctx), func(w *wtx) error {
		if u.res != nil {
			if err := w.persist(u.res); err != nil {
				return err
			}
		}
		_, err := w.tx.ExecContext(w.ctx, `UPDATE items SET written = ? WHERE ref = ? AND state = 3`, u.off, u.ref)
		return err
	})
	if err == nil {
		u.written = u.off
		u.res = nil
	}
	return err
}

// Close ends this request's use of a resumable upload; what Sync did not
// record is forgotten. The upload stays for ResumeUpload until it expires.
// Closing a one-request upload discards it.
func (u *Upload) Close() error {
	if u.closed {
		return nil
	}
	if !u.resum {
		return u.Discard(context.Background())
	}
	u.closed = true
	u.buf = nil
	u.dropPart()
	u.s.unclaim(u.ref)
	return nil
}

// Discard deletes the upload and returns its room.
func (u *Upload) Discard(ctx context.Context) error {
	if u.closed {
		return nil
	}
	u.closed = true
	u.buf = nil
	u.dropPart()
	if u.res != nil {
		u.s.releaseMem(u.res)
		return nil
	}
	return u.s.abortPut(context.WithoutCancel(ctx), u.ref)
}

// fail discards the upload after err and returns err.
func (u *Upload) fail(ctx context.Context, err error) error {
	if derr := u.Discard(ctx); derr != nil {
		return errors.Join(err, derr)
	}
	return err
}

// ReadAll reads the complete body back from the area: one buffer of the
// sealed size.
func (u *Upload) ReadAll() ([]byte, error) {
	if !u.Complete() {
		return nil, ErrIncomplete
	}
	u.s.area.pace((u.size + ChunkSize - 1) / ChunkSize)
	return readBody(u.s.area.f, u.exts, u.size, u.sl)
}

// Reader streams the complete body back from the area, one chunk of
// memory at a time.
func (u *Upload) Reader() (io.Reader, error) {
	if !u.Complete() {
		return nil, ErrIncomplete
	}
	return &chunkReader{f: u.s.area.f, exts: u.exts, sl: u.sl, size: u.size, pace: u.s.area.pace}, nil
}

// Commit describes what a complete upload becomes.
type Commit struct {
	Kind    string
	ID      []byte
	Address string
	Expires int64 // Unix time
	Devices [][]byte
	// Discard drops the body once it is durable instead of giving it to
	// the devices: the sender is answered as for any other envelope.
	Discard bool
	// Sum is the SHA-256 the sender declared for the envelope: the body
	// hash of its request, or the sha256 of its resumable upload. The
	// envelope is remembered by it, with its sender, until its charge
	// ends (repeats.go).
	Sum []byte
	// Tags is the most repeat tags the envelope's party keeps (its sender,
	// or its sending domain for a sender of another post office; see
	// Quota.Tags); 0: only the bound of its class.
	Tags int64
	// Meta is kept with the item for its devices (Item.Meta).
	Meta []byte
	// NoReturn keeps the item from ever being returned to its sender, as
	// for old email (PROTOCOL.md, section 12.6): it is charged to its
	// sender like any envelope, but stored without one.
	NoReturn bool
}

// Commit makes the complete body durable, then stores it for the devices
// of the recipient in one transaction. The envelope is accepted: it is
// charged to its sender and sending domain until c.Expires, and
// remembered as a repeat tag as long, whether it is kept, dropped for a
// block (c.Discard) or lost because its devices left meanwhile.
//
// An envelope the post office remembers (one that IsRepeat missed because
// both copies were in flight at once) is a repeat: this copy is dropped
// without a charge and Commit returns ErrRepeat, to be answered as the
// first was. Another envelope under the kind, recipient and id of an item
// stored (another sender's, or other bytes) is accepted and dropped: an
// id names one envelope for one recipient, and devices discard an id they
// have seen. After ErrRepeat the upload is gone as well; after any other
// error it is discarded, except after a simulated crash in tests.
func (u *Upload) Commit(ctx context.Context, c Commit) error {
	if u.closed {
		return errors.New("store: upload closed")
	}
	if !u.Complete() {
		return u.fail(ctx, ErrIncomplete)
	}
	if !c.Discard && len(c.Devices) == 0 {
		return u.fail(ctx, errors.New("store: item without devices"))
	}
	if len(c.Sum) != sha256.Size {
		return u.fail(ctx, errBadSum)
	}
	s := u.s
	if s.testHook != nil && s.testHook("write") {
		// A crash while the body is written: the bytes may be torn.
		u.closed = true
		return errSimulatedCrash
	}
	// The body is made durable even if the sender went away: a retry of
	// the same envelope is then a no-op.
	wctx := context.WithoutCancel(ctx)
	if err := u.MakeDurable(wctx); err != nil {
		return u.fail(wctx, err)
	}
	if s.testHook != nil && s.testHook("commit") {
		u.closed = true
		return errSimulatedCrash
	}
	tag := s.repeatTag(u.sender, c.Sum)
	repeat := false
	err := u.end(wctx, func(w *wtx) error {
		repeat = false
		if u.res != nil {
			if err := w.persist(u.res); err != nil {
				return err
			}
			w.afterCommit(func() { u.res = nil })
		}
		var m itemMeta
		err := scanMeta(w.row(s.ws.itemByRef, u.ref), &m)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && m.state != stateWriting && m.state != stateUploading) {
			return errors.New("store: reserved item vanished")
		}
		if err != nil {
			return err
		}
		if err := w.uploadDone(u); err != nil {
			return err
		}
		if repeat, err = w.repeated(tag); err != nil || repeat {
			if err != nil {
				return err
			}
			// Never accepted: its room is free again at once, in every
			// limit, as for an upload that broke off.
			return w.dropUnready(u.ref)
		}
		if err := w.accept(m, c.Expires); err != nil {
			return err
		}
		if err := w.remember(tag, s.senderTags(m.sender, m.domain, m.remote, c.Tags), c.Expires); err != nil {
			return err
		}
		// The recipient may have changed the address while the body was
		// written, or deleted it.
		address, gone, err := w.placeOf(c.Address)
		if err != nil {
			return err
		}
		var cur itemMeta
		err = scanMeta(w.row(s.ws.itemByKey, c.Kind, address, c.ID), &cur)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil || c.Discard {
			// Another envelope under the id of one stored for this
			// recipient, or an envelope the recipient does not want:
			// dropped, the same way whoever sent it.
			return w.dropAccepted(u.ref)
		}
		seq := s.nextSeq()
		meta := c.Meta
		if meta == nil {
			meta = []byte{}
		}
		res, err := w.tx.ExecContext(w.ctx, `UPDATE items SET kind = ?, id = ?, address = ?, expires = ?, data = x'', written = 0, state = 1, seq = ?, meta = ?, notice = ?,
			sender = CASE WHEN ? THEN '' ELSE sender END WHERE ref = ? AND state IN (0, 3)`,
			c.Kind, c.ID, address, c.Expires, seq, meta, s.lettersDue(c.Kind), c.NoReturn, u.ref)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errors.New("store: reserved item vanished")
		}
		// A device may have been removed while the body was written.
		var present [][]byte
		if !gone {
			if present, err = w.presentDevices(address, c.Devices); err != nil {
				return err
			}
		}
		if len(present) == 0 {
			// Every device it was for is gone: the envelope is lost, and
			// the sweep sends its sender a return (section 8.2).
			var m itemMeta
			if err := scanMeta(w.row(s.ws.itemByRef, u.ref), &m); err != nil {
				return err
			}
			return w.markLost(m)
		}
		return w.addPending(c.Kind, address, c.ID, present, seq)
	})
	if err != nil {
		return u.fail(wctx, err)
	}
	u.closed = true
	u.buf = nil
	s.unclaim(u.ref)
	if repeat {
		return ErrRepeat
	}
	return nil
}

// end runs the transaction that ends the upload. One request's upload was
// never in the database before, so it shares the flush. A resumable one
// frees blocks at once that its row on the disk still names: the row must
// not come back.
func (u *Upload) end(ctx context.Context, fn func(*wtx) error) error {
	if u.resum {
		return u.s.wtx(ctx, fn)
	}
	return u.s.sharedTx(ctx, fn)
}

// uploadDone remembers a resumable upload as finished.
func (w *wtx) uploadDone(u *Upload) error {
	if !u.resum {
		return nil
	}
	var id []byte
	if err := w.tx.QueryRowContext(w.ctx, `SELECT id FROM items WHERE ref = ?`, u.ref).Scan(&id); err != nil {
		return err
	}
	_, err := w.exec(w.s.ws.uploadDoneInsert, w.s.uploadTag(u.sender, id), u.expires)
	return err
}

// Finish ends an upload of a sender of this post office whose envelope
// another post office accepted: it is deleted, a resumable one is
// remembered as finished, and the envelope is remembered by sum (as
// Commit.Sum) until the charge of an envelope that expires at expires
// would end, so a retry of it is answered at once without asking the
// other post office again. The tag counts against the sender, which keeps
// at most tags of them (Commit.Tags).
func (u *Upload) Finish(ctx context.Context, sum []byte, expires, tags int64) error {
	if u.closed {
		return nil
	}
	if len(sum) != sha256.Size {
		return u.fail(ctx, errBadSum)
	}
	s := u.s
	u.dropPart()
	tag := s.repeatTag(u.sender, sum)
	err := u.end(context.WithoutCancel(ctx), func(w *wtx) error {
		if err := w.uploadDone(u); err != nil {
			return err
		}
		if err := w.remember(tag, s.senderTags(u.sender, "", false, tags), expires); err != nil {
			return err
		}
		if u.res != nil {
			return nil // never persisted: it leaves memory below
		}
		return w.dropUnready(u.ref)
	})
	u.closed = true
	u.buf = nil
	if u.res != nil {
		s.releaseMem(u.res)
	} else {
		s.unclaim(u.ref)
	}
	return err
}

// Finished uploads are remembered for the rest of their time (24 hours
// from their start in the reference post office) by a keyed hash of their
// sender and id, and the time they are kept to: no sender, no size and no
// id in clear (PROTOCOL.md, section 14). Only their sender can ask.

// UploadDone reports whether the sender's resumable upload finished, and
// until when the post office remembers it.
func (s *Store) UploadDone(ctx context.Context, id []byte, sender string) (time.Time, bool, error) {
	var expires int64
	err := s.rs.uploadDone.QueryRowContext(ctx, s.uploadTag(sender, id), s.now().Unix()).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err == nil {
		err = s.wal.settled()
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return time.Unix(expires, 0), true, nil
}

// MarkUploadDone remembers id as a finished upload of the sender until
// expires: the answer to an upload that is a retry of an envelope
// accepted before, so that asking about it later says done as well.
func (s *Store) MarkUploadDone(ctx context.Context, id []byte, sender string, expires time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		_, err := w.exec(s.ws.uploadDoneInsert, s.uploadTag(sender, id), expires.Unix())
		return err
	})
}

// chunkReader opens a body chunk by chunk.
type chunkReader struct {
	f    io.ReaderAt
	exts []extent
	sl   *sealer
	size int64
	off  int64  // plaintext offset of the next byte to return
	buf  []byte // opened bytes of the current chunk not returned yet
	raw  []byte
	// guard, if set, runs each chunk read: it keeps the blocks from reuse
	// while they are read and fails if the item is gone.
	guard func(read func() error) error
	pace  func(chunks int64) // the area's pace
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		if r.off >= r.size {
			return 0, io.EOF
		}
		if err := r.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	r.off += int64(n)
	return n, nil
}

// next opens the chunk that holds offset r.off and points buf at r.off.
func (r *chunkReader) next() error {
	chunk := r.sl.chunk()
	c := r.off / chunk
	lo := c * chunk
	n := min(chunk, r.size-lo)
	if r.raw == nil {
		r.raw = make([]byte, min(chunk, r.size)+sealTag)
	}
	raw := r.raw[:n+sealTag]
	read := func() error { return readAtExtents(r.f, r.exts, raw, c*r.sl.stride()) }
	if r.pace != nil {
		r.pace(1)
	}
	var err error
	if r.guard != nil {
		err = r.guard(read)
	} else {
		err = read()
	}
	if err != nil {
		return err
	}
	pt, err := r.sl.open(raw, c, lo+n == r.size)
	if err != nil {
		return err
	}
	r.buf = pt[r.off-lo:]
	return nil
}

// ItemReader streams the body of a stored item to a device, one chunk of
// memory at a time, from any offset (section 9.6). Its blocks are kept
// from reuse only while a chunk is read, so a slow device holds no space
// that the cache could give to others.
type ItemReader struct {
	s      *Store
	ctx    context.Context
	ref    int64
	inline *bytes.Reader
	cr     *chunkReader
}

// OpenItem opens the body of an item that waits for the device. It returns
// ErrNotFound if no such item waits for it.
func (s *Store) OpenItem(ctx context.Context, kind string, id, deviceID []byte) (*ItemReader, error) {
	tx, err := s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var ref, size int64
	var state, seal int
	var key, data []byte
	err = tx.StmtContext(ctx, s.rs.itemOfDevice).QueryRowContext(ctx, deviceID, kind, id).Scan(&ref, &state, &key, &data, &size, &seal)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state != stateReady) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r := &ItemReader{s: s, ctx: ctx, ref: ref}
	if key == nil {
		r.inline = bytes.NewReader(data)
		return r, nil
	}
	rows, err := tx.StmtContext(ctx, s.rs.extentsOf).QueryContext(ctx, ref)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var exts []extent
	for rows.Next() {
		var e extent
		if err := rows.Scan(&e.off, &e.len); err != nil {
			return nil, err
		}
		exts = append(exts, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sl, err := newSealer(seal, key, ref, kind, id)
	if err != nil {
		return nil, err
	}
	r.cr = &chunkReader{f: s.area.f, exts: exts, sl: sl, size: size, guard: r.guardRead, pace: s.area.pace}
	return r, nil
}

// guardRead reads a chunk inside a read generation, after checking that
// the item is still there: its blocks cannot be reused until the read
// ends, so a chunk that does not open is damaged, not reused.
func (r *ItemReader) guardRead(read func() error) error {
	gen := r.s.guard.enter()
	defer r.s.guard.exit(gen)
	var state int
	err := r.s.rs.itemState.QueryRowContext(r.ctx, r.ref).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && state != stateReady) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if r.s.testHook != nil {
		r.s.testHook("read")
	}
	return read()
}

// Size is the length of the body.
func (r *ItemReader) Size() int64 {
	if r.inline != nil {
		return r.inline.Size()
	}
	return r.cr.size
}

// From makes the next Read start at off.
func (r *ItemReader) From(off int64) error {
	if off < 0 || off > r.Size() {
		return fmt.Errorf("store: offset %d outside a body of %d bytes", off, r.Size())
	}
	if r.inline != nil {
		_, err := r.inline.Seek(off, io.SeekStart)
		return err
	}
	r.cr.off, r.cr.buf = off, nil
	return nil
}

// Read reads the body. A body that cannot be read back is marked lost (its
// sender gets a return), and Read returns ErrNotFound, as it does when the
// item left the cache meanwhile.
func (r *ItemReader) Read(p []byte) (int, error) {
	if r.inline != nil {
		return r.inline.Read(p)
	}
	n, err := r.cr.Read(p)
	if errors.Is(err, ErrBodyDamaged) {
		r.s.markLostLater(r.ref)
		return n, ErrNotFound
	}
	return n, err
}
