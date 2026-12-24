package office

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Picking up (PROTOCOL.md, section 9.6). Inbox pages and stream messages
// carry envelopes of up to dearpost.MaxInlineItem bytes; larger ones are
// listed by id and size, and the device fetches them with GET /v0/items,
// which streams the body from the cache one chunk at a time and resumes
// from any offset. So no answer holds a large envelope in memory while a
// slow device takes it.

// Page bounds for GET /v0/inbox.
const (
	inboxPageItems = 100
	inboxPageBytes = 1 << 20
)

// Pickups in flight per device: a device needs one or two at a time.
const (
	inboxPerDevice = 2
	itemsPerDevice = 2
)

// itemMem is the memory one item download holds: the opened chunk and the
// sealed one.
const itemMem = 2*store.ChunkSize + 16<<10

// memFor is the memory an inline item takes while it is handled: the
// body read back, the decoded envelope pointing into it, the encoded
// answer, and some framing.
func memFor(size int64) int64 { return 2*size + 4096 }

// handsOut reports whether this office hands items of a kind to devices.
// Items of other kinds (from a component this build does not have) are
// skipped and counted; they leave the cache when they expire.
func handsOut(kind string) bool {
	switch kind {
	case store.KindEnvelope, store.KindReturn, store.KindRebind, store.KindDomain, store.KindAddress, store.KindDevice:
		return true
	}
	return false
}

// listed reports whether a stored item goes to devices by reference.
func listed(s *store.Item) bool {
	return s.Kind == store.KindEnvelope && s.Size > dearpost.MaxInlineItem
}

// loadItem makes the inbox item of a stored one: a large envelope by
// reference, anything else with its body. It returns ok=false if the item
// left the cache meanwhile or is of a kind this office does not hand out.
func (o *Office) loadItem(ctx context.Context, s *store.Item) (dearpost.InboxItem, bool, error) {
	if !handsOut(s.Kind) {
		o.metrics.skippedKinds.Add(1)
		return dearpost.InboxItem{}, false, nil
	}
	if listed(s) {
		it := dearpost.InboxItem{Kind: s.Kind, EnvID: s.ID, Size: uint64(s.Size)}
		if err := decodeLetterMeta(s.Meta, &it); err != nil {
			return dearpost.InboxItem{}, false, err
		}
		return it, true, nil
	}
	err := o.store.LoadBody(ctx, s)
	if errors.Is(err, store.ErrNotFound) {
		return dearpost.InboxItem{}, false, nil
	}
	if err != nil {
		return dearpost.InboxItem{}, false, err
	}
	it := dearpost.InboxItem{Kind: s.Kind}
	switch s.Kind {
	case store.KindEnvelope:
		var e dearpost.Envelope
		e, err = dearpost.ParseEnvelope(s.Data) // points into s.Data
		it.Envelope, it.EnvID, it.Size = &e, s.ID, uint64(s.Size)
		if err == nil {
			err = decodeLetterMeta(s.Meta, &it)
		}
	case store.KindReturn:
		var rn dearpost.ReturnNotice
		err = dearpost.Unmarshal(s.Data, &rn)
		it.Return = &rn
	case store.KindRebind:
		var ra dearpost.RebindAlert
		err = dearpost.Unmarshal(s.Data, &ra)
		it.Rebind = &ra
	case store.KindDomain:
		var da dearpost.DomainAlert
		err = dearpost.Unmarshal(s.Data, &da)
		it.Domain = &da
	case store.KindDevice:
		var da dearpost.DeviceAlert
		err = dearpost.Unmarshal(s.Data, &da)
		it.Device = &da
	case store.KindAddress:
		var n dearpost.AddressNotice
		if err = dearpost.Unmarshal(s.Data, &n); err == nil {
			err = o.fillNotice(ctx, &n, s.Address)
		}
		if errors.Is(err, store.ErrNotFound) {
			return it, false, nil // deleted this moment
		}
		it.Address = &n
	}
	return it, err == nil, err
}

// noticeRoom is the room kept for a notice of a change of address, whose
// record and proof are read only when it is handed out (change.go).
const noticeRoom = 128 << 10

// inlineSize is what an item adds to the memory of a page.
func inlineSize(s *store.Item) int64 {
	if listed(s) {
		return 0
	}
	if s.Kind == store.KindAddress {
		return s.Size + noticeRoom
	}
	return s.Size
}

// inboxScanPages bounds how far one inbox request looks past items of
// kinds it skips.
const inboxScanPages = 8

// selectInbox picks the items of the next inbox page, in delivery order,
// skipping kinds this office does not hand out. more says whether another
// item to hand out waits after them.
func (o *Office) selectInbox(ctx context.Context, deviceID []byte) (sel []store.Item, more bool, err error) {
	var cursor, size int64
	for range inboxScanPages {
		page, err := o.store.PendingPage(ctx, deviceID, cursor, inboxPageItems+1, 1<<62)
		if err != nil {
			return nil, false, err
		}
		if len(page) == 0 {
			return sel, false, nil
		}
		for i := range page {
			s := page[i]
			if !handsOut(s.Kind) {
				o.metrics.skippedKinds.Add(1)
				cursor = s.Seq
				continue
			}
			if len(sel) == inboxPageItems || (len(sel) > 0 && size+inlineSize(&s) > inboxPageBytes) {
				return sel, true, nil
			}
			sel = append(sel, s)
			size += inlineSize(&s)
			cursor = s.Seq
		}
	}
	// Many skipped items in a row: hand out what was found, and say
	// there is more only if something was, so a device never loops.
	return sel, len(sel) > 0, nil
}

// inboxPage loads the first page of a device's items within the memory
// budget. The caller releases the returned hold after writing.
func (o *Office) inboxPage(ctx context.Context, deviceID []byte) ([]dearpost.InboxItem, bool, *memHold, error) {
	page, more, err := o.selectInbox(ctx, deviceID)
	if err != nil {
		return nil, false, nil, err
	}
	var need int64 = 4096
	for i := range page {
		need += memFor(inlineSize(&page[i]))
	}
	held, err := o.pickMem.hold(ctx, need, memWait)
	if err != nil {
		return nil, false, nil, err
	}
	items := make([]dearpost.InboxItem, 0, len(page))
	for i := range page {
		it, ok, err := o.loadItem(ctx, &page[i])
		if err != nil {
			held.release()
			return nil, false, nil, err
		}
		if ok {
			items = append(items, it)
		}
	}
	return items, more, held, nil
}

// pickupSlot takes one of the pickups a device may have in flight.
func (o *Office) pickupSlot(w http.ResponseWriter, key string, limit int64) (func(), bool) {
	if !o.pickups.take(key, 1, limit) {
		retryAfter(w, busyRetry)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "too many pickups at once")
		return nil, false
	}
	return func() { o.pickups.give(key, 1) }, true
}

func (o *Office) handleInbox(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	done, ok := o.pickupSlot(w, "inbox:"+string(a.deviceID), inboxPerDevice)
	if !ok {
		return
	}
	defer done()
	items, more, held, err := o.inboxPage(r.Context(), a.deviceID)
	if errors.Is(err, errBusy) {
		o.refuseBusy(w)
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	defer held.release()
	hint := 64
	for i := range items {
		hint += items[i].SizeHint()
	}
	data, err := dearpost.MarshalAppend(make([]byte, 0, hint), dearpost.InboxResponse{Items: items, More: more})
	if err != nil {
		o.internal(w, err)
		return
	}
	// Only the encoding is needed now.
	items = nil
	held.shrink(int64(len(data)) + 4096)
	w.Header().Set("Content-Type", dearpost.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	fw := newFlowWriter(w, minDeviceRate)
	defer fw.done()
	fw.Write(data)
}

// flowWriter writes an answer under the floors: each write of a chunk must
// finish within readIdle, and the whole at the minimum rate on average
// after readIdle. A device that stops taking the answer is cut off.
type flowWriter struct {
	w     http.ResponseWriter
	rc    *http.ResponseController
	rate  int64
	start time.Time
	n     int64
}

func newFlowWriter(w http.ResponseWriter, rate int64) *flowWriter {
	return &flowWriter{w: w, rc: http.NewResponseController(w), rate: rate, start: time.Now()}
}

func (f *flowWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		k := min(len(p), store.ChunkSize)
		now := time.Now()
		deadline := now.Add(readIdle)
		if avg := f.start.Add(readIdle + time.Duration(f.n+int64(k))*time.Second/time.Duration(f.rate)); avg.Before(deadline) {
			deadline = avg
		}
		f.rc.SetWriteDeadline(deadline)
		m, err := f.w.Write(p[:k])
		if err == nil {
			err = f.rc.Flush()
		}
		f.n += int64(m)
		written += m
		if err != nil {
			return written, err
		}
		p = p[k:]
	}
	return written, nil
}

// done clears the deadline: the connection may serve more requests.
func (f *flowWriter) done() { f.rc.SetWriteDeadline(time.Time{}) }

// handleItem serves GET /v0/items/{kind}/{id}: the body of an item that
// waits for the device, whole or from an offset (Range: bytes=N- or
// bytes=N-M).
func (o *Office) handleItem(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	kind := r.PathValue("kind")
	id, err := dearpost.FromB64(r.PathValue("id"))
	if !handsOut(kind) || kind == store.KindAddress || err != nil || len(id) == 0 || len(id) > 64 {
		// A notice about the address is small and goes out only whole
		// (fillNotice).
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "bad item")
		return
	}
	done, ok := o.pickupSlot(w, "item:"+string(a.deviceID), itemsPerDevice)
	if !ok {
		return
	}
	defer done()
	ctx := r.Context()
	held, err := o.pickMem.hold(ctx, itemMem, memWait)
	if err != nil {
		o.refuseBusy(w)
		return
	}
	defer held.release()
	ir, err := o.store.OpenItem(ctx, kind, id, a.deviceID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNotFound, "")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	size := ir.Size()
	from, to, partial, ok := parseRange(r.Header.Get("Range"), size)
	if !ok {
		w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(size, 10))
		writeErr(w, http.StatusRequestedRangeNotSatisfiable, dearpost.ErrCodeBadRequest, "bad range")
		return
	}
	if err := ir.From(from); err != nil {
		o.internal(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Length", strconv.FormatInt(to-from, 10))
	status := http.StatusOK
	if partial {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to-1, size))
		status = http.StatusPartialContent
	}
	w.WriteHeader(status)
	fw := newFlowWriter(w, minDeviceRate)
	defer fw.done()
	buf := make([]byte, store.ChunkSize)
	if _, err := io.CopyBuffer(fw, io.LimitReader(ir, to-from), buf); err != nil {
		// The item left meanwhile, or the device stopped taking it: cut
		// the connection, so the device sees a short body and asks again.
		panic(http.ErrAbortHandler)
	}
}

// parseRange reads one range "bytes=N-" or "bytes=N-M" of a body of size
// bytes and returns [from, to). Without a range it is the whole body.
func parseRange(h string, size int64) (from, to int64, partial, ok bool) {
	if h == "" {
		return 0, size, false, true
	}
	spec, found := strings.CutPrefix(h, "bytes=")
	if !found || strings.Contains(spec, ",") {
		return 0, 0, false, false
	}
	a, b, found := strings.Cut(spec, "-")
	if !found || a == "" {
		return 0, 0, false, false
	}
	from, err := strconv.ParseInt(a, 10, 64)
	if err != nil || from < 0 || from >= size {
		return 0, 0, false, false
	}
	to = size
	if b != "" {
		last, err := strconv.ParseInt(b, 10, 64)
		if err != nil || last < from {
			return 0, 0, false, false
		}
		to = min(size, last+1)
	}
	return from, to, true, true
}
