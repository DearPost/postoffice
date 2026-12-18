package office

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"hash"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Envelopes stream into the cache (PROTOCOL.md, sections 8.2, 9.5 and
// 10.2). Every envelope, from a device or from another post office, for a
// recipient who is online or not, who blocked the sender or not, takes the
// same way: its body streams into a reservation in the cache and is
// checked as it comes, is made durable, and only then is it stored and the
// sender answered. An envelope for a blocked sender is dropped after
// that, so neither the answer nor its timing tells a sender whether the
// recipient is online or blocks them. Connected devices are woken once the
// envelope is stored. A retry of an envelope accepted or passed on before
// is answered from the request's headers, before its body is read,
// whatever became of the first copy (repeats in the store).
//
// The office does other work at the same time, and some of it is a
// recipient's: a device acknowledging takes the same database writer as
// the sender's envelope does to store it. So the requests that may take
// the writer are answered on a step counted from the end of the last
// phase the sender could make as long as it liked (step.go): work that
// takes less than a step, however much of it a recipient causes, does not
// show in when the sender is answered.

// uploadMem is the memory one upload holds while its body streams in: a
// read buffer, the chunk being sealed, and what checking it as it comes
// holds (one sealed key, a copy buffer).
const uploadMem = 2*store.ChunkSize + 32<<10

// Caps on uploads in flight, by count. The bytes they reserve count
// against the fair shares of the cache at once (store.BeginUpload), and,
// for uploads not authenticated from their headers, per network here
// (takeSlot).
const (
	uploadsPerSender = 4  // one address
	uploadsPerDomain = 64 // one registrable domain of other post offices
	uploadsPerNarrow = 16 // one /32 or /64, unauthenticated
	uploadsPerWide   = 64 // one /24 or /48, unauthenticated
)

// Resumable uploads (section 9.5).
const (
	uploadTTL         = 24 * time.Hour
	uploadsPerAddress = 16
)

// maxDeliveryFraming bounds what a delivery adds to its envelope: the
// sender address, the meta (at most dearpost.MaxDeliveryMeta) and the
// CBOR around them (PROTOCOL.md, section 10.2).
const maxDeliveryFraming = 8 << 10

// envelopeSender is who sends an envelope.
type envelopeSender struct {
	address string      // the sender's address
	device  *deviceAuth // a device of this post office; nil for a delivery
	// meta is what the post office that delivered the envelope says about
	// it besides its sender (the delivery's meta, section 10.2); nil if
	// nothing, and for a device.
	meta []byte
}

func (s envelopeSender) remote() bool { return s.device == nil }

// errBodySum says a body does not match the hash it was signed with.
var errBodySum = errors.New("body does not match its signature")

// ----- POST /v0/envelopes -----

func (o *Office) handleSend(w http.ResponseWriter, r *http.Request) {
	defer clearDeadline(w)
	p, a, ok := o.deviceHead(w, r)
	if !ok {
		return
	}
	n, ok := bodySize(w, r, dearpost.MaxEnvelopeSize)
	if !ok {
		return
	}
	var body io.Reader
	if p.BodyHashed() {
		if !o.allowSend(w, a.address) {
			return
		}
		body = newFlowReader(w, r.Body, minDeviceRate)
	} else {
		if n > maxSmallBody {
			writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a body over 1 MiB must be signed with "+dearpost.HeaderBodySHA256)
			return
		}
		var data []byte
		if a, data, ok = o.readDeviceBody(w, r, p, a, o.sendMem, maxSmallBody); !ok {
			return
		}
		if !o.allowSend(w, a.address) {
			return
		}
		body = bytes.NewReader(data)
	}
	release, ok := o.takeSlot(w, r, senderSlot(a.address), n)
	if !ok {
		return
	}
	defer release()
	// The body is the envelope: its signed hash names it.
	o.receive(w, r, envelopeSender{address: a.address, device: a}, n, body, sha256.New(), p.BodySHA256(), p.BodySHA256())
}

// allowSend checks that the sender's domain is still served here (a hosted
// domain may have moved to another owner or left) and applies the sending
// rate of an address.
func (o *Office) allowSend(w http.ResponseWriter, address string) bool {
	if _, domain := dearpost.SplitAddress(address); !o.isLocal(domain) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "the domain of your address is not served here now")
		return false
	}
	if ok, wait := o.sendLimit.allow(address, o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return false
	}
	return true
}

// ----- POST /v0/federation/envelopes -----

func (o *Office) handleFedDeliver(w http.ResponseWriter, r *http.Request) {
	defer clearDeadline(w)
	p, domain, ok := o.officeHead(w, r)
	if !ok {
		return
	}
	n, ok := bodySize(w, r, dearpost.MaxEnvelopeSize+maxDeliveryFraming)
	if !ok {
		return
	}
	h := sha256.New()
	var body io.Reader
	var fault *readFault
	if p.BodyHashed() {
		fault = &readFault{r: newFlowReader(w, r.Body, minOfficeRate)}
		body = fault
	} else {
		if n > maxSmallBody {
			writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a body over 1 MiB must be signed with "+dearpost.HeaderBodySHA256)
			return
		}
		var data []byte
		if domain, data, ok = o.readOfficeBody(w, r, p, maxSmallBody); !ok {
			return
		}
		body = bytes.NewReader(data)
	}
	// The slot is the domain's from the first byte, so idle deliveries
	// count against its cap even before they name their sender.
	release, ok := o.takeSlot(w, r, domainSlot(domain), n)
	if !ok {
		return
	}
	defer release()
	from, meta, envSum, k, err := dearpost.ParseDeliveryPrefix(io.TeeReader(body, h))
	if err != nil {
		if fault != nil && fault.err != nil {
			bodyFailed(w, fault.err)
			return
		}
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "not a delivery")
		return
	}
	if from, err = dearpost.NormalizeAddress(from); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid sender")
		return
	}
	if _, fromDomain := dearpost.SplitAddress(from); fromDomain != domain {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "sender is not on the signing domain")
		return
	}
	o.receive(w, r, envelopeSender{address: from, meta: meta}, n-int64(k), body, h, p.BodySHA256(), envSum)
}

// ----- the common way of an envelope -----

// receive streams an envelope of n bytes from body into the cache, checks
// it and delivers it, and answers the sender. h has seen what came before
// the envelope in the body; reqSum is the SHA-256 of the whole body that
// the request's signature covers, and envSum the SHA-256 of the envelope
// alone, which the request names before it (section 8.2): the envelope is
// remembered by it, so nothing a post office adds to a delivery changes
// its name. A retry of an envelope this post office remembers is answered
// before any of it is read, and identical requests in flight at once wait
// for each other: the later ones get the answer to a retry, when the
// first one is answered.
func (o *Office) receive(w http.ResponseWriter, r *http.Request, snd envelopeSender, n int64, body io.Reader, h hash.Hash, reqSum, envSum []byte) {
	ctx := r.Context()
	done, waited, ok := o.twins.enter(ctx, snd.address, envSum)
	if waited {
		// The copy it waited for ended when its sender chose.
		anchor(r)
	}
	if !ok {
		o.refuseBusy(w)
		return
	}
	if !afterAnswer(r, done) {
		defer done()
	}
	if o.answerRepeat(w, r, snd.address, envSum) {
		if waited {
			answerNow(r) // with the copy it waited for
		}
		return
	}
	u, err := o.store.BeginUpload(ctx, store.UploadSpec{Sender: snd.address, Size: n, Quota: o.quotaFor(snd)})
	if err != nil {
		o.refusedBy(err)
		o.writeDeliveryResult(w, err)
		return
	}
	info, keys, got, err := o.streamEnvelope(u, body, n, h)
	if err != nil {
		u.Discard(ctx)
	}
	if _, bad := errors.AsType[*envelopeError](err); err != nil && !bad {
		o.streamFailed(w, err)
		return
	}
	clearDeadline(w)
	switch {
	case subtle.ConstantTimeCompare(h.Sum(nil), reqSum) != 1:
		if err == nil {
			u.Discard(ctx)
		}
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
	case err != nil:
		writeEnvelopeErr(w, err)
	case subtle.ConstantTimeCompare(got, envSum) != 1:
		// A delivery that named another hash for its envelope.
		u.Discard(ctx)
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the envelope does not match the hash its delivery names")
	default:
		o.deliverChecked(w, r, u, info, keys, snd, envSum)
	}
}

// answerRepeat answers a retry of an envelope that this post office
// accepted or passed on, and whose charge has not ended (section 8.2):
// 202 before its body is read, on the step from its headers, with no
// share checked or charged and nothing stored, whatever became of the
// first copy. sender and sum
// come from the request's authentication, so only the sender can match
// the envelope. It reports whether it answered.
func (o *Office) answerRepeat(w http.ResponseWriter, r *http.Request, sender string, sum []byte) bool {
	repeat, err := o.store.IsRepeat(r.Context(), sender, sum)
	switch {
	case err != nil:
		o.internal(w, err)
		return true
	case !repeat:
		return false
	}
	o.metrics.repeats.Add(1)
	writeEmpty(w, http.StatusAccepted)
	return true
}

// streamBody writes n bytes of body into the upload and the hash, with one
// buffer of memory. An error reading the body is a *bodyError.
func (o *Office) streamBody(u *store.Upload, body io.Reader, n int64, h hash.Hash) error {
	buf := make([]byte, store.ChunkSize)
	for left := n; left > 0; {
		k, err := body.Read(buf[:min(int64(len(buf)), left)])
		if k > 0 {
			h.Write(buf[:k])
			if _, werr := u.Write(buf[:k]); werr != nil {
				return werr
			}
			left -= int64(k)
		}
		if err != nil && !(err == io.EOF && left == 0) {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return &bodyError{err}
		}
	}
	return nil
}

// streamEnvelope streams the n bytes of an envelope from body into the
// upload, through h and through a hash of its own, and checks it as it
// comes: its encoding (dearpost.ReadEnvelope) and its shape. Nothing of
// it is read back afterwards, so no work that takes as long as the size
// the sender chose follows its body (step.go). A body that turns out not
// to be an envelope is still read to its end through h, so that a request
// whose signature does not cover it is told that first. It returns the
// envelope's SHA-256. An error is a *bodyError if the body did not arrive
// whole, an *envelopeError if it is not a well-formed envelope, or the
// upload's error.
func (o *Office) streamEnvelope(u *store.Upload, body io.Reader, n int64, h hash.Hash) (dearpost.EnvelopeInfo, sealedTo, []byte, error) {
	src := &readFault{r: body}
	rest := bufio.NewReaderSize(io.LimitReader(src, n), store.ChunkSize)
	sink := &envelopeSink{u: u, h: h, env: sha256.New()}
	var keys sealedTo
	info, err := dearpost.ReadEnvelope(io.TeeReader(rest, sink), n, io.Discard, keys.add)
	if err == nil {
		err = info.CheckShape()
	}
	switch {
	case src.err != nil:
		return dearpost.EnvelopeInfo{}, nil, nil, &bodyError{src.err}
	case sink.err != nil:
		return dearpost.EnvelopeInfo{}, nil, nil, sink.err
	case err == nil:
		return info, keys, sink.env.Sum(nil), nil
	}
	k, derr := rest.WriteTo(h)
	if src.err != nil || derr != nil {
		return dearpost.EnvelopeInfo{}, nil, nil, &bodyError{cmp.Or(src.err, derr)}
	}
	if sink.read+k < n {
		return dearpost.EnvelopeInfo{}, nil, nil, &bodyError{io.ErrUnexpectedEOF}
	}
	return dearpost.EnvelopeInfo{}, nil, nil, &envelopeError{err}
}

// sealedTo collects the devices an envelope's keys are sealed for, as it
// is read, so the recipient's post office can tell an envelope sealed from
// an old record (PROTOCOL.md, section 9.5). The ids are kept end to end:
// at most the envelope's own size, which bounds the number of keys.
type sealedTo []byte

func (s *sealedTo) add(k dearpost.SealedKey) error {
	if len(k.DeviceID) != dearpost.DeviceIDSize {
		return errors.New("dearpost: malformed envelope")
	}
	*s = append(*s, k.DeviceID...)
	return nil
}

// any reports whether the envelope has a key for one of the devices.
func (s sealedTo) any(devices [][]byte) bool {
	for i := 0; i+dearpost.DeviceIDSize <= len(s); i += dearpost.DeviceIDSize {
		for _, d := range devices {
			if bytes.Equal(s[i:i+dearpost.DeviceIDSize], d) {
				return true
			}
		}
	}
	return false
}

// envelopeSink takes the bytes of an envelope as its reader reads them:
// into the upload and the hashes. The first error of the upload stops it.
type envelopeSink struct {
	u      *store.Upload
	h, env hash.Hash
	read   int64
	err    error
}

func (s *envelopeSink) Write(p []byte) (int, error) {
	s.h.Write(p)
	s.env.Write(p)
	s.read += int64(len(p))
	if s.err == nil {
		_, s.err = s.u.Write(p)
	}
	if s.err != nil {
		return 0, s.err
	}
	return len(p), nil
}

// envelopeError is a body that is not a well-formed envelope.
type envelopeError struct{ err error }

func (e *envelopeError) Error() string { return e.err.Error() }
func (e *envelopeError) Unwrap() error { return e.err }

// writeEnvelopeErr answers an envelope that is not well formed.
func writeEnvelopeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, dearpost.ErrEnvelopeTooLarge) {
		writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeTooLarge, err.Error())
		return
	}
	writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
}

// bodyError is a body that did not arrive whole.
type bodyError struct{ err error }

func (e *bodyError) Error() string { return "body: " + e.err.Error() }
func (e *bodyError) Unwrap() error { return e.err }

// streamFailed answers an envelope that streamBody could not take: as
// bodyFailed if its body did not arrive, else as a failure to store it.
func (o *Office) streamFailed(w http.ResponseWriter, err error) {
	if be, ok := errors.AsType[*bodyError](err); ok {
		bodyFailed(w, be.err)
		return
	}
	o.writeDeliveryResult(w, err)
}

// slot names who an upload in flight counts against: a local sender or
// the registrable domain of another post office.
type slot struct {
	key   string
	limit int64
}

func senderSlot(address string) slot { return slot{"s:" + address, uploadsPerSender} }

func domainSlot(domain string) slot { return slot{"d:" + registrable(domain), uploadsPerDomain} }

// takeSlot takes the caps of an upload of n bytes in flight, before any
// byte of it is read: by count for its owner, and its memory. An upload
// that guardConn could not authenticate from its headers also counts per
// network, by count and by bytes; one that it authenticated counts only
// against its sender, or against the domain of the post office that sends
// it, so a sender behind a carrier's NAT is not crowded out by others on
// the same address, and a post office on one address has all of its
// domain's uploads (PROTOCOL.md, section 9.2).
func (o *Office) takeSlot(w http.ResponseWriter, r *http.Request, owner slot, n int64) (func(), bool) {
	counts := []capKey{{&o.upCount, owner.key, owner.limit}}
	var sizes []capKey
	if headAuthOf(r) == nil {
		narrow, wide := networkKeys(o.clientAddr(r), false)
		c := o.cfg.CacheBytes
		counts = append(counts, capKey{&o.upCount, "n:" + narrow, uploadsPerNarrow}, capKey{&o.upCount, "w:" + wide, uploadsPerWide})
		sizes = []capKey{{&o.upBytes, "n:" + narrow, max(c/8, shareFloor)}, {&o.upBytes, "w:" + wide, max(c/4, 2*shareFloor)}}
	}
	if !takeAll(1, counts...) {
		o.metrics.refusedNetwork.Add(1)
		retryAfter(w, busyRetry)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "too many uploads at once")
		return nil, false
	}
	if !takeAll(n, sizes...) {
		giveAll(1, counts...)
		o.metrics.refusedNetwork.Add(1)
		retryAfter(w, busyRetry)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "too many uploads at once")
		return nil, false
	}
	held, err := o.sendMem.hold(r.Context(), uploadMem, memWait)
	if err != nil {
		giveAll(1, counts...)
		giveAll(n, sizes...)
		o.refuseBusy(w)
		return nil, false
	}
	return func() {
		held.release()
		giveAll(1, counts...)
		giveAll(n, sizes...)
	}, true
}

// finishUpload checks a complete resumable upload, which its parts
// brought over several requests, and delivers it. Reading it back takes
// as long as its size, which its sender chose, so the step counts from
// after it (step.go). want is what the sender declared when it began; the
// envelope is named for its retries by the SHA-256 declared there.
func (o *Office) finishUpload(w http.ResponseWriter, r *http.Request, u *store.Upload, snd envelopeSender, want *dearpost.UploadRequest) {
	ctx := r.Context()
	rd, err := u.Reader()
	if err != nil {
		u.Discard(ctx)
		o.internal(w, err)
		return
	}
	got := sha256.New()
	var keys sealedTo
	info, err := dearpost.ReadEnvelope(io.TeeReader(rd, got), u.Size(), io.Discard, keys.add)
	if errors.Is(err, store.ErrBodyDamaged) || errors.Is(err, os.ErrClosed) {
		// The body just written does not read back: a disk fault.
		u.Discard(ctx)
		o.internal(w, err)
		return
	}
	if err == nil {
		err = info.CheckShape()
	}
	if err != nil {
		u.Discard(ctx)
		writeEnvelopeErr(w, err)
		return
	}
	if subtle.ConstantTimeCompare(got.Sum(nil), want.SHA256) != 1 ||
		!bytes.Equal(info.EnvelopeID, want.EnvelopeID) || info.To != want.To {
		u.Discard(ctx)
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the envelope is not the one the upload declared")
		return
	}
	o.deliverChecked(w, r, u, info, keys, snd, want.SHA256)
}

// deliverChecked delivers a complete upload whose envelope was checked.
// sum names the envelope for its retries: the SHA-256 the sender declared
// for it and that it was checked against. An envelope for this post
// office is made durable, and the step counts from then: after it comes
// only what the recipient decides, never what the sender did (step.go).
// One for another post office is answered when that post office answers.
func (o *Office) deliverChecked(w http.ResponseWriter, r *http.Request, u *store.Upload, info dearpost.EnvelopeInfo, keys sealedTo, snd envelopeSender, sum []byte) {
	ctx := r.Context()
	_, toDomain := dearpost.SplitAddress(info.To)
	switch {
	case o.isLocal(toDomain):
		// Syncing takes as long as the envelope is large.
		if err := u.MakeDurable(ctx); err != nil {
			u.Discard(ctx)
			o.writeDeliveryResult(w, err)
			return
		}
		anchor(r)
		if err := o.commitLocal(ctx, u, info, keys, snd.address, sum); errors.Is(err, errAddressClosed) {
			o.writeClosed(w, ctx, info.To)
		} else {
			o.writeDeliveryResult(w, err)
		}
	case snd.remote():
		u.Discard(ctx)
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
	default:
		o.forward(w, r, u, info, snd, sum)
	}
}

// commitLocal stores a checked upload for the devices of a local address
// (section 8.2), or drops it when the recipient blocks the sender. Both
// take the same steps up to the answer. sum names the envelope for its
// retries.
func (o *Office) commitLocal(ctx context.Context, u *store.Upload, info dearpost.EnvelopeInfo, keys sealedTo, from string, sum []byte) error {
	rec, err := o.localRecord(ctx, info.To)
	if errors.Is(err, store.ErrNotFound) {
		u.Discard(ctx)
		return errNoAddress
	}
	if err != nil { // errAddressClosed among others
		u.Discard(ctx)
		return err
	}
	now := o.cfg.Now()
	devices := activeDeviceIDs(rec, now)
	// With no active device there is nothing to seal for yet: the sender
	// waits, as for missing prekeys. An envelope none of the active
	// devices can open (sealed from an old record, for example to the
	// devices a rebind retired) is refused, so the sender fetches the
	// record and seals again at once.
	if len(devices) == 0 {
		u.Discard(ctx)
		return errNoDevices
	}
	if !keys.any(devices) {
		u.Discard(ctx)
		return errStaleRecord
	}
	blocked, err := o.store.IsBlocked(ctx, rec.Address, dearpost.AddressHash(from))
	if err != nil {
		u.Discard(ctx)
		return err
	}
	err = u.Commit(ctx, store.Commit{
		Kind:    store.KindEnvelope,
		ID:      info.EnvelopeID,
		Address: rec.Address,
		Expires: now.Add(dearpost.EnvelopeTTL).Unix(),
		Devices: devices,
		Discard: blocked,
		Sum:     sum,
		Tags:    o.tagsOf(from),
	})
	switch {
	case errors.Is(err, store.ErrRepeat):
		// The same envelope came in twice at once; the other copy was
		// accepted.
		o.metrics.repeats.Add(1)
		return nil
	case err != nil:
		o.refusedBy(err)
		return err
	case blocked:
		return nil // dropped without a return (section 8.2)
	}
	o.metrics.cached.Add(1)
	// The answer does not wait for the wake-up: it takes the same time
	// whoever is connected.
	go o.notify(context.WithoutCancel(ctx), rec.Address, devices)
	return nil
}

// forward hands a checked upload of a local sender to the recipient's
// post office, streaming it from the cache, and passes its answer on. An
// envelope the other post office took is remembered by sum, so a retry
// after a lost answer is answered here, without asking it again. The step
// counts from its answer (remote).
func (o *Office) forward(w http.ResponseWriter, r *http.Request, u *store.Upload, info dearpost.EnvelopeInfo, snd envelopeSender, sum []byte) {
	ctx := r.Context()
	_, domain := dearpost.SplitAddress(info.To)
	_, fromDomain := dearpost.SplitAddress(snd.address)
	prefix := dearpost.DeliveryPrefix(snd.address, nil, sum)
	// The signature needs the hash of the body before the body is sent.
	h := sha256.New()
	h.Write(prefix)
	rd, err := u.Reader()
	if err == nil {
		_, err = io.CopyBuffer(h, rd, make([]byte, store.ChunkSize))
	}
	if err == nil {
		rd, err = u.Reader()
	}
	if err != nil {
		u.Discard(ctx)
		o.writeDeliveryResult(w, err)
		return
	}
	size := int64(len(prefix)) + u.Size()
	timeout := 30*time.Second + time.Duration(size)*time.Second/time.Duration(minOfficeRate)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ok := o.remote(w, r, cctx, domain, outbound{
		method: http.MethodPost,
		path:   "/v0/federation/envelopes",
		signer: fromDomain,
		body:   io.MultiReader(bytes.NewReader(prefix), rd),
		size:   size,
		sum:    h.Sum(nil),
		limit:  maxErrorAnswer,
	}, nil)
	if ok {
		if err := u.Finish(ctx, sum, o.cfg.Now().Add(dearpost.EnvelopeTTL).Unix(), o.tagsOf(snd.address)); err != nil {
			o.log.Warn("finish upload", "err", err)
		}
		o.metrics.forwarded.Add(1)
		writeEmpty(w, http.StatusAccepted)
		return
	}
	// A resumable upload stays, complete, so the device can ask again.
	u.Close()
}

// refusedBy counts a refusal of the cache.
func (o *Office) refusedBy(err error) {
	var full *store.FullError
	if errors.As(err, &full) {
		o.metrics.refused(full.Scope)
	}
}

// writeDeliveryResult answers a sender after a delivery.
func (o *Office) writeDeliveryResult(w http.ResponseWriter, err error) {
	var full *store.FullError
	switch {
	case err == nil:
		writeEmpty(w, http.StatusAccepted)
	case errors.Is(err, errNoAddress):
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchAddress, "")
	case errors.Is(err, errNoDevices):
		retryAfter(w, time.Hour)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeNoPrekeys, "the recipient has no active device yet")
	case errors.Is(err, errStaleRecord):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeStaleRecord, "fetch the address record and seal again")
	case errors.As(err, &full):
		o.writeFull(w, full.RetryAfter)
	case errors.Is(err, store.ErrTooLarge):
		// It can never fit: larger than the cache or the sender's share.
		writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeTooLarge, "")
	case errors.Is(err, store.ErrAreaBroken):
		retryAfter(w, officeDownRetry)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "")
	default:
		o.internal(w, err)
	}
}

// officeDownRetry is the Retry-After while the cache cannot be written,
// until the operator replaces the disk or restarts the office.
const officeDownRetry = 5 * time.Minute

// ----- resumable uploads (section 9.5) -----

func (o *Office) handleUploadCreate(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readDevice(w, r, o.sendMem, maxSmallBody)
	if !ok {
		return
	}
	var req dearpost.UploadRequest
	if !decode(w, body, &req) {
		return
	}
	to, err := dearpost.NormalizeAddress(req.To)
	switch {
	case req.Size == 0 || req.Size > dearpost.MaxEnvelopeSize:
		writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeTooLarge, "")
		return
	case err != nil || to != req.To || len(req.SHA256) != sha256.Size || len(req.EnvelopeID) != dearpost.EnvelopeIDSize:
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "")
		return
	}
	if !o.allowSend(w, a.address) {
		return
	}
	anchor(r)
	ctx := r.Context()
	if repeat, err := o.store.IsRepeat(ctx, a.address, req.SHA256); err != nil {
		o.internal(w, err)
		return
	} else if repeat {
		// A retry of an envelope taken before (section 8.2): done, with
		// nothing to send, and done when asked about later.
		o.metrics.repeats.Add(1)
		id, expires := dearpost.RandomBytes(16), o.cfg.Now().Add(uploadTTL)
		if err := o.store.MarkUploadDone(ctx, id, a.address, expires); err != nil {
			o.internal(w, err)
			return
		}
		writeCBOR(w, http.StatusCreated, dearpost.UploadStatus{UploadID: id, Expires: uint64(expires.Unix()), Done: true})
		return
	}
	if n, err := o.store.UploadsOf(ctx, a.address); err != nil {
		o.internal(w, err)
		return
	} else if n >= uploadsPerAddress {
		retryAfter(w, time.Hour)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "too many unfinished uploads")
		return
	}
	id := dearpost.RandomBytes(16)
	expires := o.cfg.Now().Add(uploadTTL)
	snd := envelopeSender{address: a.address, device: a}
	u, err := o.store.BeginUpload(ctx, store.UploadSpec{
		Sender: a.address, Size: int64(req.Size), Quota: o.quotaFor(snd),
		Resumable: true, ID: id, Expires: expires, Meta: body,
		// Reserving takes as long as the size the sender chose; what
		// follows reads the recipient and takes the writer.
		Reserved: func() { anchor(r) },
	})
	if err != nil {
		o.refusedBy(err)
		o.writeDeliveryResult(w, err)
		return
	}
	if _, domain := dearpost.SplitAddress(to); o.isLocal(domain) {
		if _, err := o.localRecord(ctx, to); err != nil {
			u.Discard(ctx)
			if errors.Is(err, store.ErrNotFound) {
				writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchAddress, "")
			} else if errors.Is(err, errAddressClosed) {
				o.writeClosed(w, ctx, to)
			} else {
				o.internal(w, err)
			}
			return
		}
	}
	u.Close()
	o.metrics.uploadsStarted.Add(1)
	writeCBOR(w, http.StatusCreated, dearpost.UploadStatus{UploadID: id, Offset: 0, Expires: uint64(expires.Unix())})
}

func (o *Office) handleUploadStatus(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	id, ok := pathID(w, r, "upload")
	if !ok {
		return
	}
	info, err := o.store.UploadInfo(r.Context(), id, a.address)
	switch {
	case errors.Is(err, store.ErrNotFound):
		o.writeUploadGone(w, r, id, a.address)
	case err != nil:
		o.internal(w, err)
	default:
		writeCBOR(w, http.StatusOK, dearpost.UploadStatus{UploadID: id, Offset: uint64(info.Durable), Expires: uint64(info.Expires.Unix())})
	}
}

// writeUploadGone answers for an upload that is not open: done (with
// nothing left to send, so offset 0), or gone.
func (o *Office) writeUploadGone(w http.ResponseWriter, r *http.Request, id []byte, sender string) {
	until, done, err := o.store.UploadDone(r.Context(), id, sender)
	switch {
	case err != nil:
		o.internal(w, err)
	case done:
		writeCBOR(w, http.StatusOK, dearpost.UploadStatus{UploadID: id, Expires: uint64(until.Unix()), Done: true})
	default:
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNotFound, "")
	}
}

func (o *Office) handleUploadPut(w http.ResponseWriter, r *http.Request) {
	defer clearDeadline(w)
	p, a, ok := o.deviceHead(w, r)
	if !ok {
		return
	}
	if !p.BodyHashed() {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "upload parts must be signed with "+dearpost.HeaderBodySHA256)
		return
	}
	if ok, wait := o.partLimit.allow(string(a.deviceID), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	id, ok := pathID(w, r, "upload")
	if !ok {
		return
	}
	offset, err := strconv.ParseInt(r.PathValue("offset"), 10, 64)
	if err != nil || offset < 0 {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "bad offset")
		return
	}
	n, ok := bodySize(w, r, dearpost.MaxEnvelopeSize)
	if !ok {
		return
	}
	ctx := r.Context()
	u, err := o.store.ResumeUpload(ctx, id, a.address)
	switch {
	case errors.Is(err, store.ErrNotFound):
		_, done, derr := o.store.UploadDone(ctx, id, a.address)
		switch {
		case derr != nil:
			o.internal(w, derr)
		case done:
			// The envelope was accepted and only an answer was lost: any
			// part is answered as the last, and its bytes are not read.
			writeEmpty(w, http.StatusAccepted)
		default:
			writeErr(w, http.StatusNotFound, dearpost.ErrCodeNotFound, "")
		}
		return
	case errors.Is(err, store.ErrBusy):
		retryAfter(w, readIdle)
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "a request is writing this upload")
		return
	case err != nil:
		o.writeDeliveryResult(w, err)
		return
	}
	defer u.Close()
	status := func() dearpost.UploadStatus {
		return dearpost.UploadStatus{UploadID: id, Offset: uint64(u.Durable()), Expires: uint64(u.Expires().Unix())}
	}
	if offset != u.Durable() {
		// The device asks where the upload stands (GET) and goes on from
		// there.
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "the upload holds "+strconv.FormatInt(u.Durable(), 10)+" bytes")
		return
	}
	if offset+n > u.Size() {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "past the end of the upload")
		return
	}
	snd := envelopeSender{address: a.address, device: a}
	release, ok := o.takeSlot(w, r, senderSlot(a.address), n)
	if !ok {
		return
	}
	defer release()
	h := sha256.New()
	if err := o.streamBody(u, newFlowReader(w, r.Body, minDeviceRate), n, h); err != nil {
		// Keep the whole chunks that arrived: the device resumes after
		// them, and the hash of the whole envelope checks them.
		if serr := o.recordPart(r, u); serr != nil {
			o.log.Warn("sync upload", "err", serr)
		}
		o.streamFailed(w, err)
		return
	}
	clearDeadline(w)
	if p.BodySum(h.Sum(nil)) != nil {
		u.Rewind()
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return
	}
	if !u.Complete() {
		if err := o.recordPart(r, u); err != nil {
			o.writeDeliveryResult(w, err)
			return
		}
		writeCBOR(w, http.StatusOK, status())
		return
	}
	// The last part: the whole envelope is checked and delivered, and
	// there is nothing to record for a resumed upload.
	var req dearpost.UploadRequest
	if err := dearpost.Unmarshal(u.Meta(), &req); err != nil {
		u.Discard(ctx)
		o.internal(w, err)
		return
	}
	o.finishUpload(w, r, u, snd, &req)
}

// recordPart makes the whole chunks of an upload written by a part
// durable, which takes as long as the part is large, and then records
// them (store.Upload.Sync) from the step's anchor.
func (o *Office) recordPart(r *http.Request, u *store.Upload) error {
	if err := u.MakeDurable(r.Context()); err != nil {
		return err
	}
	anchor(r)
	return u.Sync(r.Context())
}

func (o *Office) handleUploadDelete(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	id, ok := pathID(w, r, "upload")
	if !ok {
		return
	}
	anchor(r)
	switch err := o.store.DropUpload(r.Context(), id, a.address); {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNotFound, "")
	case errors.Is(err, store.ErrBusy):
		retryAfter(w, readIdle)
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "a request is writing this upload")
	case err != nil:
		o.internal(w, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// pathID reads a base64url id of 16 bytes from the path.
func pathID(w http.ResponseWriter, r *http.Request, name string) ([]byte, bool) {
	id, err := dearpost.FromB64(r.PathValue(name))
	if err != nil || len(id) != 16 {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "bad id")
		return nil, false
	}
	return id, true
}
