package office

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// HTTP endpoints of key transparency (PROTOCOL.md, section 16.12).

func (o *Office) ktRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v0/kt/history/{address}", o.handleKTHistory)
	mux.HandleFunc("GET /v0/kt/log/{log}", o.handleKTLog)
	mux.HandleFunc("GET /v0/kt/log/{log}/heads", o.handleKTHeads)
	mux.HandleFunc("GET /v0/federation/kt/log/{log}", o.handleFedKTLog)
	mux.HandleFunc("GET /v0/federation/kt/log/{log}/heads", o.handleFedKTHeads)
	mux.HandleFunc("GET /v0/federation/kt/update/{epoch}", o.handleFedKTUpdate)
	mux.HandleFunc("POST /v0/federation/kt/cosign/{witness}", o.handleFedKTCosign)
	mux.HandleFunc("GET /v0/federation/kt/witnessed/{log}", o.handleFedKTWitnessed)
	mux.HandleFunc("GET /v0/kt/witness/{log}", o.handleKTWitnessReport)
}

// handleKTWitnessReport tells anyone, the directory maintainers first,
// what this office keeps as a witness of a log: its last accepted head, a
// stall, generations started during a stall and evidence (section 16.9).
// It is public and cheap; requests are limited per network source, an
// IPv4 address or an IPv6 /64, and not in all: no network can make the
// witness refuse another.
func (o *Office) handleKTWitnessReport(w http.ResponseWriter, r *http.Request) {
	ok, wait := o.kt.reportLimit.allow(o.clientAddr(r), o.cfg.Now())
	if !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	log := strings.ToLower(r.PathValue("log"))
	if !o.kt.witness.witnesses(log) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeKTUnavailable, "")
		return
	}
	rep, err := o.kt.witness.report(r.Context(), log)
	if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, rep)
}

// uintParam reads an optional unsigned query parameter.
func uintParam(w http.ResponseWriter, r *http.Request, name string) (uint64, bool) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid "+name)
		return 0, false
	}
	return v, true
}

// ktSinceQuery returns the query string that passes kt_since on.
func ktSinceQuery(since uint64) string {
	if since == 0 {
		return ""
	}
	return "?kt_since=" + strconv.FormatUint(since, 10)
}

func (o *Office) ktUnavailable(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeKTUnavailable, "")
		return
	}
	o.internal(w, err)
}

// writeLocalLookup answers a lookup of one of our addresses with its proof
// (section 16.7), or no-such-address with the proof of an empty index. own
// says that the person of the address asks (answeredGone).
func (o *Office) writeLocalLookup(w http.ResponseWriter, r *http.Request, address string, since uint64, own bool) {
	ctx := r.Context()
	if o.answeredGone(w, ctx, address, since, own) {
		return
	}
	rec, p, err := o.kt.proof(ctx, address, since)
	if err != nil {
		o.internal(w, err)
		return
	}
	if rec == nil {
		writeCBOR(w, http.StatusNotFound, dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress, KTProof: p})
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.LookupResponse{Record: *rec, KTProof: p})
}

// writeLocalClaim hands out prekeys of one of our addresses to c with the
// proof of the record they belong to, within the claim limits of section
// 13.5; a claim for role mail gets the last-resort prekeys, outside them
// (section 12.10). The proof comes first, so that no one-time prekey is
// used up for an answer that cannot be proven.
func (o *Office) writeLocalClaim(w http.ResponseWriter, r *http.Request, address string, since uint64, c claimant) {
	ctx := r.Context()
	if o.answeredGone(w, ctx, address, since, false) {
		return
	}
	rec, p, err := o.kt.proof(ctx, address, since)
	if err != nil {
		o.internal(w, err)
		return
	}
	if rec == nil {
		writeCBOR(w, http.StatusNotFound, dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress, KTProof: p})
		return
	}
	recipient := o.person(ctx, address)
	if !c.roleMail && !o.admitClaim(w, c.writer, recipient) {
		return
	}
	anchor(r) // the prekeys handed out are a write
	var b dearpost.PrekeyBundle
	if c.roleMail {
		var cur dearpost.AddressRecord
		if cur, err = o.localRecord(ctx, address); err == nil {
			b, err = o.lastResortBundle(ctx, cur)
		}
	} else if b, err = o.claimLocalPrekeys(ctx, address, c); err == nil {
		o.handedOut(c.writer, recipient, b)
	}
	if err == nil {
		// The proof must be for the very record the prekeys come with. The
		// record changed in between only if a device changed it just now.
		for attempt := 0; rec.Version != b.Record.Version; attempt++ {
			if rec.Version > b.Record.Version {
				b.Record = *rec // prekeys of devices still in the record stay valid; Seal checks them
				break
			}
			if attempt == 2 {
				retryAfter(w, time.Second)
				writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "record changed, retry")
				return
			}
			if rec, p, err = o.kt.proof(ctx, address, since); err != nil {
				o.internal(w, err)
				return
			}
			if rec == nil {
				writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchAddress, "")
				return
			}
		}
		b.KTProof = p
	}
	o.writeBundle(w, r, address, since, b, err)
}

// ----- client endpoints -----

// authHistoryDevice accepts a request signed by a device listed in the
// current record, revoked or not, or by a device removed from the address
// less than 30 days ago (section 16.8): a device that was removed behind
// the owner's back must still be able to see how. For an address the
// person left, so does a device of the address they have now. The work is
// one record, two lookups and one signature.
func (o *Office) authHistoryDevice(r *http.Request, address string) ([]byte, error) {
	now := o.cfg.Now()
	ctx := r.Context()
	if ha := headAuthOf(r); ha != nil && ha.device != nil {
		// guardConn checked the signature and used up the nonce: a
		// current device of an address. A former device is not one, so
		// its request is checked below.
		if ha.p.Body(nil) != nil || !o.samePerson(ctx, ha.device.address, address) {
			return nil, errUnauthorized
		}
		return ha.device.deviceID, nil
	}
	p, err := dearpost.ParseRequestAuth(r, nil, dearpost.HeaderDevice, now)
	if err != nil {
		return nil, errUnauthorized
	}
	id, err := dearpost.FromB64(p.Signer)
	if err != nil || len(id) != dearpost.DeviceIDSize {
		return nil, errUnauthorized
	}
	raw, _, err := o.store.Record(ctx, address)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, err
	}
	var rec dearpost.AddressRecord
	if err := dearpost.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	var key dearpost.HybridPublicKey
	if c, ok := rec.Device(id); ok {
		key = c.DeviceKey
	} else if k, ok, err := o.store.KTFormerDevice(ctx, id, address, now); err != nil {
		return nil, err
	} else if ok {
		key = k
	} else if key, ok, err = o.homeDeviceKey(ctx, id, address); err != nil {
		return nil, err
	} else if !ok {
		return nil, errUnauthorized
	}
	if o.verifySigned(p, key) != nil || !o.nonces.use(p.Signer, p.Nonce, now, 2*dearpost.MaxClockSkew) {
		return nil, errUnauthorized
	}
	return id, nil
}

// homeDeviceKey returns the key of a device of the address its person has
// now, for a request about an address they left.
func (o *Office) homeDeviceKey(ctx context.Context, id []byte, left string) (dearpost.HybridPublicKey, bool, error) {
	cur, err := o.store.DeviceAddress(ctx, id)
	if errors.Is(err, store.ErrNotFound) || err == nil && (cur == left || !o.samePerson(ctx, cur, left)) {
		return dearpost.HybridPublicKey{}, false, nil
	}
	if err != nil {
		return dearpost.HybridPublicKey{}, false, err
	}
	rec, err := o.storedRecord(ctx, cur)
	if err != nil {
		return dearpost.HybridPublicKey{}, false, err
	}
	c, ok := rec.Device(id)
	return c.DeviceKey, ok, nil
}

func (o *Office) handleKTHistory(w http.ResponseWriter, r *http.Request) {
	address, err := dearpost.NormalizeAddress(r.PathValue("address"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid address")
		return
	}
	// Authentication comes first: one indexed read and one signature, as
	// for any signed request. Requests that fail it are limited per
	// network, in memory only; those that pass, per device. So nobody can
	// lock a device out of its own history by failing from its network or
	// from behind the same reverse proxy, which would raise the owner's
	// alarm for a history that cannot be checked (section 16.8).
	id, err := o.authHistoryDevice(r, address)
	if errors.Is(err, errUnauthorized) {
		if ok, wait := o.kt.historyFailures.allow(o.clientAddr(r), o.cfg.Now()); !ok {
			o.metrics.hitLimit("history-network")
			retryAfter(w, wait)
			writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
			return
		}
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	since, ok := uintParam(w, r, "since")
	if !ok {
		return
	}
	if ok, wait := o.kt.historyDevices.allow(string(id), o.cfg.Now()); !ok {
		o.metrics.hitLimit("history-device")
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	done, ok := o.pickupSlot(w, "history:"+string(id), historiesPerDevice)
	if !ok {
		o.metrics.hitLimit("history-device")
		return
	}
	defer done()
	ctx := r.Context()
	h, err := o.kt.history(ctx, address, since)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchAddress, "")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	head, before, size, err := h.parts()
	if err != nil {
		o.internal(w, err)
		return
	}
	for n := size / historyToken; n > 0; n-- {
		o.kt.historyDevices.charge(string(id), o.cfg.Now())
	}
	if n := h.largest(); n > 0 { // the daily check carries no record and needs no memory
		held, err := o.pickMem.hold(ctx, memFor(n), memWait)
		if err != nil {
			o.metrics.hitLimit("history-memory")
			retryAfter(w, busyRetry+o.spread(busyRetry))
			writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeUnavailable, "")
			return
		}
		defer held.release()
	}
	w.Header().Set("Content-Type", dearpost.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	fw := newFlowWriter(w, minDeviceRate)
	defer fw.done()
	bw := bufio.NewWriterSize(fw, 32<<10) // the parts between records are a few bytes
	err = o.kt.writeHistory(ctx, bw, h, head, before)
	if err == nil {
		err = bw.Flush()
	}
	if err != nil {
		// The device stopped taking it, or a version was pruned meanwhile:
		// cut the connection, so the device sees a short body and asks
		// again.
		panic(http.ErrAbortHandler)
	}
}

func (o *Office) handleKTLog(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	o.serveKTLog(w, r, string(a.deviceID), true)
}

func (o *Office) handleKTHeads(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	o.serveKTHeads(w, r, string(a.deviceID), true)
}

// serveKTLog answers for our log, and for a client also for the logs of
// other post offices, which it fetches for them.
func (o *Office) serveKTLog(w http.ResponseWriter, r *http.Request, requester string, client bool) {
	log := r.PathValue("log")
	if client {
		if ok, wait := o.lookupLimit.allow(requester, o.cfg.Now()); !ok {
			retryAfter(w, wait)
			writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
			return
		}
	}
	if log == o.kt.log {
		resp, err := o.kt.logResponse(r.Context())
		if err != nil {
			o.ktUnavailable(w, err)
			return
		}
		writeCBOR(w, http.StatusOK, resp)
		return
	}
	if !client || !validLogName(log) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeKTUnavailable, "")
		return
	}
	var resp dearpost.KTLogResponse
	ctx, cancel := context.WithTimeout(r.Context(), fedTimeout)
	defer cancel()
	if raw, ok := o.remoteRaw(w, r, ctx, log, outbound{method: http.MethodGet, path: "/v0/federation/kt/log/" + url.PathEscape(log), signer: o.cfg.Domains[0], limit: maxLookupAnswer, lookup: true}, &resp); ok {
		writeRaw(w, http.StatusOK, raw)
	}
}

func (o *Office) serveKTHeads(w http.ResponseWriter, r *http.Request, requester string, client bool) {
	log := r.PathValue("log")
	from, ok := uintParam(w, r, "from")
	if !ok {
		return
	}
	to, ok := uintParam(w, r, "to")
	if !ok {
		return
	}
	if from > to || to-from >= dearpost.MaxKTHeads {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "at most 1024 heads at once")
		return
	}
	if client {
		if ok, wait := o.lookupLimit.allow(requester, o.cfg.Now()); !ok {
			retryAfter(w, wait)
			writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
			return
		}
	}
	if log == o.kt.log {
		resp, err := o.kt.headsResponse(r.Context(), from, to)
		if err != nil {
			o.ktUnavailable(w, err)
			return
		}
		writeCBOR(w, http.StatusOK, resp)
		return
	}
	if !client || !validLogName(log) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeKTUnavailable, "")
		return
	}
	q := url.Values{"from": {strconv.FormatUint(from, 10)}, "to": {strconv.FormatUint(to, 10)}}
	var resp dearpost.KTHeadsResponse
	ctx, cancel := context.WithTimeout(r.Context(), fedTimeout)
	defer cancel()
	if raw, ok := o.remoteRaw(w, r, ctx, log, outbound{method: http.MethodGet, path: "/v0/federation/kt/log/" + url.PathEscape(log) + "/heads?" + q.Encode(), signer: o.cfg.Domains[0], limit: maxLookupAnswer, lookup: true}, &resp); ok {
		writeRaw(w, http.StatusOK, raw)
	}
}

// validLogName accepts log names that are domains.
func validLogName(log string) bool {
	_, err := dearpost.NormalizeAddress("xxx@" + log)
	return err == nil
}

// ----- federation endpoints -----

func (o *Office) handleFedKTLog(w http.ResponseWriter, r *http.Request) {
	domain, ok := o.requireOffice(w, r)
	if !ok {
		return
	}
	o.serveKTLog(w, r, domain, false)
}

func (o *Office) handleFedKTHeads(w http.ResponseWriter, r *http.Request) {
	domain, ok := o.requireOffice(w, r)
	if !ok {
		return
	}
	o.serveKTHeads(w, r, domain, false)
}

// handleFedKTUpdate serves the updates of past epochs to this office's
// witnesses, within a budget of bytes per witness (section 16.9).
func (o *Office) handleFedKTUpdate(w http.ResponseWriter, r *http.Request) {
	domain, ok := o.requireOffice(w, r)
	if !ok {
		return
	}
	if !slices.Contains(o.cfg.KTWitnesses, domain) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "updates are served to this office's witnesses")
		return
	}
	e, ok := parseEpoch(r.PathValue("epoch"))
	if !ok {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid epoch")
		return
	}
	var data []byte
	err := o.store.KTRead(r.Context(), func(kr store.KTReader) error {
		m, err := kr.Meta(r.Context())
		if err != nil {
			return err
		}
		if e == 0 || e > m.Published {
			return store.ErrNotFound
		}
		data, err = kr.Update(r.Context(), e)
		return err
	})
	if err != nil {
		o.ktUnavailable(w, err)
		return
	}
	if ok, wait := o.kt.updates.take(domain, len(data), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	// The stored update has the head without cosignatures, as it was sent.
	writeRaw(w, http.StatusOK, data)
}

// handleFedKTWitnessed tells a log's office the last head of its log this
// office has accepted as a witness, as the log signed it (section 16.12).
func (o *Office) handleFedKTWitnessed(w http.ResponseWriter, r *http.Request) {
	if _, ok := o.requireOffice(w, r); !ok {
		return
	}
	log := r.PathValue("log")
	if !o.kt.witness.witnesses(log) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeKTUnavailable, "")
		return
	}
	st, err := o.store.KTWitnessed(r.Context(), log)
	if err != nil {
		o.ktUnavailable(w, err)
		return
	}
	var h dearpost.SignedHead
	if err := dearpost.Unmarshal(st.Signed, &h); err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.KTWitnessedResponse{Head: h})
}

func (o *Office) handleFedKTCosign(w http.ResponseWriter, r *http.Request) {
	// An update can be large, so the request is checked from its headers
	// before the body is read (PROTOCOL.md 16.9): in time, for this
	// witness, from a log this office witnesses, with a declared length
	// within the cap, and signed by that log over the body hash it names.
	// Only then does it take a place for the body, and only the log itself
	// can hold one. The body's deadline runs from the headers.
	start := arrivedAt(r)
	p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderOffice, o.cfg.Now())
	if err != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return
	}
	if !p.BodyHashed() {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a cosign request must be signed with "+dearpost.HeaderBodySHA256)
		return
	}
	// The path, which the signature covers, names the witness: a request
	// for another witness of the same log cannot be replayed here.
	if strings.ToLower(r.PathValue("witness")) != o.cfg.Domains[0] {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this cosign request is for another witness")
		return
	}
	if !o.kt.witness.witnesses(strings.ToLower(p.Signer)) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this office does not witness that log")
		return
	}
	if r.ContentLength < 0 {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a cosign request must carry Content-Length")
		return
	}
	if r.ContentLength > ktMaxUpdateBody {
		writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeTooLarge, "body too large")
		return
	}
	// Requests that fail authentication are limited per network, in memory
	// only, as for history requests: a network past its budget is refused
	// before the signature is verified or any descriptor fetched. Each
	// request takes a token before it is verified and gets it back if it
	// passes, so a burst at once gets no more verifications than the
	// budget holds.
	client := o.clientAddr(r)
	var domain string
	if ha := headAuthOf(r); ha != nil && ha.device == nil {
		// guardConn verified the signature and used up the nonce.
		domain = ha.domain
	} else {
		if ok, wait := o.kt.cosignFailures.allow(client, o.cfg.Now()); !ok {
			retryAfter(w, wait)
			writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
			return
		}
		var err error
		if domain, err = o.verifyOffice(r.Context(), p, nil); err != nil {
			if !errors.Is(err, errUnauthorized) && !errors.Is(err, errKeyWaits) {
				o.kt.cosignFailures.refund(client)
			}
			o.authFailed(w, err)
			return
		}
		o.kt.cosignFailures.refund(client)
	}
	if ok, wait := o.fedLimit.allow(registrable(domain), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	if o.kt.witness.catchesUp(domain) {
		o.ktBehind(w)
		return
	}
	// At most a few bodies in memory at once: per log, per network source
	// and in all.
	source, _ := networkKeys(client, false)
	if !o.kt.witness.admit(domain, source) {
		retryAfter(w, ktCosignBusy)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "busy")
		return
	}
	defer o.kt.witness.release(domain, source)
	body, ok := o.kt.witness.readUpdate(w, r, start)
	if !ok {
		return
	}
	if p.Body(body) != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return
	}
	var u dearpost.KTUpdate
	if !decode(w, body, &u) {
		return
	}
	c, err := o.kt.witness.handle(r.Context(), domain, u)
	switch {
	case err == nil:
		writeCBOR(w, http.StatusOK, c)
	case errors.Is(err, errKTBehind):
		o.ktBehind(w)
	case errors.Is(err, errKTFork):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeKTFork, "")
	case errors.Is(err, errKTUnavailable):
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeKTUnavailable, "")
	case errors.Is(err, kt.ErrRejected), errors.Is(err, kt.ErrHeadRules), errors.Is(err, kt.ErrBadPath), errors.Is(err, kt.ErrMalformed):
		writeErr(w, http.StatusUnprocessableEntity, dearpost.ErrCodeKTRejected, err.Error())
	case errors.Is(err, ErrNoOffice), errors.Is(err, ErrOfficeDown):
		retryAfter(w, ktBehindRetry)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeKTBehind, "cannot reach the log's post office")
	default:
		o.internal(w, err)
	}
}

// ktBehind answers a cosign request of a log the witness is catching up
// with.
func (o *Office) ktBehind(w http.ResponseWriter) {
	retryAfter(w, ktBehindRetry)
	writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeKTBehind, "")
}
