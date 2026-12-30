package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

const maxOneTimePrekeys = 200

// ----- prekeys of a new device -----

// checkFirstPrekeys checks the prekeys of a registration or a rebind
// commit: at most dearpost.MaxFirstPrekeys one-time prekeys and one
// last-resort prekey, so the first request stays small.
func (o *Office) checkFirstPrekeys(prekeys []dearpost.Prekey, dev dearpost.DeviceCertificate) ([]store.Prekey, error) {
	n := map[string]int{}
	for _, p := range prekeys {
		n[p.Kind]++
	}
	if n[dearpost.PrekeyOneTime] > dearpost.MaxFirstPrekeys || n[dearpost.PrekeyLastResort] > 1 {
		return nil, fmt.Errorf("at most %d one-time prekeys and one last-resort prekey go with the first request; upload the rest with POST /v0/prekeys", dearpost.MaxFirstPrekeys)
	}
	return o.checkPrekeys(prekeys, dev)
}

func (o *Office) checkPrekeys(prekeys []dearpost.Prekey, dev dearpost.DeviceCertificate) ([]store.Prekey, error) {
	if err := checkPrekeyBatch(prekeys); err != nil {
		return nil, err
	}
	var out []store.Prekey
	for _, p := range prekeys {
		if !bytes.Equal(p.DeviceID, dev.DeviceID) {
			return nil, errors.New("prekey of another device")
		}
		if err := p.Verify(dev.DeviceKey); err != nil {
			return nil, err
		}
		exp := int64(p.Expires)
		if p.Kind == dearpost.PrekeyLastResort && exp <= o.cfg.Now().Unix() {
			return nil, errors.New("last-resort prekey already expired")
		}
		out = append(out, store.Prekey{DeviceID: p.DeviceID, PrekeyID: p.PrekeyID, Kind: p.Kind, Expires: exp, Data: dearpost.MustMarshal(p)})
	}
	return out, nil
}

// ----- lookup and prekeys -----

// clientAcceptances reads the optional body of a client's lookup or claim:
// the acceptances the person holds from the address (section 13.2).
func (o *Office) clientAcceptances(w http.ResponseWriter, r *http.Request) (*deviceAuth, []dearpost.Acceptance, bool) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return nil, nil, false
	}
	if len(body) == 0 {
		return a, nil, true
	}
	var req dearpost.ClaimRequest // a LookupRequest has the same shape
	if !decode(w, body, &req) {
		return nil, nil, false
	}
	if err := req.CheckShape(); err != nil || req.From != "" || req.OldEmail {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "bad acceptances")
		return nil, nil, false
	}
	return a, req.Acceptances, true
}

func (o *Office) handleLookup(w http.ResponseWriter, r *http.Request) {
	if identitySigned(r) {
		o.handleOwnLookup(w, r) // by a person without a device (ownlookup.go)
		return
	}
	a, acc, ok := o.clientAcceptances(w, r)
	if !ok {
		return
	}
	address, ok := pathAddress(w, r)
	if !ok {
		return
	}
	since, ok := uintParam(w, r, "kt_since")
	if !ok {
		return
	}
	if ok, wait := o.lookupLimit.allow(string(a.deviceID), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	if !o.admitLookup(w, a.person, address) {
		return
	}
	// The person's own address is answered also while its hosted domain is
	// suspended: a rebind on hold goes on, and they cancel it.
	_, domain := dearpost.SplitAddress(address)
	if own := address == a.address; own || o.isLocal(domain) {
		o.writeLocalLookup(w, r, address, since, own || o.samePerson(r.Context(), a.address, address))
		return
	}
	// The recipient's post office limits lookups of missing addresses per
	// writer (section 13.5), so it learns who looks up; it learns the same
	// from the letter anyway. The acceptances it issued go with the
	// lookup; this post office's own mean nothing there.
	fromDomain, ok := o.writerDomain(w, a.address)
	if !ok {
		return
	}
	miss, ok := o.takeOwnMiss(r.Context(), w, a.person, domain)
	if !ok {
		return
	}
	req := dearpost.MustMarshal(dearpost.LookupRequest{From: a.address, Acceptances: o.othersAcceptances(acc)})
	var lr dearpost.LookupResponse
	ctx, cancel := context.WithTimeout(r.Context(), fedTimeout)
	defer cancel()
	raw, ok := o.remoteSeen(w, r, ctx, domain, address, outbound{method: http.MethodPost, path: "/v0/federation/address/" + url.PathEscape(address) + ktSinceQuery(since), signer: fromDomain, small: req, limit: maxLookupAnswer, lookup: true}, &lr, miss.settle)
	if !ok {
		return
	}
	if err := o.recordError(lr.Record.Verify()); err != nil || lr.Record.Address != address {
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "remote record does not verify")
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

func (o *Office) handleClaim(w http.ResponseWriter, r *http.Request) {
	a, acc, ok := o.clientAcceptances(w, r)
	if !ok {
		return
	}
	address, ok := pathAddress(w, r)
	if !ok {
		return
	}
	since, ok := uintParam(w, r, "kt_since")
	if !ok {
		return
	}
	if ok, wait := o.lookupLimit.allow(string(a.deviceID), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	if !o.admitLookup(w, a.person, address) {
		return
	}
	_, domain := dearpost.SplitAddress(address)
	if o.isLocal(domain) {
		c := claimant{writer: a.person, history: o.accepted(r.Context(), acc, address, a.address, o.cfg.Now())}
		o.writeLocalClaim(w, r, address, since, c)
		return
	}
	// The recipient's post office limits claims per writer (section 13.5),
	// so it learns who claims; it learns the same from the letter anyway.
	fromDomain, ok := o.writerDomain(w, a.address)
	if !ok {
		return
	}
	miss, ok := o.takeOwnMiss(r.Context(), w, a.person, domain)
	if !ok {
		return
	}
	req := dearpost.MustMarshal(dearpost.ClaimRequest{From: a.address, Acceptances: o.othersAcceptances(acc)})
	var b dearpost.PrekeyBundle
	ctx, cancel := context.WithTimeout(r.Context(), fedTimeout)
	defer cancel()
	raw, ok := o.remoteSeen(w, r, ctx, domain, address, outbound{method: http.MethodPost, path: "/v0/federation/address/" + url.PathEscape(address) + "/prekeys" + ktSinceQuery(since), signer: fromDomain, small: req, limit: maxLookupAnswer, lookup: true}, &b, miss.settle)
	if !ok {
		return
	}
	err := o.recordError(b.Record.Verify()) // as long as the other post office makes it
	anchor(r)
	if err != nil || b.Record.Address != address {
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "remote record does not verify")
		return
	}
	writeRaw(w, http.StatusOK, raw)
}

// writerDomain returns the domain of a writer's address, which signs its
// requests to other post offices (section 10.1), and answers 403 if this
// post office does not serve it now, as for a hosted domain suspended.
func (o *Office) writerDomain(w http.ResponseWriter, address string) (string, bool) {
	_, domain := dearpost.SplitAddress(address)
	if !o.isLocal(domain) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "the domain of your address is not served here now")
		return "", false
	}
	return domain, true
}

func (o *Office) writeBundle(w http.ResponseWriter, r *http.Request, address string, since uint64, b dearpost.PrekeyBundle, err error) {
	switch {
	case wasIssued(err):
		o.writeGone(w, r.Context(), address, since, err)
	case errors.Is(err, store.ErrNotFound) && b.Record.Address == "":
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchAddress, "")
	case errors.Is(err, store.ErrNotFound):
		retryAfter(w, time.Hour)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeNoPrekeys, "recipient devices have no prekeys")
	case err != nil:
		o.internal(w, err)
	default:
		writeCBOR(w, http.StatusOK, b)
	}
}

// remote calls another post office for a client and translates failures
// into the answers of PROTOCOL.md section 5.2.
func (o *Office) remote(w http.ResponseWriter, r *http.Request, ctx context.Context, domain string, out outbound, v any) bool {
	_, ok := o.remoteRaw(w, r, ctx, domain, out, v)
	return ok
}

// remoteRaw is remote that also returns the exact bytes of a successful
// answer. Records and key transparency proofs are passed on in these bytes:
// hashes and signatures cover them exactly (PROTOCOL.md 16.3), so the
// office never re-encodes what it relays.
func (o *Office) remoteRaw(w http.ResponseWriter, r *http.Request, ctx context.Context, domain string, out outbound, v any) ([]byte, bool) {
	return o.remoteSeen(w, r, ctx, domain, "", out, v, nil)
}

// decodeAnswer decodes the answer of another post office, and counts one over
// a limit of the decoder.
func (o *Office) decodeAnswer(data []byte, v any) error {
	err := dearpost.Unmarshal(data, v)
	if errors.Is(err, dearpost.ErrDecodeLimit) {
		o.metrics.hitLimit("decode")
	}
	return err
}

// remoteSeen is remoteRaw that also shows seen the status and the body of
// the other post office's answer, or status 0 if there was none, before it
// is passed on. address is the one the request is about, if any: an answer
// about another one is not passed on (relay.go).
//
// A device returns a letter that no post office took after 7 days on which
// the reason lay with the recipient (section 8.4), so what it is told must
// say whose the trouble is (section 9.2): office-down with 502 is any
// failure of the other post office, office-down with 503 one of ours. What
// the other post office refuses with a reason of its own, such as
// no-prekeys, cache-full or rate-limited, is passed on as it came.
func (o *Office) remoteSeen(w http.ResponseWriter, r *http.Request, ctx context.Context, domain, address string, out outbound, v any, seen func(status int, data []byte)) ([]byte, bool) {
	ans, err := o.fed.call(ctx, domain, out)
	// The other post office answers when it likes, and the sender may run
	// it: the step counts from its answer (step.go).
	anchor(r)
	if seen != nil {
		seen(ans.status, ans.data)
	}
	switch {
	case errors.Is(err, ErrNoOffice):
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
		return nil, false
	case errors.Is(err, errOutBusy):
		o.metrics.refusedOutbound.Add(1)
		retryAfter(w, outWait)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "")
		return nil, false
	case errors.Is(err, errOwnTrouble):
		o.log.Error("call to another post office", "domain", domain, "err", err)
		retryAfter(w, officeDownRetry)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "")
		return nil, false
	case errors.Is(err, errAnswerLarge):
		o.metrics.refusedOutbound.Add(1)
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "answer too large")
		return nil, false
	case err != nil:
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "")
		return nil, false
	}
	if !o.passOn(r, ans) {
		o.metrics.hitLimit("passed-on")
		o.refuseBusy(w)
		return nil, false
	}
	if ans.status == http.StatusUnauthorized {
		// The other post office refuses us, not the device: it cannot check
		// our key now, for example for a minute after we changed it.
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "the other post office does not accept our signature now")
		return nil, false
	}
	if ans.status/100 != 2 {
		// Pass the remote answer through, keeping Retry-After.
		if ans.retryAfter > 0 {
			retryAfter(w, ans.retryAfter-time.Second)
		}
		var e dearpost.ErrorResponse
		switch {
		case dearpost.Unmarshal(ans.data, &e) != nil || e.Error == "", // a web server in front of it, or none of ours
			e.Error == dearpost.ErrCodeOfficeDown,
			ans.status >= 500 && ans.status != http.StatusServiceUnavailable: // "internal"
			writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "")
			return nil, false
		}
		pass := passableRefusal(&e, len(ans.data), address)
		anchor(r) // checking takes as long as the other post office makes it
		if !pass {
			o.metrics.hitLimit("broken-answers")
			writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "bad answer from the remote post office")
			return nil, false
		}
		// An error with a proof of an empty index, or with a move pointer
		// and the record it is checked against (address-moved), is
		// relayed as it came.
		writeRaw(w, ans.status, ans.data)
		return nil, false
	}
	if v == nil {
		return ans.data, true
	}
	if err := o.decodeAnswer(ans.data, v); err != nil {
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "bad answer from the remote post office")
		return nil, false
	}
	if !numbersPass(v) {
		o.metrics.hitLimit("broken-answers")
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "bad answer from the remote post office")
		return nil, false
	}
	return ans.data, true
}

// passOn keeps the memory of another post office's answer until the client
// has taken what is passed on of it, within what one person may hold at
// once (smallCap). It reports false, and keeps nothing, above that.
func (o *Office) passOn(r *http.Request, ans answer) bool {
	party, _ := networkKeys(o.clientAddr(r), false)
	if ha := headAuthOf(r); ha != nil && ha.device != nil {
		party = ha.device.person
	}
	n := int64(cap(ans.data))
	c := capKey{&o.sendMem.small, party, smallCap(o.sendMem)}
	if !takeAll(n, c) {
		ans.release()
		return false
	}
	drop := func() {
		giveAll(n, c)
		ans.release()
	}
	if !afterAnswer(r, drop) {
		drop() // outside Handler (tests)
	}
	return true
}

func (o *Office) handleAck(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	var req dearpost.AckRequest
	if !decode(w, body, &req) {
		return
	}
	if len(req.Acks) > maxRequestAcks {
		o.metrics.hitLimit("acks-per-request")
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "at most 1000 acknowledgements in one request")
		return
	}
	queued := capKey{&o.pickups, "acks:" + string(a.deviceID), acksPerDevice}
	if !takeAll(1, queued) {
		o.metrics.hitLimit("acks")
		retryAfter(w, busyRetry)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "earlier acknowledgements are still being written")
		return
	}
	defer giveAll(1, queued)
	// Only items that wait for the device are affected.
	refs := ackRefs(a.deviceID, req.Acks)
	req, body = dearpost.AckRequest{}, nil
	o.metrics.acked.Add(int64(len(refs)))
	anchor(r)
	if err := o.acks.write(r.Context(), refs); err != nil {
		o.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ----- device management -----

// knownDevice reports whether a request is signed by a device this office
// knows.
func (o *Office) knownDevice(ctx context.Context, signer string) bool {
	id, err := dearpost.FromB64(signer)
	if err != nil || len(id) != dearpost.DeviceIDSize {
		return false
	}
	_, err = o.store.DeviceAddress(ctx, id)
	return err == nil
}

func (o *Office) handleUpdateRecord(w http.ResponseWriter, r *http.Request) {
	now := o.cfg.Now()
	p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderDevice, now)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return
	}
	var a *deviceAuth
	var body []byte
	var ok bool
	known := o.knownDevice(r.Context(), p.Signer)
	if !known && !o.limitNetwork(w, r, o.selfAddLimit) {
		// Anybody can sign such a request with a key of their own, so they
		// are limited like rebinds, before anything is read. A device of
		// an address is not: revoking one never waits for others.
		o.metrics.hitLimit("self-add-network")
		return
	}
	if p.BodyHashed() && known {
		// A device of the address (adding, revoking or replacing
		// devices): authenticated from the headers, its body read
		// within its own cap, so revoking a stolen device never waits
		// for the pool of unauthenticated bodies.
		if a = o.deviceFromHead(w, r, p); a == nil {
			return
		}
		if body, ok = o.readSigned(w, r, p, o.pickMem, a.person, maxSmallBody, minDeviceRate); !ok {
			return
		}
	} else if body, ok = o.readBody(w, r); !ok {
		// A device adding itself: the record holds its key, so the body
		// comes before the signature can be checked.
		return
	}
	var rec dearpost.AddressRecord
	if !decode(w, body, &rec) {
		return
	}
	if rec.Rebind != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "rebinds go through /v0/rebind")
		return
	}
	if a == nil {
		if p.Body(body) != nil {
			writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
			return
		}
		if a = o.verifyDeviceOrFail(w, r, p, &rec); a == nil {
			return
		}
	}
	old, err := o.recordOf(r.Context(), a)
	if err != nil {
		o.authFailed(w, err)
		return
	}
	// One signature shows whether the record comes from the identity key it
	// names. Its devices are checked once it is known to be the next record
	// of the address, and then only what the address does not have yet
	// (VerifyDevices below).
	if !numbersPass(&rec) {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, errNumber.Error())
		return
	}
	if err := rec.VerifySignature(); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	// A device that is in no record yet signed with the record it sent, which
	// anybody can make. Only the identity key shows that it is the person's.
	own := rec.IdentityKey.Equal(old.IdentityKey) || rec.IdentityKey.Equal(ownerKey(old, now))
	if !a.closed.IsZero() && !a.away {
		o.writeClosed(w, r.Context(), a.address, 0, own)
		return
	}
	if a.away || rec.Address != a.address && o.samePerson(r.Context(), rec.Address, a.address) {
		// The person left this address (section 6.8). A device of theirs
		// that has not heard of it yet, or one that comes back with the
		// recovery code, learns where to go; anyone else learns what a
		// lookup says.
		if own && o.answeredLeft(w, r.Context(), rec.Address, 0) || o.answeredGone(w, r.Context(), rec.Address, 0, own) {
			return
		}
	}
	if old.RebindPending(now) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "a rebind of this address is on hold; cancel it or wait until it ends")
		return
	}
	if old.Rebind != nil {
		// The hold is over: retire the old identity's devices first.
		if err := o.finishRebindOf(r.Context(), old.Address); err != nil {
			o.internal(w, err)
			return
		}
	}
	switch {
	case rec.Address != old.Address:
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "")
		return
	case !rec.IdentityKey.Equal(old.IdentityKey):
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "identity key changes go through rebind")
		return
	case rec.Version != old.Version+1:
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "version must grow by exactly 1")
		return
	}
	if c, known := old.Device(a.deviceID); known && !old.IsRevoked(a.deviceID) && notActive(c, now) {
		// A device that is not active yet changes nothing: it could
		// otherwise make itself active at once, or revoke the owner's
		// devices, and so skip the 24 hours that let the owner see it and
		// revoke it (PROTOCOL.md 6.5).
		writeWaiting(w, c)
		return
	}
	if err := o.recordError(rec.VerifyDevices(&old)); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	// Whoever signs it, the record keeps what the device ids of the old one
	// stand for (PROTOCOL.md 6.4): otherwise the holder of the identity key
	// could give the id of an active device to a key of their own.
	if err := old.CheckNext(rec); err != nil {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, err.Error())
		return
	}
	adds, secures := recordChange(old, rec, now)
	change := store.RecordChanged
	if secures && !adds {
		change = store.RecordSecured
	}
	if _, known := old.Device(a.deviceID); !known || old.IsRevoked(a.deviceID) {
		change = store.RecordSelfAdd
		// A device adds itself without confirmation from an existing device:
		// it changes nothing else, and it waits 24 hours (PROTOCOL.md 6.5).
		if err := old.CheckAddsItself(rec, a.deviceID); err != nil {
			writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, err.Error())
			return
		}
		self, _ := rec.Device(a.deviceID)
		if self.ActiveFrom+uint64(dearpost.MaxClockSkew.Seconds()) < uint64(now.Add(24*time.Hour).Unix()) {
			writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "an unconfirmed device becomes active after 24 hours")
			return
		}
	}
	before, _ := waitingDevices(old, now)
	if n, next := waitingDevices(rec, now); n > max(before, maxWaitingDevices) {
		o.metrics.hitLimit("devices-waiting")
		o.tooMany(w, dearpost.ErrCodeRateLimited, next.Sub(now), "too many devices of the address wait to become active; confirm or revoke one")
		return
	}
	var ids [][]byte
	for _, d := range rec.Devices {
		if !rec.IsRevoked(d.DeviceID) {
			ids = append(ids, d.DeviceID)
		}
	}
	// The version enters the key transparency log in the transaction that
	// stores it, or neither happens (16.6); its index is computed before.
	o.kt.indexOf(rec.Address)
	anchor(r) // checking the record took as long as its devices
	news := deviceNews(old, rec, now)
	news.Change = change
	err = o.store.UpdateRecordTelling(r.Context(), rec.Address, old.Version, rec.Version, dearpost.MustMarshal(rec), ids, news, now)
	if errors.Is(err, store.ErrDeviceInUse) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "device id in use")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "")
		return
	}
	if o.kt.writeRefused(w, err) {
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	if !known {
		o.selfAddLimit.refund(o.clientAddr(r)) // it was the person's device
	}
	var gone [][]byte
	for _, d := range old.Devices {
		if _, ok := rec.Device(d.DeviceID); !ok || rec.IsRevoked(d.DeviceID) {
			gone = append(gone, d.DeviceID)
		}
	}
	o.hub.dropDevices(rec.Address, gone) // revoked devices lose their stream
	o.hub.wakeAddress(rec.Address)       // other devices learn about the change
	if len(news.Added) > 0 {
		o.pokePush() // also those that hold no stream
	}
	o.hub.recordChanged(rec.Address, rec.Version)
	// The answer carries the pending binding of the new version (16.6),
	// with the steps from the version the device knows.
	since := old.Version
	if s, err := strconv.ParseUint(r.URL.Query().Get("kt_since"), 10, 64); err == nil && s < since {
		since = s
	}
	o.writeOwnProof(w, r.Context(), rec.Address, since)
}

// maxWaitingDevices is the most devices of a record that wait for their 24
// hours while another is added. Whoever has the identity key can add
// devices, and the owner has those 24 hours to see and revoke them: this
// keeps them few. A person who sets up a phone again and again has four
// tries a day, and any number once another device confirms them.
const maxWaitingDevices = 4

// waitingDevices returns how many devices of a record are neither active
// nor revoked, and when the first of them becomes active.
func waitingDevices(rec dearpost.AddressRecord, now time.Time) (n int, next time.Time) {
	for _, d := range rec.Devices {
		if rec.IsRevoked(d.DeviceID) || !notActive(d, now) {
			continue
		}
		n++
		if at := time.Unix(int64(min(d.ActiveFrom, 1<<62)), 0); next.IsZero() || at.Before(next) {
			next = at
		}
	}
	return n, next
}

// recordChange reports whether the next version of a record adds devices,
// and whether it secures the address: it revokes a device that was not
// revoked, or makes one active that was waiting.
func recordChange(old, rec dearpost.AddressRecord, now time.Time) (adds, secures bool) {
	for _, d := range rec.Devices {
		if _, known := old.Device(d.DeviceID); !known {
			adds = true
		}
	}
	for _, d := range old.Devices {
		if old.IsRevoked(d.DeviceID) {
			continue
		}
		next, in := rec.Device(d.DeviceID)
		if !in || rec.IsRevoked(d.DeviceID) || notActive(d, now) && !notActive(next, now) {
			secures = true
		}
	}
	return adds, secures
}

// verifyUploaded checks a record that a device of this post office sent.
// Everybody who writes to the address gets it, so its numbers have the same
// bound as in an answer of another post office (relay.go).
func (o *Office) verifyUploaded(rec *dearpost.AddressRecord) error {
	if !numbersPass(rec) {
		return errNumber
	}
	return o.recordError(rec.Verify())
}

var errNumber = errors.New("a number is larger than 2^53 - 1")

// recordError passes on the error of a record that does not verify, and
// counts one that holds more than a record may (PROTOCOL.md 6.4).
func (o *Office) recordError(err error) error {
	if errors.Is(err, dearpost.ErrRecordTooLarge) {
		o.metrics.hitLimit("record-size")
	}
	return err
}

// deviceNews is what the next version of a record tells the person's
// devices (section 6.5): one alert for each device it adds that waits its
// 24 hours, to every device that was active before; and which alerts have
// served their purpose, since another device confirmed or revoked the one
// they tell of. A device another one confirms while adding it waits for
// nothing, and there is no alert.
func deviceNews(old, rec dearpost.AddressRecord, now time.Time) store.DeviceNews {
	var n store.DeviceNews
	var active [][]byte
	for _, d := range old.ActiveDevices(now) {
		active = append(active, d.DeviceID)
	}
	for _, d := range rec.Devices {
		if _, known := old.Device(d.DeviceID); known || rec.IsRevoked(d.DeviceID) || !notActive(d, now) || len(active) == 0 {
			continue
		}
		n.Added = append(n.Added, store.Alert{
			Item: store.Item{ID: d.DeviceID, Expires: now.Add(dearpost.EnvelopeTTL).Unix(),
				Data: dearpost.MustMarshal(dearpost.DeviceAlert{ID: d.DeviceID, Version: rec.Version})},
			Devices: active,
		})
	}
	for _, d := range old.Devices {
		if old.IsRevoked(d.DeviceID) {
			continue
		}
		next, in := rec.Device(d.DeviceID)
		if !in || rec.IsRevoked(d.DeviceID) || next.ActiveFrom < d.ActiveFrom && !notActive(next, now) {
			n.Settled = append(n.Settled, d.DeviceID)
		}
	}
	return n
}

func (o *Office) handleUploadPrekeys(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	var req dearpost.PrekeysUpload
	if !decode(w, body, &req) {
		return
	}
	keys, err := o.checkPrekeys(req.Prekeys, a.cert)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	anchor(r) // checking the prekeys took as long as their number
	st, err := o.store.UploadPrekeys(r.Context(), a.deviceID, keys, maxOneTimePrekeys)
	if err != nil {
		o.prekeyError(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, prekeysStatus(st))
}

func (o *Office) handleBlock(w http.ResponseWriter, r *http.Request)   { o.blockOp(w, r, true) }
func (o *Office) handleUnblock(w http.ResponseWriter, r *http.Request) { o.blockOp(w, r, false) }

func (o *Office) blockOp(w http.ResponseWriter, r *http.Request, block bool) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	var req dearpost.BlockRequest
	if !decode(w, body, &req) {
		return
	}
	sender, err := dearpost.NormalizeAddress(req.Address)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid address")
		return
	}
	anchor(r)
	if block {
		err = o.store.Block(r.Context(), a.person, dearpost.AddressHash(sender))
	} else {
		// A block holds for every address of a person here (section 6.8),
		// so it ends for every one.
		var names [][]byte
		if names, err = o.senderHashes(r.Context(), sender); err == nil {
			err = o.store.Unblock(r.Context(), a.person, names...)
		}
	}
	if errors.Is(err, store.ErrBlocksFull) {
		o.metrics.hitLimit("blocks")
		o.tooMany(w, dearpost.ErrCodeRateLimited, 24*time.Hour, "the address blocks as many senders as one may; unblock one first")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
