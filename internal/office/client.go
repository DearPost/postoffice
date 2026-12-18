package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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

func (o *Office) handleLookup(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	address, ok := pathAddress(w, r)
	if !ok {
		return
	}
	if ok, wait := o.lookupLimit.allow(string(a.deviceID), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	_, domain := dearpost.SplitAddress(address)
	if o.isLocal(domain) {
		rec, err := o.localRecord(r.Context(), address)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchAddress, "")
			return
		}
		if errors.Is(err, errAddressClosed) {
			o.writeClosed(w, r.Context(), address)
			return
		}
		if err != nil {
			o.internal(w, err)
			return
		}
		writeCBOR(w, http.StatusOK, dearpost.LookupResponse{Record: rec})
		return
	}
	var lr dearpost.LookupResponse
	ctx, cancel := context.WithTimeout(r.Context(), fedTimeout)
	defer cancel()
	if !o.remote(w, r, ctx, domain, outbound{method: http.MethodGet, path: "/v0/federation/address/" + url.PathEscape(address), signer: o.cfg.Domains[0], limit: maxLookupAnswer}, &lr) {
		return
	}
	if err := lr.Record.Verify(); err != nil || lr.Record.Address != address {
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "remote record does not verify")
		return
	}
	writeCBOR(w, http.StatusOK, lr)
}

func (o *Office) handleClaim(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	address, ok := pathAddress(w, r)
	if !ok {
		return
	}
	if ok, wait := o.lookupLimit.allow(string(a.deviceID), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	_, domain := dearpost.SplitAddress(address)
	if o.isLocal(domain) {
		anchor(r)
		b, err := o.claimLocalPrekeys(r.Context(), address)
		o.writeBundle(w, r, address, b, err)
		return
	}
	var b dearpost.PrekeyBundle
	ctx, cancel := context.WithTimeout(r.Context(), fedTimeout)
	defer cancel()
	if !o.remote(w, r, ctx, domain, outbound{method: http.MethodPost, path: "/v0/federation/address/" + url.PathEscape(address) + "/prekeys", signer: o.cfg.Domains[0], limit: maxLookupAnswer}, &b) {
		return
	}
	err := b.Record.Verify() // as long as the other post office makes it
	anchor(r)
	if err != nil || b.Record.Address != address {
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "remote record does not verify")
		return
	}
	writeCBOR(w, http.StatusOK, b)
}

func (o *Office) writeBundle(w http.ResponseWriter, r *http.Request, address string, b dearpost.PrekeyBundle, err error) {
	switch {
	case errors.Is(err, errAddressClosed):
		o.writeClosed(w, r.Context(), address)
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
	ans, err := o.fed.call(ctx, domain, out)
	// The other post office answers when it likes, and the sender may run
	// it: the step counts from its answer (step.go).
	anchor(r)
	switch {
	case errors.Is(err, ErrNoOffice):
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
		return false
	case errors.Is(err, errOutBusy):
		o.metrics.refusedOutbound.Add(1)
		retryAfter(w, outWait)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "")
		return false
	case errors.Is(err, errAnswerLarge):
		o.metrics.refusedOutbound.Add(1)
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "answer too large")
		return false
	case err != nil:
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "")
		return false
	}
	defer ans.release()
	if ans.status/100 != 2 {
		// Pass the remote answer through, keeping Retry-After.
		if ans.retryAfter > 0 {
			retryAfter(w, ans.retryAfter-time.Second)
		}
		status := ans.status
		if status >= 500 && status != http.StatusServiceUnavailable {
			status = http.StatusBadGateway
		}
		var e dearpost.ErrorResponse
		if dearpost.Unmarshal(ans.data, &e) != nil || e.Error == "" {
			e = dearpost.ErrorResponse{Error: dearpost.ErrCodeOfficeDown}
		}
		writeCBOR(w, status, e)
		return false
	}
	if v == nil {
		return true
	}
	if err := dearpost.Unmarshal(ans.data, v); err != nil {
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "bad answer from the remote post office")
		return false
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
	// Only items that wait for the device are affected.
	o.metrics.acked.Add(int64(len(req.Acks)))
	anchor(r)
	if err := o.acks.write(r.Context(), ackRefs(a, req.Acks)); err != nil {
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
	if p.BodyHashed() && o.knownDevice(r.Context(), p.Signer) {
		// A device of the address (adding, revoking or replacing
		// devices): authenticated from the headers, its body read
		// within its own cap, so revoking a stolen device never waits
		// for the pool of unauthenticated bodies.
		if a = o.deviceFromHead(w, r, p); a == nil {
			return
		}
		if body, ok = o.readSigned(w, r, p, o.pickMem, a.address, maxSmallBody, minDeviceRate); !ok {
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
	if err := rec.Verify(); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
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
	if !o.refuseClosed(w, r, a) {
		return
	}
	old := a.record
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
	if _, known := old.Device(a.deviceID); !known || old.IsRevoked(a.deviceID) {
		// A device adds itself without confirmation from an existing device:
		// it may only add itself, and it waits 24 hours (PROTOCOL.md 6.5).
		self, _ := rec.Device(a.deviceID)
		if self.ActiveFrom+uint64(dearpost.MaxClockSkew.Seconds()) < uint64(now.Add(24*time.Hour).Unix()) {
			writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "an unconfirmed device becomes active after 24 hours")
			return
		}
		if len(rec.Devices) != len(old.Devices)+1 || len(rec.Revoked) != len(old.Revoked) {
			writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "an unconfirmed device may only add itself")
			return
		}
		for _, d := range old.Devices {
			if _, ok := rec.Device(d.DeviceID); !ok {
				writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "an unconfirmed device may only add itself")
				return
			}
		}
	}
	var ids [][]byte
	for _, d := range rec.Devices {
		if !rec.IsRevoked(d.DeviceID) {
			ids = append(ids, d.DeviceID)
		}
	}
	anchor(r) // checking the record took as long as its devices
	err = o.store.UpdateRecord(r.Context(), rec.Address, old.Version, rec.Version, dearpost.MustMarshal(rec), ids, now)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	var gone [][]byte
	for _, d := range old.Devices {
		if _, ok := rec.Device(d.DeviceID); !ok || rec.IsRevoked(d.DeviceID) {
			gone = append(gone, d.DeviceID)
		}
	}
	o.hub.dropDevices(rec.Address, gone) // revoked devices lose their stream
	o.hub.wakeAddress(rec.Address)       // other devices learn about the change
	writeCBOR(w, http.StatusOK, dearpost.LookupResponse{Record: rec})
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
	if err := o.store.AddPrekeys(r.Context(), keys, maxOneTimePrekeys); err != nil {
		o.internal(w, err)
		return
	}
	n, err := o.store.OneTimeCount(r.Context(), a.deviceID)
	if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.PrekeysStatus{OneTimeLeft: n})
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
		err = o.store.Block(r.Context(), a.address, dearpost.AddressHash(sender))
	} else {
		err = o.store.Unblock(r.Context(), a.address, dearpost.AddressHash(sender))
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
