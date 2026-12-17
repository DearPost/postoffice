package office

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

const maxOneTimePrekeys = 200

// ----- registration -----

func (o *Office) handleRegister(w http.ResponseWriter, r *http.Request) {
	now := o.cfg.Now()
	if o.cfg.Registration != RegistrationOpen {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "registration is closed")
		return
	}
	if ok, wait := o.registerLimit.allow(o.clientIP(r), now); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	body, ok := readBody(w, r, maxSmallBody)
	if !ok {
		return
	}
	var req dearpost.RegisterRequest
	if !decode(w, body, &req) {
		return
	}
	rec := req.Record
	if err := rec.Verify(); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	_, domain := dearpost.SplitAddress(rec.Address)
	switch {
	case !o.isLocal(domain):
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "domain is not served here")
		return
	case rec.Version != 1 || len(rec.Devices) != 1 || len(rec.Revoked) != 0:
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a new address starts with version 1 and one device")
		return
	case o.reserved.IsReserved(rec.Address):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeNameReserved, "")
		return
	}
	dev := rec.Devices[0]
	if dev.ActiveFrom > uint64(now.Add(dearpost.MaxClockSkew).Unix()) {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "first device must be active now")
		return
	}
	keys, err := o.checkPrekeys(req.Prekeys, dev)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	err = o.store.CreateAddress(r.Context(), rec.Address, dearpost.AddressHash(rec.Address), dearpost.MustMarshal(rec), dev.DeviceID, now)
	if errors.Is(err, store.ErrNameTaken) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeNameTaken, "")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	if err := o.store.AddPrekeys(r.Context(), keys, maxOneTimePrekeys); err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusCreated, dearpost.LookupResponse{Record: rec})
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
		if err != nil {
			o.internal(w, err)
			return
		}
		writeCBOR(w, http.StatusOK, dearpost.LookupResponse{Record: rec})
		return
	}
	var lr dearpost.LookupResponse
	if !o.remote(w, r.Context(), domain, http.MethodGet, "/v0/federation/address/"+url.PathEscape(address), o.cfg.Domains[0], nil, &lr) {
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
		b, err := o.claimLocalPrekeys(r.Context(), address)
		o.writeBundle(w, b, err)
		return
	}
	var b dearpost.PrekeyBundle
	if !o.remote(w, r.Context(), domain, http.MethodPost, "/v0/federation/address/"+url.PathEscape(address)+"/prekeys", o.cfg.Domains[0], nil, &b) {
		return
	}
	if err := b.Record.Verify(); err != nil || b.Record.Address != address {
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "remote record does not verify")
		return
	}
	writeCBOR(w, http.StatusOK, b)
}

func (o *Office) writeBundle(w http.ResponseWriter, b dearpost.PrekeyBundle, err error) {
	switch {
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
func (o *Office) remote(w http.ResponseWriter, ctx context.Context, domain, method, path, signer string, body []byte, out any) bool {
	resp, data, err := o.fed.do(ctx, domain, method, path, signer, body)
	switch {
	case errors.Is(err, ErrNoOffice):
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
		return false
	case err != nil:
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "")
		return false
	}
	if resp.StatusCode/100 != 2 {
		// Pass the remote answer through, keeping Retry-After.
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		status := resp.StatusCode
		if status >= 500 && status != http.StatusServiceUnavailable {
			status = http.StatusBadGateway
		}
		var e dearpost.ErrorResponse
		if dearpost.Unmarshal(data, &e) != nil || e.Error == "" {
			e = dearpost.ErrorResponse{Error: dearpost.ErrCodeOfficeDown}
		}
		writeCBOR(w, status, e)
		return false
	}
	if out == nil {
		return true
	}
	if err := dearpost.Unmarshal(data, out); err != nil {
		writeErr(w, http.StatusBadGateway, dearpost.ErrCodeOfficeDown, "bad answer from the remote post office")
		return false
	}
	return true
}

// ----- sending -----

func (o *Office) handleSend(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, dearpost.MaxEnvelopeSize)
	if !ok {
		return
	}
	a := o.requireDevice(w, r, body)
	if a == nil {
		return
	}
	if ok, wait := o.sendLimit.allow(a.address, o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	var env dearpost.Envelope
	if !decode(w, body, &env) {
		return
	}
	if err := env.CheckShape(); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	_, domain := dearpost.SplitAddress(env.To)
	if o.isLocal(domain) {
		o.writeDeliveryResult(w, o.deliverLocal(r.Context(), env, a.address))
		return
	}
	_, fromDomain := dearpost.SplitAddress(a.address)
	payload := dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: a.address})
	if o.remote(w, r.Context(), domain, http.MethodPost, "/v0/federation/envelopes", fromDomain, payload, nil) {
		w.WriteHeader(http.StatusAccepted)
	}
}

func (o *Office) writeDeliveryResult(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		w.WriteHeader(http.StatusAccepted)
	case errors.Is(err, errNoAddress):
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchAddress, "")
	case errors.Is(err, errCacheFull):
		retryAfter(w, 15*time.Minute)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeCacheFull, "")
	default:
		o.internal(w, err)
	}
}

// ----- receiving -----

func (o *Office) pendingItems(ctx context.Context, deviceID []byte) ([]dearpost.InboxItem, error) {
	stored, err := o.store.PendingFor(ctx, deviceID, 100)
	if err != nil {
		return nil, err
	}
	items := make([]dearpost.InboxItem, 0, len(stored))
	for _, s := range stored {
		it := dearpost.InboxItem{Kind: s.Kind}
		switch s.Kind {
		case store.KindEnvelope:
			var e dearpost.Envelope
			if err := dearpost.Unmarshal(s.Data, &e); err != nil {
				return nil, err
			}
			it.Envelope = &e
		case store.KindReturn:
			var rn dearpost.ReturnNotice
			if err := dearpost.Unmarshal(s.Data, &rn); err != nil {
				return nil, err
			}
			it.Return = &rn
		}
		items = append(items, it)
	}
	return items, nil
}

func (o *Office) handleInbox(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	items, err := o.pendingItems(r.Context(), a.deviceID)
	if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.InboxResponse{Items: items})
}

func (o *Office) handleAck(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, maxSmallBody)
	if !ok {
		return
	}
	a := o.requireDevice(w, r, body)
	if a == nil {
		return
	}
	var req dearpost.AckRequest
	if !decode(w, body, &req) {
		return
	}
	for _, ack := range req.Acks {
		if err := o.ack(r.Context(), a, ack); err != nil {
			o.internal(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (o *Office) ack(ctx context.Context, a *deviceAuth, ack dearpost.Ack) error {
	o.hub.acked(ack.Kind, ack.ID)
	return o.store.Ack(ctx, ack.Kind, ack.ID, a.deviceID)
}

// ----- device management -----

func (o *Office) handleUpdateRecord(w http.ResponseWriter, r *http.Request) {
	now := o.cfg.Now()
	body, ok := readBody(w, r, maxSmallBody)
	if !ok {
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
	a, err := o.authDevice(r, body, &rec)
	if err != nil {
		if errors.Is(err, errUnauthorized) {
			writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		} else {
			o.internal(w, err)
		}
		return
	}
	old := a.record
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
	err = o.store.UpdateRecord(r.Context(), rec.Address, old.Version, rec.Version, dearpost.MustMarshal(rec), ids, now)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	o.hub.wakeAddress(rec.Address) // other devices learn about the change
	writeCBOR(w, http.StatusOK, dearpost.LookupResponse{Record: rec})
}

func (o *Office) handleUploadPrekeys(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, maxSmallBody)
	if !ok {
		return
	}
	a := o.requireDevice(w, r, body)
	if a == nil {
		return
	}
	var req dearpost.PrekeysUpload
	if !decode(w, body, &req) {
		return
	}
	cert, _ := a.record.Device(a.deviceID)
	keys, err := o.checkPrekeys(req.Prekeys, cert)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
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
	body, ok := readBody(w, r, maxSmallBody)
	if !ok {
		return
	}
	a := o.requireDevice(w, r, body)
	if a == nil {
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

func (o *Office) handlePush(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, maxSmallBody)
	if !ok {
		return
	}
	a := o.requireDevice(w, r, body)
	if a == nil {
		return
	}
	var req dearpost.PushRegistration
	if !decode(w, body, &req) {
		return
	}
	if len(req.Handle) == 0 || len(req.Handle) > 512 {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "bad handle")
		return
	}
	if err := o.store.SetPushHandle(r.Context(), a.deviceID, req.Handle); err != nil {
		o.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
