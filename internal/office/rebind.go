package office

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Rebinding an address after its owner lost every device and every copy
// of the identity key (PROTOCOL.md, section 6.7). Only the account the
// address was registered with can ask.
// The new identity waits 7 days; the old devices keep receiving letters,
// get an alert at once and can cancel. The new identity never receives a
// letter sealed to the old one: when the hold ends, letters still waiting
// for the old devices go back to their senders.

// rebindCooldown is how long after a cancelled rebind the address cannot
// be rebound again, so a thief cannot keep the owner busy cancelling.
const rebindCooldown = dearpost.RebindHold

// rebindRetry is the Retry-After of a commit that found no room for its
// alert; it is far shorter than a ticket lives (ticketTTL).
const rebindRetry = time.Minute

func (o *Office) handleRebind(w http.ResponseWriter, r *http.Request) {
	// Rebind works in every registration mode, closed included, as long
	// as the office can check the account (section 6.7).
	if !o.rebindEnabled() {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this post office cannot prove who registered an address")
		return
	}
	if !o.limitNetwork(w, r, o.rebindLimit) {
		return
	}
	body, ok := o.readBody(w, r)
	if !ok {
		return
	}
	var req dearpost.RebindRequest
	if !decode(w, body, &req) {
		return
	}
	t, e := o.rebind(r.Context(), &req)
	if e != nil && e.code == dearpost.ErrCodeAddressMoved {
		o.writeMoved(w, r.Context(), req.Address, 0)
		return
	}
	if e != nil {
		o.writeAPIError(w, e)
		return
	}
	writeCBOR(w, http.StatusOK, t)
}

func (o *Office) rebind(ctx context.Context, req *dearpost.RebindRequest) (*dearpost.RebindTicket, *apiError) {
	now := o.cfg.Now()
	addr, err := dearpost.NormalizeAddress(req.Address)
	if err != nil || addr != req.Address {
		return nil, refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid address")
	}
	if _, domain := dearpost.SplitAddress(addr); !o.isLocal(domain) {
		return nil, refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, "domain is not served here")
	}
	p, e := o.startProof(ctx, req.Challenge, req.Attestation)
	if e != nil {
		return nil, e
	}
	if e := o.signIn(ctx, p, req.Binding(), req.Attestation); e != nil {
		return nil, e
	}
	// Only the account an address was registered with learns anything
	// about the address: one that does not exist, was registered without
	// an account or with another account gets the same answer, so rebinds
	// cannot be used to list addresses.
	account, err := o.store.AddressAccount(ctx, addr)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, internalError(o, err)
	}
	if err != nil || !hmac.Equal(account, p.account) {
		return nil, refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, "this account cannot rebind this address")
	}
	rec, err := o.localRecord(ctx, addr)
	if errors.Is(err, errAddressClosed) {
		return nil, refuse(http.StatusGone, dearpost.ErrCodeAddressClosed, "the address is closed")
	}
	if errors.Is(err, errAddressMoved) {
		return nil, refuse(http.StatusGone, dearpost.ErrCodeAddressMoved, "") // handleRebind says where to
	}
	if err != nil {
		return nil, internalError(o, err)
	}
	switch {
	case rec.IdentityKey.Equal(req.IdentityKey):
		return nil, refuse(http.StatusConflict, dearpost.ErrCodeConflict, "the address is bound to this identity key")
	case rec.RebindPending(now):
		return nil, refuse(http.StatusConflict, dearpost.ErrCodeConflict, "a rebind of this address is on hold")
	}
	row, err := o.store.RebindState(ctx, addr)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, internalError(o, err)
	}
	if err == nil && row.State == store.RebindCancelled {
		if until := time.Unix(row.CancelledAt, 0).Add(rebindCooldown); now.Before(until) {
			return nil, &apiError{status: http.StatusTooManyRequests, code: dearpost.ErrCodeRateLimited, msg: "a rebind of this address was cancelled recently", retry: until.Sub(now)}
		}
	}
	// The attestation of the app comes last: a refused request costs no
	// call to Google and keeps no App Attest key.
	if e := o.attestProof(ctx, p, req.Binding(), req.Attestation); e != nil {
		return nil, e
	}
	if err := o.store.ConsumeProof(ctx, p.store, now); err != nil {
		switch {
		case errors.Is(err, store.ErrChallengeUsed):
			return nil, refuse(http.StatusForbidden, dearpost.ErrCodeChallengeExpired, "fetch a new challenge")
		case errors.Is(err, store.ErrKeyUsed), errors.Is(err, store.ErrCounter):
			return nil, refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "App Attest key replayed")
		}
		return nil, internalError(o, err)
	}
	activeFrom := uint64(now.Add(dearpost.RebindHold).Unix()) + 1
	return &dearpost.RebindTicket{
		Record:     rec,
		ActiveFrom: activeFrom,
		Ticket:     o.secrets.newTicket(addr, req.IdentityKey.Fingerprint(), rec.Version, activeFrom, now),
	}, nil
}

func (o *Office) handleRebindCommit(w http.ResponseWriter, r *http.Request) {
	// Rebind works in every registration mode, closed included, as long
	// as the office can check the account (section 6.7).
	if !o.rebindEnabled() {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this post office cannot prove who registered an address")
		return
	}
	if !o.limitNetwork(w, r, o.rebindLimit) {
		return
	}
	body, ok := o.readBody(w, r)
	if !ok {
		return
	}
	var c dearpost.RebindCommit
	if !decode(w, body, &c) {
		return
	}
	since, ok := uintParam(w, r, "kt_since")
	if !ok {
		return
	}
	if e := o.commitRebind(r.Context(), &c); e != nil {
		o.writeAPIError(w, e)
		return
	}
	// The answer carries the pending binding of the new version (16.6).
	o.writeOwnProof(w, r.Context(), c.Record.Address, since)
}

// writeOwnProof answers a record change with the stored record and the
// proof that carries its pending binding (section 16.6), with the steps
// from the version the device knows.
func (o *Office) writeOwnProof(w http.ResponseWriter, ctx context.Context, address string, since uint64) {
	stored, p, err := o.kt.proof(ctx, address, since)
	if err != nil || stored == nil {
		o.internal(w, errors.Join(err, errors.New("changed address has no proof")))
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.LookupResponse{Record: *stored, KTProof: p})
}

func (o *Office) commitRebind(ctx context.Context, c *dearpost.RebindCommit) *apiError {
	now := o.cfg.Now()
	rec := c.Record
	if err := o.recordError(rec.Verify()); err != nil {
		return refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
	}
	if rec.Rebind == nil || len(rec.Devices) != 1 || len(rec.Revoked) != 0 || rec.TakesUsedDevice() {
		return refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a rebind record has one new device, with an id of its own")
	}
	encoded := dearpost.MustMarshal(rec)
	stored, _, err := o.store.Record(ctx, rec.Address)
	missing := errors.Is(err, store.ErrNotFound)
	switch {
	case err != nil && !missing:
		return internalError(o, err)
	case !missing && bytes.Equal(stored, encoded):
		// Committed before; the answer was lost. This comes before the
		// ticket and every other check that depends on the time, so a late
		// repeat gets the same answer. The prekeys were stored with the
		// record and are not added again. Only a request that carries the
		// stored record itself is answered here: anything else goes on to
		// the ticket, so whether the address exists stays unknown to
		// whoever holds none.
		return nil
	}
	if _, domain := dearpost.SplitAddress(rec.Address); !o.isLocal(domain) {
		return refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, "domain is not served here")
	}
	prev := rec.Rebind.Previous
	fp := rec.IdentityKey.Fingerprint()
	if err := o.secrets.checkTicket(c.Ticket, rec.Address, fp, prev.Version, rec.Rebind.ActiveFrom, now); err != nil {
		return refuse(http.StatusForbidden, dearpost.ErrCodeChallengeExpired, "the rebind ticket is not valid; start again")
	}
	dev := rec.Devices[0]
	keys, err := o.checkFirstPrekeys(c.Prekeys, dev)
	if err != nil {
		return refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
	}
	if missing || !bytes.Equal(stored, dearpost.MustMarshal(prev)) {
		return refuse(http.StatusConflict, dearpost.ErrCodeConflict, "the address record changed; start again")
	}
	if exists, err := o.store.DeviceExists(ctx, dev.DeviceID); err != nil {
		return internalError(o, err)
	} else if exists {
		return refuse(http.StatusConflict, dearpost.ErrCodeConflict, "device id in use")
	}
	alertID := make([]byte, 16)
	if _, err := rand.Read(alertID); err != nil {
		return internalError(o, err)
	}
	alert := dearpost.RebindAlert{
		ID:                  alertID,
		Address:             rec.Address,
		IdentityFingerprint: fp,
		Version:             rec.Version,
		Requested:           uint64(now.Unix()),
		ActiveFrom:          rec.Rebind.ActiveFrom,
	}
	var old [][]byte
	for _, d := range prev.Devices {
		if !prev.IsRevoked(d.DeviceID) {
			old = append(old, d.DeviceID)
		}
	}
	// The version enters the key transparency log in the transaction that
	// stores it (section 16.6); its index is computed before.
	o.kt.indexOf(rec.Address)
	err = o.store.StartRebind(ctx, store.RebindStart{
		Address:     rec.Address,
		PrevVersion: prev.Version,
		Version:     rec.Version,
		Record:      encoded,
		NewDevices:  [][]byte{dev.DeviceID},
		ActiveFrom:  int64(rec.Rebind.ActiveFrom),
		Alert: store.Item{
			ID:      alertID,
			Expires: int64(rec.Rebind.ActiveFrom),
			Data:    dearpost.MustMarshal(alert),
		},
		AlertDevices: old,
		Prekeys:      keys,
		MaxOneTime:   maxOneTimePrekeys,
	}, now)
	if errors.Is(err, store.ErrConflict) {
		return refuse(http.StatusConflict, dearpost.ErrCodeConflict, "the address record changed; start again")
	}
	if errors.Is(err, store.ErrClosed) {
		return refuse(http.StatusGone, dearpost.ErrCodeAddressClosed, "the address is closed")
	}
	if errors.Is(err, store.ErrCacheFull) {
		// No rebind starts without its alert to the old devices. Alerts
		// are not capped, so this is only a store that cannot write:
		// retry soon, well within the ticket's lifetime.
		return &apiError{status: http.StatusServiceUnavailable, code: dearpost.ErrCodeCacheFull, msg: "", retry: rebindRetry}
	}
	if e := o.kt.refusal(err); e != nil {
		return e
	}
	if err != nil {
		return internalError(o, err)
	}
	// The old devices hear about it now, not at their delivery hour.
	o.hub.wakeAddress(rec.Address)
	o.hub.recordChanged(rec.Address, rec.Version)
	o.pokePush() // the store queued their wake-ups with the alert
	return nil
}

// handleRebindCancel takes the record that cancels a rebind on hold. It is
// signed by the old identity key and sent by one of its devices, or by a
// request signed by the old identity key itself (handleOwnCancel). A hold
// goes on, and can be cancelled, while the address's domain is suspended
// and after it passed to another owner: whoever has the address at the end
// also has its place and may change it for another one.
func (o *Office) handleRebindCancel(w http.ResponseWriter, r *http.Request) {
	if identitySigned(r) {
		o.handleOwnCancel(w, r) // by a person without a device (ownlookup.go)
		return
	}
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	cur, err := o.recordOf(r.Context(), a)
	if err != nil {
		o.authFailed(w, err)
		return
	}
	o.cancelRebind(w, r, cur, body, a.deviceID)
}

// cancelRebind restores the previous identity of the address whose
// current record is cur with the record in body. device is the device
// that sent it, which must be one of the previous identity, or nil for a
// request the previous identity key signed.
func (o *Office) cancelRebind(w http.ResponseWriter, r *http.Request, cur dearpost.AddressRecord, body, device []byte) {
	now := o.cfg.Now()
	var rec dearpost.AddressRecord
	if !decode(w, body, &rec) {
		return
	}
	if err := o.recordError(rec.Verify()); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	encoded := dearpost.MustMarshal(rec)
	// The device knows the record it cancels, or an older one.
	since := cur.Version
	if s, err := strconv.ParseUint(r.URL.Query().Get("kt_since"), 10, 64); err == nil && s < since {
		since = s
	}
	if bytes.Equal(dearpost.MustMarshal(cur), encoded) {
		// Cancelled before: the device knew the version it cancelled.
		o.writeOwnProof(w, r.Context(), rec.Address, min(since, cur.Version-1))
		return
	}
	if !cur.RebindPending(now) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "no rebind on hold")
		return
	}
	prev := cur.Rebind.Previous
	if _, ok := prev.Device(device); device != nil && (!ok || prev.IsRevoked(device)) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "only a device of the previous identity cancels a rebind")
		return
	}
	if rec.Address != cur.Address || rec.Version != cur.Version+1 || rec.Rebind != nil ||
		!rec.IdentityKey.Equal(prev.IdentityKey) || !rec.SameDevices(prev) {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a cancel restores the devices and revocations of the previous record, byte for byte, with the next version")
		return
	}
	var remove [][]byte
	for _, d := range cur.Devices {
		remove = append(remove, d.DeviceID)
	}
	o.kt.indexOf(rec.Address) // outside the transaction that stores the record
	err := o.store.CancelRebind(r.Context(), rec.Address, cur.Version, rec.Version, encoded, remove, now)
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
	o.hub.dropDevices(rec.Address, remove)
	o.hub.wakeAddress(rec.Address)
	o.hub.recordChanged(rec.Address, rec.Version)
	o.writeOwnProof(w, r.Context(), rec.Address, since)
}

// finishRebinds ends the holds that are over: the old identity's devices
// are removed, and letters still waiting for them expire so the sweep
// returns them to their senders.
func (o *Office) finishRebinds(ctx context.Context) {
	now := o.cfg.Now()
	rows, err := o.store.DueRebinds(ctx, now, 100)
	if err != nil {
		o.log.Warn("due rebinds", "err", err)
		return
	}
	for _, row := range rows {
		if err := o.finishRebind(ctx, row, now); err != nil {
			o.log.Warn("finish rebind", "err", err)
		}
	}
}

func (o *Office) finishRebind(ctx context.Context, row store.RebindRow, now time.Time) error {
	rec, err := o.storedRecord(ctx, row.Address)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, d := range rec.Devices {
		if !rec.IsRevoked(d.DeviceID) {
			keep[string(d.DeviceID)] = true
		}
	}
	all, err := o.store.AddressDevices(ctx, row.Address)
	if err != nil {
		return err
	}
	var remove [][]byte
	for _, id := range all {
		if !keep[string(id)] {
			remove = append(remove, id)
		}
	}
	if err := o.store.FinishRebind(ctx, row.Address, row.Version, remove, now); err != nil {
		return err
	}
	o.hub.dropDevices(row.Address, remove)
	return nil
}

// finishRebindOf ends the hold of one address now if it is over; record
// updates call it so they never race the sweep.
func (o *Office) finishRebindOf(ctx context.Context, address string) error {
	row, err := o.store.RebindState(ctx, address)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	now := o.cfg.Now()
	if row.State != store.RebindPending || row.ActiveFrom > now.Unix() {
		return nil
	}
	return o.finishRebind(ctx, row, now)
}
