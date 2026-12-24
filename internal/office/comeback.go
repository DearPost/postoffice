package office

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Coming back from another post office to an address left here (PROTOCOL.md,
// section 6.8): a registration of that address under the identity key it was
// left with. Nobody else can sign one, so the name is not asked about, and
// the person learns nothing they do not know.
//
// Whoever holds the identity key may already point the address left to any
// address of that key (POST /v0/move), so a registration that takes it back
// gives a stolen key no letter it could not have before: a new device of the
// person is active at once, like the first one of any address.

// mayComeBack reports whether key acts for a person who has no address here
// any more. Somebody who has one takes an address back with a change.
func (o *Office) mayComeBack(ctx context.Context, person string, key dearpost.HybridPublicKey, now time.Time) (bool, error) {
	switch _, err := o.store.CurrentAddress(ctx, person); {
	case err == nil:
		return false, nil
	case !errors.Is(err, store.ErrNotFound):
		return false, err
	}
	return o.actsForPerson(ctx, person, key, now)
}

// comeBack checks and stores the registration of an address that person left
// with the record last. The signatures of the request's record are checked.
func (o *Office) comeBack(ctx context.Context, req *dearpost.RegisterRequest, person string, last dearpost.AddressRecord, own bool, now time.Time) (dearpost.AddressRecord, *apiError) {
	rec := req.Record
	none := dearpost.AddressRecord{}
	bad := func(msg string) (dearpost.AddressRecord, *apiError) {
		return none, refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, msg)
	}
	if closed, err := o.addressClosed(ctx, rec.Address); err != nil {
		return none, internalError(o, err)
	} else if !closed.IsZero() {
		return none, refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, "the address is closed: its domain has another owner")
	}
	if rec.Version == 1 {
		// An app that knows of no way back asks for the address as for a new
		// one, and tells the person what this code says.
		return none, refuse(http.StatusConflict, dearpost.ErrCodeNameTaken, "the address was left here; the record that takes it back follows its last one")
	}
	if rec.Version != last.Version+1 || rec.Rebind != nil {
		return bad("the record of an address that is taken back follows its last one")
	}
	// The device that registers is the one the prekeys are of.
	if len(req.Prekeys) == 0 {
		return bad("no prekeys")
	}
	dev, ok := rec.Device(req.Prekeys[0].DeviceID)
	if !ok || rec.IsRevoked(dev.DeviceID) {
		return bad("prekeys of a device that is not in the record")
	}
	// The ids of the last record keep their devices (section 6.4), and the
	// only new one is the device that registers: it adds others once it is
	// here, as the devices of an address do.
	if err := last.CheckNext(rec); err != nil {
		return none, refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, err.Error())
	}
	var ids [][]byte
	known := false
	for _, d := range rec.Devices {
		old, was := last.Device(d.DeviceID)
		self := bytes.Equal(d.DeviceID, dev.DeviceID)
		switch {
		case !was && !self:
			return bad("only the device that registers is new")
		case was && d.ActiveFrom != old.ActiveFrom:
			return bad("the devices of the last record keep their active_from")
		case self:
			known = was
		}
		if !rec.IsRevoked(d.DeviceID) {
			ids = append(ids, d.DeviceID)
		}
	}
	// A device of the last record keeps its active_from, which says nothing
	// about when the request was built. That is no loss: the version keeps a
	// copy of the request from doing anything twice, and the keys a late one
	// brings back are not ones an app dropped.
	if !known {
		if e := firstDevice(dev, now); e != nil {
			return none, e
		}
	} else if notActive(dev, now) {
		return bad("first device must be active now")
	}
	keys, err := o.checkFirstPrekeys(req.Prekeys, dev)
	if err != nil {
		return bad(err.Error())
	}
	back := store.Return{
		Registration: store.Registration{
			Address: rec.Address, Record: dearpost.MustMarshal(rec), DeviceID: dev.DeviceID, Prekeys: keys, MaxOneTime: maxOneTimePrekeys,
		},
		Version: rec.Version, Devices: ids,
	}
	beyond := false
	if own {
		// The operator's grant, without which a closed post office takes
		// nobody. The transaction uses it up.
		if back.NameGrant, err = o.nameGrant(ctx, rec.Address, req.Grant, now); err != nil {
			return none, internalError(o, err)
		}
		beyond = back.NameGrant != nil && back.NameGrant.Beyond
	} else {
		_, back.HostedDomain = dearpost.SplitAddress(rec.Address)
		back.MaxHostedAddresses = o.cfg.MaxHostedAddresses
	}
	if o.cfg.Registration == RegistrationClosed && back.NameGrant == nil {
		return none, registrationClosed() // the grant ran out just now
	}

	var p *proof
	var count *deviceCount
	if o.cfg.Registration == RegistrationAttested {
		var e *apiError
		binding := req.Binding()
		if p, e = o.startProof(ctx, req.Challenge, req.Attestation); e != nil {
			return none, e
		}
		if e = o.signIn(ctx, p, binding, req.Attestation); e != nil {
			return none, e
		}
		if e = o.attestProof(ctx, p, binding, req.Attestation); e != nil {
			return none, e
		}
		// The place is counted in the transaction, which knows whether the
		// one the person gave up is still held.
		onOwnDomain := false
		if !own {
			if onOwnDomain, err = o.store.HostsDomainOf(ctx, back.HostedDomain, p.account); err != nil {
				return none, internalError(o, err)
			}
		}
		if !onOwnDomain && !beyond {
			if count, e = o.deviceLimit(ctx, p); e != nil {
				return none, e
			}
		}
		back.Proof, back.Account, back.Places = p.store, p.account, o.placeLimits()
	}
	if !known {
		if e := o.stillInTime(dev); e != nil {
			return none, e
		}
	}

	left, err := o.store.AddressesOf(ctx, person)
	if err != nil {
		return none, internalError(o, err)
	}
	// The version enters the key transparency log in the transaction that
	// stores it (section 16.6); its index is computed before.
	o.kt.indexOf(rec.Address)
	wctx, cancel := context.WithTimeout(ctx, o.registerWrite)
	err = o.store.ComeBack(wctx, back, now)
	late := errors.Is(wctx.Err(), context.DeadlineExceeded)
	cancel()
	switch {
	case err == nil:
	case late && ctx.Err() == nil:
		return none, &apiError{status: http.StatusServiceUnavailable, code: dearpost.ErrCodeUnavailable, msg: "the post office is busy; send the request again", retry: time.Second}
	case errors.Is(err, store.ErrConflict):
		return none, refuse(http.StatusConflict, dearpost.ErrCodeConflict, "the address changed, or a deletion waits; look at it again")
	default:
		return none, o.registrationError(err)
	}
	if len(left) > 0 && left[0].Address != rec.Address {
		o.hub.move(left[0].Address, rec.Address)
	}
	o.hub.wakeAddress(rec.Address)
	if p != nil {
		o.countDevice(ctx, p, count)
	}
	return rec, nil
}
