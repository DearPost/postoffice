package office

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// A person who lost every device still has the identity key, in the
// recovery code, but no device key to sign a request with. So two
// requests about an address may be signed by its identity key instead
// (PROTOCOL.md, section 9.2):
//
//   - the lookup of the address (section 9.3): the new device reads the
//     record, checks its identity key and joins it with PUT
//     /v0/address-record, active 24 hours later unless a device of the
//     record confirms it (section 6.5);
//   - the cancel of a rebind on hold (section 6.7), by the identity key
//     the rebind replaces, so that whoever took over the registration
//     account cannot take the address from an owner who kept the code.
//
// While a rebind is on hold, the key of the address is the one the rebind
// replaces; the new identity's device reads the record as a device.
//
// Both are answered also while the hosted domain of the address is
// suspended and after it passed to another owner (section 5.3), as they are
// for a device: the hold goes on meanwhile.

// Limits of requests signed by an identity key. Requests that fail are
// counted per network (an IPv4 address or an IPv6 /64), in memory only;
// lookups that pass are counted per address, under a keyed hash. So nobody
// can lock an owner out of her record by failing in her name or from her
// network, and only the holder of the identity key can use up the
// address's budget. A person coming back looks the address up a few times
// at most.
const (
	identityFailuresPerHour = 120
	identityFailuresBurst   = 30
	identityNetworks        = 100_000
	ownLookupsPerHour       = 30
	ownLookupsBurst         = 10
)

// identitySigned reports whether a request is signed by an identity key.
// A request that names a signing device is a device's, as before.
func identitySigned(r *http.Request) bool {
	return r.Header.Get(dearpost.HeaderIdentity) != "" && r.Header.Get(dearpost.HeaderDevice) == ""
}

// identityFailed answers a request signed by an identity key that did not
// prove the key: as a request without a signature is answered, 401
// unauthorized, within the failures allowed to its network.
func (o *Office) identityFailed(w http.ResponseWriter, r *http.Request, now time.Time) {
	if ok, wait := o.identityFailures.allow(o.clientAddr(r), now); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
}

// handleOwnLookup answers GET /v0/address/{address} signed by the
// identity key of that address with the usual lookup response. Every
// request that does not prove that key (a bad signature, an address that
// does not exist or is not the signer, a replayed nonce) gets the answer an
// unsigned lookup gets, 401 unauthorized, and an
// address that does not exist costs the same work as one that does, so
// this path tells nobody whether an address exists.
func (o *Office) handleOwnLookup(w http.ResponseWriter, r *http.Request) {
	now := o.cfg.Now()
	p, err := dearpost.ParseRequestAuth(r, nil, dearpost.HeaderIdentity, now)
	if err != nil {
		o.identityFailed(w, r, now)
		return
	}
	address, err := dearpost.NormalizeAddress(r.PathValue("address"))
	if err != nil || p.Signer != address {
		o.identityFailed(w, r, now)
		return
	}
	_, err = o.authIdentity(r.Context(), p, now)
	if errors.Is(err, errUnauthorized) {
		o.identityFailed(w, r, now)
		return
	}
	if err != nil {
		o.authFailed(w, err)
		return
	}
	if ok, wait := o.ownLookups.allow(keyedName(o.sec.memory, "own-lookup", address), now); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	since, ok := uintParam(w, r, "kt_since")
	if !ok || o.answeredLeft(w, r.Context(), address, since) {
		return
	}
	// A closed address is answered 410 address-closed with its move
	// pointer, as its devices are once their requests verify (section
	// 5.3).
	o.writeLocalLookup(w, r, address, since, true)
}

// answeredLeft answers the identity key of an address that its person left
// with the pointer to where they went, shown or not and closed since or not
// (section 6.8), and reports whether it did.
func (o *Office) answeredLeft(w http.ResponseWriter, ctx context.Context, address string, since uint64) bool {
	switch _, _, err := o.store.LeftPointer(ctx, address); {
	case errors.Is(err, store.ErrNotFound):
		return false
	case err != nil:
		o.internal(w, err)
	default:
		o.writeMoved(w, ctx, address, since)
	}
	return true
}

// authIdentity checks a request signed by an identity key whose signer,
// an address, the caller has checked: the address was given out here and
// the signature verifies with its identity key (ownerKey). It returns the
// current record, or errUnauthorized for any other request, after one
// record read and one signature check, as for an address that exists: an
// address without a record is checked against a key of the office's own,
// which no request can match.
func (o *Office) authIdentity(ctx context.Context, p *dearpost.ParsedRequestAuth, now time.Time) (dearpost.AddressRecord, error) {
	address := p.Signer
	key, found := o.decoyIdentity, false
	rec, err := o.storedRecord(ctx, address)
	switch {
	case err == nil:
		key, found = ownerKey(rec, now), true
	case !errors.Is(err, store.ErrNotFound):
		return rec, err
	}
	if o.verifySigned(p, key) != nil || !found {
		return rec, errUnauthorized
	}
	// Checked after the signature only, unlike a device: a refusal before
	// it would tell a stranger that the address exists.
	return rec, o.signerProved("identity:"+keyedName(o.sec.memory, "identity", address), p.Nonce, now)
}

// ownerKey is the identity key that signs for an address: the one of its
// record, or, while a rebind is on hold, the one the rebind replaces, so
// that its owner can see the rebind and cancel it (PROTOCOL.md 6.7).
func ownerKey(rec dearpost.AddressRecord, now time.Time) dearpost.HybridPublicKey {
	if rec.RebindPending(now) {
		return rec.Rebind.Previous.IdentityKey
	}
	return rec.IdentityKey
}

// handleOwnCancel takes the record that cancels a rebind on hold, signed
// by the identity key the rebind replaces and sent with a request signed
// by that key (PROTOCOL.md 6.7). The request must carry the hash of its
// body, so that its signature is checked before the body is read: until
// then it gets the answer of a cancel without a signature.
func (o *Office) handleOwnCancel(w http.ResponseWriter, r *http.Request) {
	now := o.cfg.Now()
	p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderIdentity, now)
	if err != nil || !p.BodyHashed() {
		o.identityFailed(w, r, now)
		return
	}
	if address, err := dearpost.NormalizeAddress(p.Signer); err != nil || address != p.Signer {
		o.identityFailed(w, r, now)
		return
	}
	cur, err := o.authIdentity(r.Context(), p, now)
	if errors.Is(err, errUnauthorized) {
		o.identityFailed(w, r, now)
		return
	}
	if err != nil {
		o.authFailed(w, err)
		return
	}
	if o.answeredLeft(w, r.Context(), cur.Address, 0) {
		return
	}
	body, ok := o.readSigned(w, r, p, o.pickMem, cur.Address, maxSmallBody, minDeviceRate)
	if !ok {
		return
	}
	o.cancelRebind(w, r, cur, body, nil)
}
