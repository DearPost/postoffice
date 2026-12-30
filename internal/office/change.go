package office

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Changing an address, and what the addresses left answer (PROTOCOL.md,
// section 6.8). The transaction and what each table does with a change are
// in store/change.go; what is counted for a person here, in person.go.

const (
	// changesPerHour bounds the requests about the address itself (change,
	// move, delete, cancel) of one device, or of one identity key: they
	// cost signatures over records, and a person sends a few in years.
	// With the burst, 30 an hour (section 9.7).
	changesPerHour = 20
	changesBurst   = 10
	// defaultAddressChanges is how often a person may change the address
	// at once; more changes come back by steps (store.stepWait). Every
	// change uses up a name for good.
	defaultAddressChanges = 3
	// defaultOwnDomainChanges is how often a person may change the address
	// at once to a new name on a domain they host here, apart from the
	// others: it uses up only a name of their own domain, but every address
	// left stays theirs for good, with its pointer and its leaf in the log.
	defaultOwnDomainChanges = 10
	// awayTime is how long the devices of a person who moved to another
	// post office may take what still waits for them here.
	awayTime = dearpost.EnvelopeTTL
	// noticeTTL is how long a notice about the address waits for a device.
	noticeTTL = dearpost.EnvelopeTTL
)

// addressOwner is who asks for something about their address: an active
// device, or the identity key of an address that its person left for
// another post office and whose devices this one forgot.
type addressOwner struct {
	address  string // the address the request is made for
	person   string
	record   dearpost.AddressRecord // of address
	deviceID []byte                 // nil for the identity key
	away     bool                   // the person has no address here now
	closed   time.Time
}

// readOwner authenticates a request about the address itself, reads its
// body and applies the limit on such requests. identity says whether the
// identity key may sign it.
func (o *Office) readOwner(w http.ResponseWriter, r *http.Request, identity bool) (*addressOwner, []byte, bool) {
	now := o.cfg.Now()
	if identity && identitySigned(r) {
		return o.readAwayOwner(w, r, now)
	}
	// A device that is not active yet, perhaps added a moment ago by
	// someone who held an unlocked phone, is refused by readDevice
	// (deviceAllowed): it changes nothing about the address.
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok || !o.changeAllowed(w, string(a.deviceID), now) {
		return nil, nil, false
	}
	if a = o.ownerNow(w, r, a); a == nil {
		return nil, nil, false
	}
	return &addressOwner{address: a.address, person: a.person, record: *a.read, deviceID: a.deviceID, away: a.away, closed: a.closed}, body, true
}

// ownerNow returns what the database says now of a device that proved
// itself, if it was found in memory. The address may have changed since,
// above all by the same request sent twice at once: this one then comes
// after that change, as if it had arrived later. nil once w has an answer.
func (o *Office) ownerNow(w http.ResponseWriter, r *http.Request, a *deviceAuth) *deviceAuth {
	if a.read != nil {
		return a
	}
	cur, err := o.storedDevice(r.Context(), a.deviceID)
	if errors.Is(err, store.ErrNotFound) || err == nil && !cur.cert.DeviceKey.Equal(a.cert.DeviceKey) {
		err = errUnauthorized
	}
	if err == nil {
		cur.closed, err = o.addressClosed(r.Context(), cur.address)
	}
	if err != nil {
		o.authFailed(w, err)
		return nil
	}
	if !o.deviceAllowed(w, r, cur) {
		return nil
	}
	return cur
}

// readAwayOwner is readOwner for a request signed by the identity key,
// which an address takes only once its person moved to another post office.
// Anything else is answered as a request without a signature.
func (o *Office) readAwayOwner(w http.ResponseWriter, r *http.Request, now time.Time) (*addressOwner, []byte, bool) {
	ctx := r.Context()
	p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderIdentity, now)
	if err != nil || !p.BodyHashed() {
		o.identityFailed(w, r, now)
		return nil, nil, false
	}
	if address, err := dearpost.NormalizeAddress(p.Signer); err != nil || address != p.Signer {
		o.identityFailed(w, r, now)
		return nil, nil, false
	}
	rec, err := o.authIdentity(ctx, p, now)
	if err == nil {
		if _, cerr := o.store.CurrentAddress(ctx, rec.Address); cerr == nil {
			err = errUnauthorized // a device signs for it
		} else if !errors.Is(cerr, store.ErrNotFound) {
			err = cerr
		}
	}
	if errors.Is(err, errUnauthorized) {
		o.identityFailed(w, r, now)
		return nil, nil, false
	}
	if err != nil {
		o.authFailed(w, err)
		return nil, nil, false
	}
	person, err := o.personOf(ctx, rec.Address)
	if err != nil {
		o.internal(w, err)
		return nil, nil, false
	}
	if mine, err := o.actsForPerson(ctx, person, ownerKey(rec, now), now); err != nil {
		o.internal(w, err)
		return nil, nil, false
	} else if !mine {
		// An address left before a rebind still has the replaced key in
		// its last record; that key acts for nobody any more.
		o.identityFailed(w, r, now)
		return nil, nil, false
	}
	if !o.changeAllowed(w, keyedName(o.sec.memory, "identity-change", person), now) {
		return nil, nil, false
	}
	body, ok := o.readSigned(w, r, p, o.pickMem, person, maxSmallBody, minDeviceRate)
	if !ok {
		return nil, nil, false
	}
	return &addressOwner{address: rec.Address, person: person, record: rec, away: true}, body, true
}

// actsForPerson reports whether key is the identity key that acts for a
// person now: the one of the address they have here or, if they moved to
// another post office, of the address they left last. After a rebind the
// addresses left before it keep the replaced key in their last records,
// and that key acts for nobody (section 6.8).
func (o *Office) actsForPerson(ctx context.Context, person string, key dearpost.HybridPublicKey, now time.Time) (bool, error) {
	rows, err := o.store.AddressesOf(ctx, person)
	if err != nil || len(rows) == 0 {
		return false, err
	}
	last, err := o.storedRecord(ctx, rows[0].Address) // the one in use, or else the newest left
	if err != nil {
		return false, err
	}
	return ownerKey(last, now).Equal(key), nil
}

func (o *Office) changeAllowed(w http.ResponseWriter, key string, now time.Time) bool {
	if ok, wait := o.changeLimit.allow(key, now); !ok {
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "")
		return false
	}
	return true
}

// otherDevices returns the devices of a record that a notice about the
// address goes to: every one that is not revoked, also those not active
// yet, but the one that asked.
func otherDevices(rec dearpost.AddressRecord, asking []byte) [][]byte {
	var out [][]byte
	for _, d := range rec.Devices {
		if !rec.IsRevoked(d.DeviceID) && !bytes.Equal(d.DeviceID, asking) {
			out = append(out, d.DeviceID)
		}
	}
	return out
}

// newNotice is the item that tells the other devices of a person what
// happened to the address. One without any field set stands for a change:
// the record and its proof are read when a device fetches it
// (fillNotice), so that they are fresh.
func newNotice(n dearpost.AddressNotice, now time.Time) (store.Item, error) {
	n.ID = make([]byte, dearpost.EnvelopeIDSize)
	if _, err := rand.Read(n.ID); err != nil {
		return store.Item{}, err
	}
	return store.Item{ID: n.ID, Expires: now.Add(noticeTTL).Unix(), Data: dearpost.MustMarshal(n)}, nil
}

// fillNotice completes a notice of a change with the record the person's
// address has now and its proof, or, if they moved to another post office
// since, with the pointer there. address is where the notice waits: the
// items follow a change.
func (o *Office) fillNotice(ctx context.Context, n *dearpost.AddressNotice, address string) error {
	if n.Changed != nil || n.Away != nil || n.DeletesAt != 0 || n.Kept {
		return nil
	}
	raw, _, err := o.store.LeftPointer(ctx, address)
	if err == nil {
		n.Away = new(dearpost.MovePointer)
		return dearpost.Unmarshal(raw, n.Away)
	}
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	rec, p, err := o.kt.proof(ctx, address, 0)
	if err != nil {
		return err
	}
	if rec == nil {
		return store.ErrNotFound
	}
	n.Changed = &dearpost.LookupResponse{Record: *rec, KTProof: p}
	return nil
}

// handleChange gives a person another address, here or at another post
// office.
func (o *Office) handleChange(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readOwner(w, r, false)
	if !ok {
		return
	}
	ctx := r.Context()
	sum := sha256.Sum256(body)
	if o.changedBefore(w, ctx, a.person, sum[:]) {
		return
	}
	if a.away {
		o.writeMoved(w, ctx, a.address, 0)
		return
	}
	var c dearpost.AddressChange
	if !decode(w, body, &c) {
		return
	}
	e := o.change(r, a, &c, sum[:])
	if e != nil && e.status < http.StatusInternalServerError && o.changedBefore(w, ctx, a.person, sum[:]) {
		return // the same request came twice at once, and the other was first
	}
	if e != nil {
		o.writeAPIError(w, e)
		return
	}
	o.writeChanged(w, ctx, a.person)
}

// changedBefore answers a change that was made before, whose answer may
// have been lost: the same bytes get the same answer. It reports whether
// it answered.
func (o *Office) changedBefore(w http.ResponseWriter, ctx context.Context, person string, sum []byte) bool {
	last, err := o.store.LastChange(ctx, person)
	if err != nil {
		o.internal(w, err)
		return true
	}
	if !bytes.Equal(last, sum) {
		return false
	}
	o.writeChanged(w, ctx, person)
	return true
}

// writeChanged answers a change: 201 with the record and proof of the
// person's address, or 204 if they went to another post office.
func (o *Office) writeChanged(w http.ResponseWriter, ctx context.Context, person string) {
	cur, err := o.store.CurrentAddress(ctx, person)
	if errors.Is(err, store.ErrNotFound) {
		writeEmpty(w, http.StatusNoContent)
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	stored, p, err := o.kt.proof(ctx, cur, 0)
	if err != nil || stored == nil {
		o.internal(w, errors.Join(err, errors.New("changed address has no proof")))
		return
	}
	writeCBOR(w, http.StatusCreated, dearpost.LookupResponse{Record: *stored, KTProof: p})
}

// change checks a change and makes it.
func (o *Office) change(r *http.Request, a *addressOwner, c *dearpost.AddressChange, sum []byte) *apiError {
	ctx, now := r.Context(), o.cfg.Now()
	bad := func(msg string) *apiError { return refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, msg) }
	if a.record.RebindPending(now) {
		return refuse(http.StatusConflict, dearpost.ErrCodeConflict, "a rebind of this address is on hold; cancel it or wait until it ends")
	}
	if a.record.Rebind != nil {
		// The hold is over: retire the old identity's devices first.
		if err := o.finishRebindOf(ctx, a.address); err != nil {
			return internalError(o, err)
		}
	}
	to, err := dearpost.NormalizeAddress(c.Move.To)
	if err != nil || to != c.Move.To || to == a.address {
		return bad("the pointer names no other address")
	}
	if time.Unix(int64(min(c.Move.Issued, 1<<62)), 0).After(now.Add(dearpost.MaxClockSkew)) {
		return bad("the pointer is issued in the future")
	}
	_, domain := dearpost.SplitAddress(to)
	leaving := store.Leaving{
		Address: a.address, Version: a.record.Version, Show: c.Show,
		Pointer: dearpost.MustMarshal(c.Move), Issued: int64(c.Move.Issued), Body: sum,
		Devices: otherDevices(a.record, a.deviceID),
	}
	if c.Away() {
		if o.isLocal(domain) {
			return bad("a change to an address of this post office needs its record")
		}
		if err := o.recordError(c.Check(a.record, a.deviceID, 0)); err != nil {
			return bad(err.Error())
		}
		anchor(r)
		if leaving.Notice, err = newNotice(dearpost.AddressNotice{Away: &c.Move}, now); err != nil {
			return internalError(o, err)
		}
		if err := o.store.MoveAway(ctx, leaving, o.freeing(a.person), now.Add(awayTime), now); err != nil {
			return o.changeError(err)
		}
		o.hub.wakeAddress(a.address)
		o.pokePush() // the store queued their wake-ups with the notice
		return nil
	}

	if !o.isLocal(domain) {
		return bad("domain is not served here")
	}
	if o.cfg.Registration == RegistrationClosed {
		return refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, "registration is closed")
	}
	if len(c.Grant) > maxGrantSize {
		return bad("grant too long")
	}
	// An address the person left before is theirs; any other goes by the
	// rules of a registration.
	version := uint64(1)
	before, last, err := o.storedAddress(ctx, to)
	mine := err == nil && before.Left() && before.Person == a.person
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return internalError(o, err)
	}
	// Taking an address back uses up no name and does not count, so that
	// the person can always undo a change, also one made by someone who got
	// past the device's lock. For any other name the limit comes first, so
	// that a person without changes left learns nothing about names. A new
	// name on a domain the person hosts here counts apart (section 6.8), and
	// a change from an address closed with its domain does not count
	// (section 5.3).
	own := o.isOwnDomain(domain)
	free := false
	if !a.closed.IsZero() {
		if free, err = o.store.FreeChange(ctx, a.address); err != nil {
			return internalError(o, err)
		}
	}
	if !mine && !free {
		hosts := false
		if !own {
			if hosts, err = o.hostsDomain(ctx, a.person, domain); err != nil {
				return internalError(o, err)
			}
		}
		left, next, err := o.changesLeft(ctx, a.person, hosts, now)
		if err != nil {
			return internalError(o, err)
		}
		if left != nil && *left == 0 {
			return limitReached(dearpost.ErrCodeChangeLimit, next)
		}
	}
	if mine {
		version = before.Version + 1
		if !last.IdentityKey.Equal(a.record.IdentityKey) {
			return refuse(http.StatusConflict, dearpost.ErrCodeConflict, "the address was left under another identity key")
		}
	}
	if err := o.recordError(c.Check(a.record, a.deviceID, version)); err != nil {
		return bad(err.Error())
	}
	if mine {
		// The record of an address taken back follows its last one: a
		// device id keeps its device (section 6.4).
		if err := last.CheckNext(*c.Record); err != nil {
			return refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, err.Error())
		}
	}
	reg := store.Registration{Address: to, NameHash: dearpost.AddressHash(to), Skeleton: dearpost.SkeletonHash(to)}
	if !own {
		reg.HostedDomain, reg.MaxHostedAddresses = domain, o.cfg.MaxHostedAddresses
	}
	if !mine {
		if e := o.newName(ctx, a.person, &reg, c.Grant, own, now); e != nil {
			return e
		}
	}
	ch := store.AddressChange{
		Leaving: leaving, To: to, Record: dearpost.MustMarshal(*c.Record), Version: version,
		Limits:   o.changeLimits(),
		NameHash: reg.NameHash, Skeleton: reg.Skeleton, GrantHash: reg.GrantHash, NameGrant: reg.NameGrant,
		HostedDomain: reg.HostedDomain, MaxHostedAddresses: reg.MaxHostedAddresses,
	}
	if s := c.Settings; s != nil {
		ch.Settings = &store.Settings{Version: s.Version, OldEmail: s.OldEmail, Language: s.Language, Data: dearpost.MustMarshal(*s)}
	}
	if ch.Notice, err = newNotice(dearpost.AddressNotice{}, now); err != nil {
		return internalError(o, err)
	}
	// The record enters the key transparency log in the transaction that
	// stores it (section 16.6); its index is computed before.
	o.kt.indexOf(to)
	anchor(r) // checking the record took as long as its devices
	if err := o.store.ChangeAddress(ctx, ch, now); err != nil {
		if errors.Is(err, store.ErrNameTaken) {
			// Taken by another request since newName: a refusal too.
			if account, aerr := o.refusalAccount(ctx, a.person); aerr == nil {
				_, _, _, aerr = o.store.TakeNameRefusal(context.WithoutCancel(ctx), account, maxNameRefusals, now, nameRefusalWindow)
				if aerr != nil {
					o.log.Warn("address change: counting a refusal", "err", aerr)
				}
			}
		}
		return o.changeError(err)
	}
	if !mine {
		o.noteIssued(reg.NameHash, reg.Skeleton)
	}
	if reg.NameGrant != nil {
		o.log.Info("address change: an operator's grant of a name was used")
	}
	// The streams follow; the other devices hear about it now, not at
	// their delivery hour.
	o.hub.move(a.address, to)
	o.hub.wakeAddress(to)
	o.pokePush()
	return nil
}

// newName checks a name the person never had, by the rules of a
// registration (section 9.1), and fills in the grants reg uses up. The
// address was attested when it was registered, so the answers tell no more
// than those of an attested registration, and refused names count against
// the same limit.
func (o *Office) newName(ctx context.Context, person string, reg *store.Registration, grant []byte, own bool, now time.Time) *apiError {
	if o.names.Public(reg.Address, own) && !(len(grant) > 0 && o.names.Grantable(reg.Address, own)) {
		return refuse(http.StatusConflict, dearpost.ErrCodeNameReserved, "")
	}
	var code []byte
	if own {
		code = grant
	} else {
		if len(grant) == 0 {
			return refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, "this domain's owner gives out its addresses")
		}
		reg.GrantHash = grantHash(grant)
		if e := o.registrationError(o.store.CheckGrant(ctx, reg.GrantHash, reg.HostedDomain, reg.Address, reg.MaxHostedAddresses, now)); e != nil {
			return e
		}
	}
	account, err := o.refusalAccount(ctx, person)
	if err != nil {
		return internalError(o, err)
	}
	free, e := o.checkName(ctx, reg, &proof{account: account}, own, code, now)
	if e != nil {
		return e
	}
	if !free {
		return refuse(http.StatusConflict, dearpost.ErrCodeNameTaken, "")
	}
	return nil
}

// refusalAccount names who a refused name counts against: the registration
// account of the person, or the person if there is none.
func (o *Office) refusalAccount(ctx context.Context, person string) ([]byte, error) {
	account, err := o.store.AddressAccount(ctx, person)
	if errors.Is(err, store.ErrNotFound) {
		return mac(o.sec.standing, []byte("refusals"), []byte(person))[:16], nil
	}
	return account, err
}

func (o *Office) changeLimits() store.ChangeLimits {
	return store.ChangeLimits{Others: o.cfg.MaxAddressChanges, OwnDomain: o.cfg.MaxOwnDomainChanges}
}

// changesLeft returns how often a person may change the address to a new
// name now, on a domain they host here (ownDomain) or anywhere else, nil
// without a limit; and, while none is left, when the next changes come.
func (o *Office) changesLeft(ctx context.Context, person string, ownDomain bool, now time.Time) (*uint64, time.Time, error) {
	l := o.changeLimits()
	if ownDomain && l.OwnDomain < 0 || !ownDomain && l.Others < 0 {
		return nil, time.Time{}, nil
	}
	r, err := o.store.ChangesLeft(ctx, person, ownDomain, l, now)
	left := uint64(r.Left)
	return &left, r.Next, err
}

// addressesLeft returns how many more addresses the account of a person may
// register now, on domains hosted here for a person of that account
// (ownDomain) or anywhere else, and when the next place comes back. Without
// an account, or where registration counts none, it returns nil.
func (o *Office) addressesLeft(ctx context.Context, person string, ownDomain bool, now time.Time) (*uint64, time.Time, error) {
	if o.cfg.Registration != RegistrationAttested {
		return nil, time.Time{}, nil
	}
	account, err := o.store.AddressAccount(ctx, person)
	if errors.Is(err, store.ErrNotFound) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	r, err := o.store.AccountPlaces(ctx, account, ownDomain, o.placeLimits(), now)
	left := uint64(r.Left)
	return &left, r.Next, err
}

// freeing is what the store needs to give back the place of a person.
func (o *Office) freeing(person string) store.Freeing {
	return store.Freeing{Limits: o.placeLimits(), Standing: [][]byte{o.standingKey(person)}}
}

func unixOrZero(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.Unix())
}

// hostsDomain reports whether the served claim of a hosted domain is the
// person's own. The store decides again in the transaction of the change.
func (o *Office) hostsDomain(ctx context.Context, person, domain string) (bool, error) {
	d, err := o.store.Domain(ctx, domain, person)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil && d.State == store.DomainActive, err
}

// changeError maps a store refusal of a change.
func (o *Office) changeError(err error) *apiError {
	switch {
	case errors.Is(err, store.ErrConflict):
		return refuse(http.StatusConflict, dearpost.ErrCodeConflict, "the address changed, or a rebind or a deletion waits; look at it again")
	case errors.Is(err, store.ErrChangeLimit):
		return storeLimit(dearpost.ErrCodeChangeLimit, err)
	}
	return o.registrationError(err)
}

// handleMove says what an address the person left answers (section 6.8),
// and keeps the pointer a device of a closed address leaves, for
// dearpost.MovePointerWindow after the closure (section 5.3).
func (o *Office) handleMove(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readOwner(w, r, true)
	if !ok {
		return
	}
	ctx, now := r.Context(), o.cfg.Now()
	if !a.closed.IsZero() && now.Sub(a.closed) > dearpost.MovePointerWindow {
		writeErr(w, http.StatusGone, dearpost.ErrCodeAddressClosed, "the time to leave a move pointer is over")
		return
	}
	var req dearpost.MoveRequest
	if !decode(w, body, &req) {
		return
	}
	m := req.Move
	if from, err := dearpost.NormalizeAddress(m.Address); err != nil || from != m.Address || !o.samePerson(ctx, a.address, from) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "the pointer is from an address of somebody else")
		return
	}
	if to, err := dearpost.NormalizeAddress(m.To); err != nil || to != m.To || to == m.Address {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the pointer names no other address")
		return
	}
	// The identity key whose devices act for the address, or acted for it
	// when it was left, signs the pointer. After a rebind that is no
	// longer the person's key for an address left before it, and its
	// pointer stays as it is.
	rec, err := o.storedRecord(ctx, m.Address)
	if err != nil {
		o.internal(w, err)
		return
	}
	if !ownerKey(rec, now).Equal(ownerKey(a.record, now)) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "the address was left under another identity key")
		return
	}
	if m.Verify(ownerKey(rec, now)) != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the pointer is not signed by the identity key of the address")
		return
	}
	if time.Unix(int64(min(m.Issued, 1<<62)), 0).After(now.Add(dearpost.MaxClockSkew)) {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the pointer is issued in the future")
		return
	}
	anchor(r)
	raw := dearpost.MustMarshal(m)
	switch {
	case m.Address != a.address || a.away:
		err = o.store.SetMove(ctx, m.Address, m.To, raw, int64(m.Issued), req.Show)
	case a.closed.IsZero():
		err = store.ErrNotFound // the address in use
	case req.Show:
		err = o.store.SaveMovePointer(ctx, m.Address, raw, int64(m.Issued), dearpost.MovePointerWindow, now)
	default:
		err = o.store.RemoveMovePointer(ctx, m.Address)
	}
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrNotClosed):
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "the address is in use: neither left nor closed")
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "the pointer does not name the address you have now")
	case errors.Is(err, store.ErrMoveWindow):
		writeErr(w, http.StatusGone, dearpost.ErrCodeAddressClosed, "the time to leave a move pointer is over")
	default:
		o.internal(w, err)
	}
}

// changeSettings adds to the answer of GET /v0/settings what the app shows
// before a person changes or deletes the address (section 9.9).
func (o *Office) changeSettings(ctx context.Context, a *deviceAuth, resp *dearpost.SettingsResponse) error {
	now := o.cfg.Now()
	var err error
	var next time.Time
	if resp.ChangesLeft, next, err = o.changesLeft(ctx, a.person, false, now); err != nil {
		return err
	}
	resp.ChangesNext = unixOrZero(next)
	if resp.OwnDomainChangesLeft, next, err = o.changesLeft(ctx, a.person, true, now); err != nil {
		return err
	}
	resp.OwnDomainChangesNext = unixOrZero(next)
	if resp.AddressesLeft, next, err = o.addressesLeft(ctx, a.person, false, now); err != nil {
		return err
	}
	resp.AddressesNext = unixOrZero(next)
	if resp.OwnDomainAddressesLeft, next, err = o.addressesLeft(ctx, a.person, true, now); err != nil {
		return err
	}
	resp.OwnDomainAddressesNext = unixOrZero(next)
	rows, err := o.store.AddressesOf(ctx, a.person)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if !row.Left() {
			continue
		}
		_, show, err := o.store.LeftPointer(ctx, row.Address)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		resp.Left = append(resp.Left, dearpost.LeftAddress{Address: row.Address, Show: show})
	}
	d, err := o.store.DeletionAt(ctx, a.person)
	if err == nil {
		resp.DeletesAt = unixOrZero(d.At)
	}
	return err
}

// forgetAway forgets the devices of people who moved to another post
// office long enough ago.
func (o *Office) forgetAway(ctx context.Context) {
	now := o.cfg.Now()
	due, err := o.store.DueForget(ctx, now, 100)
	if err != nil {
		o.log.Warn("people who moved away", "err", err)
		return
	}
	for _, person := range due {
		address, err := o.store.ForgetDevices(ctx, person, now)
		if err != nil {
			o.log.Warn("forget devices", "err", err)
			continue
		}
		if address != "" {
			o.hub.dropAddress(address)
		}
		o.returnsQueued() // letters no device took go back
	}
}
