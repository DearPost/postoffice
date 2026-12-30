package office

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/postoffice/internal/attest"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Registration (PROTOCOL.md, sections 9.1 and 13.1). In attested mode an
// address is created only by the office's own app on a real device
// (App Attest, Play Integrity), signed in with Apple or Google. The office
// keeps a keyed hash of the account to count its addresses, never the
// account itself.

// IDTokenVerifier verifies Sign in with Apple and Google ID tokens.
type IDTokenVerifier interface {
	Verify(ctx context.Context, provider string, token []byte, nonce string) (attest.Identity, error)
}

// AppAttestVerifier verifies App Attest attestations and assertions.
type AppAttestVerifier interface {
	VerifyAttestation(keyID, object, clientDataHash []byte) (attest.AttestedKey, error)
	VerifyAssertion(publicKey []byte, counter uint32, assertion, clientDataHash []byte) (uint32, error)
}

// PlayVerifier verifies Play Integrity tokens and writes device recall.
type PlayVerifier interface {
	Verify(ctx context.Context, token, requestHash string) (attest.PlayVerdict, error)
	WriteRecall(ctx context.Context, token string, bits [3]bool) error
}

// DeviceBitsService reads and writes DeviceCheck's per-device bits.
type DeviceBitsService interface {
	Query(ctx context.Context, deviceToken []byte) (attest.DeviceBits, error)
	Update(ctx context.Context, deviceToken []byte, bits []bool) error
}

// apiError is a refusal with its HTTP status and protocol error code.
type apiError struct {
	status int
	code   string
	msg    string
	retry  time.Duration
	time   time.Time // the office's time, with request-expired
	until  time.Time // when the same request passes again, with the limits of an account or a device
}

func (e *apiError) Error() string { return e.code + ": " + e.msg }

func refuse(status int, code, msg string) *apiError {
	return &apiError{status: status, code: code, msg: msg}
}

func (o *Office) writeAPIError(w http.ResponseWriter, e *apiError) {
	if e.retry > 0 {
		retryAfter(w, e.retry)
	}
	r := dearpost.ErrorResponse{Error: e.code, Message: e.msg}
	if !e.time.IsZero() {
		r.Time = uint64(e.time.Unix())
	}
	if !e.until.IsZero() {
		r.Until = uint64(e.until.Unix())
	}
	writeCBOR(w, e.status, r)
}

// limitReached is the refusal of a limit with when it passes, the zero time
// if that is not known.
func limitReached(code string, until time.Time) *apiError {
	return &apiError{status: http.StatusForbidden, code: code, until: until}
}

// storeLimit is limitReached for a refusal of the store.
func storeLimit(code string, err error) *apiError {
	var l *store.LimitError
	if errors.As(err, &l) {
		return limitReached(code, l.Until)
	}
	return limitReached(code, time.Time{})
}

// verifierError maps a verifier failure: a refusal, or "try again later"
// when the provider does not answer.
func verifierError(err error, what string) *apiError {
	if errors.Is(err, attest.ErrUnavailable) {
		return &apiError{status: http.StatusServiceUnavailable, code: dearpost.ErrCodeUnavailable, msg: what + " cannot be checked now", retry: time.Minute}
	}
	return refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, what+" did not verify")
}

// proof is a verified attestation of a request.
type proof struct {
	account []byte
	store   store.Proof
	// For the per-device limit.
	platform          string
	deviceToken       []byte
	recall            *attest.DeviceRecall
	recallUnevaluated bool
	playToken         string
}

// The proof of a request comes in steps, each cheap ones first: startProof
// (the challenge), signIn (the sign-in token, checked against cached keys)
// and the attestation of the app (verifyAppAttest, local, or verifyPlay,
// which costs a call to Google). Registration checks the App Attest key
// before the sign-in, so a key is kept even if the rest of the request
// fails and the app goes on with assertions; a rebind checks the
// attestation last, once the account matches the address.

// startProof checks the challenge of a request and that the office takes
// its kind of attestation.
func (o *Office) startProof(ctx context.Context, challenge []byte, att dearpost.Attestation) (*proof, *apiError) {
	now := o.cfg.Now()
	id, exp, err := o.secrets.checkChallenge(challenge, now)
	if err != nil {
		return nil, refuse(http.StatusForbidden, dearpost.ErrCodeChallengeExpired, "fetch a new challenge")
	}
	// A used challenge is refused before Apple or Google are asked; the
	// transaction that uses it checks again.
	if used, err := o.store.ChallengeUsed(ctx, id); err != nil {
		return nil, internalError(o, err)
	} else if used {
		return nil, refuse(http.StatusForbidden, dearpost.ErrCodeChallengeExpired, "fetch a new challenge")
	}
	switch att.Kind {
	case dearpost.AttestAppAttest, dearpost.AttestAppAttestAssertion:
		if o.cfg.AppAttest == nil {
			return nil, refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "App Attest is not accepted here")
		}
	case dearpost.AttestPlayIntegrity:
		if o.cfg.Play == nil {
			return nil, refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "Play Integrity is not accepted here")
		}
	default:
		return nil, refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "this post office requires app attestation")
	}
	return &proof{store: store.Proof{ChallengeID: id, ChallengeExpires: exp}}, nil
}

// signIn checks the sign-in token of a request whose binding hash is
// binding and sets the account of the proof.
func (o *Office) signIn(ctx context.Context, p *proof, binding []byte, att dearpost.Attestation) *apiError {
	if att.SignIn == "" || len(att.IDToken) == 0 {
		return refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "sign in with Apple or Google")
	}
	ident, err := o.cfg.SignIn.Verify(ctx, att.SignIn, att.IDToken, dearpost.BindingNonce(binding))
	if err != nil {
		return verifierError(err, "sign-in token")
	}
	p.account = o.secrets.accountHash(ident.Provider, ident.Subject)
	return nil
}

// attestProof checks the attestation of the app, whichever kind it is.
func (o *Office) attestProof(ctx context.Context, p *proof, binding []byte, att dearpost.Attestation) *apiError {
	if att.Kind == dearpost.AttestPlayIntegrity {
		return o.verifyPlay(ctx, p, binding, att)
	}
	return o.verifyAppAttest(ctx, p, binding, att)
}

// verifyPlay checks a Play Integrity token, which costs a call to Google.
func (o *Office) verifyPlay(ctx context.Context, p *proof, binding []byte, att dearpost.Attestation) *apiError {
	v, err := o.cfg.Play.Verify(ctx, string(att.Token), dearpost.BindingNonce(binding))
	if err != nil {
		return verifierError(err, "Play Integrity verdict")
	}
	p.platform, p.recall, p.recallUnevaluated, p.playToken = "android", v.Recall, v.RecallUnevaluated, string(att.Token)
	return nil
}

func (o *Office) verifyAppAttest(ctx context.Context, p *proof, binding []byte, att dearpost.Attestation) *apiError {
	p.platform, p.deviceToken = "ios", att.DeviceToken
	// The attested app vouches for the DeviceCheck token too, so a token
	// from another device cannot be swapped in.
	cdh := dearpost.AppAttestClientData(binding, att.DeviceToken)
	pub, counter, err := o.store.AppAttestKey(ctx, att.KeyID)
	known := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return internalError(o, err)
	}
	if att.Kind == dearpost.AttestAppAttest {
		if known {
			return refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "key already attested; send an assertion")
		}
		k, err := o.cfg.AppAttest.VerifyAttestation(att.KeyID, att.Token, cdh)
		if err != nil {
			return verifierError(err, "App Attest attestation")
		}
		if err := o.store.AddAppAttestKey(ctx, k.KeyID, k.PublicKey, o.cfg.Now()); errors.Is(err, store.ErrKeyUsed) {
			return refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "key already attested; send an assertion")
		} else if err != nil {
			return internalError(o, err)
		}
		return nil
	}
	if !known {
		return refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "unknown App Attest key; attest a new key")
	}
	c, err := o.cfg.AppAttest.VerifyAssertion(pub, counter, att.Token, cdh)
	if err != nil {
		return verifierError(err, "App Attest assertion")
	}
	// The counter is stored with the rest of the request, so a replayed
	// assertion fails there even if two requests race.
	p.store.AppAttest = &store.AppAttestUse{KeyID: att.KeyID, Counter: c}
	return nil
}

// deviceCount is what a device's bits said before a registration.
type deviceCount struct {
	platform string
	n        int // registrations within the window, this one not included
}

// deviceLimit checks how many addresses the device registered within the
// window. The count lives with Apple or Google, tied to the device, and
// tells the office nothing about the person. It returns nil when the
// device is not counted: no limit, no DeviceCheck, or Android devices
// whose recall Play did not evaluate (device recall is open only to
// eligible apps and needs a Play-licensed account), which pass and are
// counted only in aggregate.
func (o *Office) deviceLimit(ctx context.Context, p *proof) (*deviceCount, *apiError) {
	limit := o.cfg.DeviceLimit
	if limit <= 0 {
		return nil, nil
	}
	now := o.cfg.Now()
	switch p.platform {
	case "ios":
		if o.cfg.DeviceCheck == nil {
			return nil, nil
		}
		if len(p.deviceToken) == 0 {
			return nil, refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "a DeviceCheck token is required")
		}
		bits, err := o.cfg.DeviceCheck.Query(ctx, p.deviceToken)
		if err != nil {
			return nil, verifierError(err, "DeviceCheck token")
		}
		n := attest.DeviceCount(bits, now, o.cfg.DeviceWindow)
		if n >= limit {
			return nil, limitReached(dearpost.ErrCodeDeviceLimit, attest.DeviceCountEnds(bits.Written, o.cfg.DeviceWindow))
		}
		return &deviceCount{platform: "ios", n: n}, nil
	case "android":
		if p.recall == nil {
			if p.recallUnevaluated {
				o.stats.recallUnevaluated.Add(1)
			}
			return nil, nil
		}
		n := attest.DeviceCount(attest.DeviceBits{Bits: p.recall.Bits[:], Written: p.recall.Written}, now, o.cfg.DeviceWindow)
		if n >= limit {
			return nil, limitReached(dearpost.ErrCodeDeviceLimit, attest.DeviceCountEnds(p.recall.Written, o.cfg.DeviceWindow))
		}
		return &deviceCount{platform: "android", n: n}, nil
	}
	return nil, nil
}

// countDevice writes the device's new count once the address exists, so
// a refused or failed registration never uses up the device's allowance.
// On iOS it reads the bits again first: another registration of the same
// device may have finished meanwhile, and the new count is one more than
// the highest seen. Play recall comes only inside the token and cannot be
// read again. It is best effort: a failure is counted in aggregate and
// the address stays.
func (o *Office) countDevice(ctx context.Context, p *proof, c *deviceCount) {
	if c == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var err error
	switch c.platform {
	case "ios":
		n := c.n
		if bits, qerr := o.cfg.DeviceCheck.Query(ctx, p.deviceToken); qerr == nil {
			n = max(n, attest.DeviceCount(bits, o.cfg.Now(), o.cfg.DeviceWindow))
		}
		err = o.cfg.DeviceCheck.Update(ctx, p.deviceToken, attest.CountBits(n+1, 2))
	case "android":
		b := attest.CountBits(c.n+1, 3)
		err = o.cfg.Play.WriteRecall(ctx, p.playToken, [3]bool{b[0], b[1], b[2]})
	}
	if err != nil {
		o.stats.deviceCountFailed.Add(1)
	}
}

// regStats counts registration events in aggregate only: no address,
// account, device or network is kept with them.
type regStats struct {
	recallUnevaluated atomic.Int64
	deviceCountFailed atomic.Int64
	logged            RegistrationStats
	loggedAt          time.Time
}

// RegistrationStats are aggregate counters since the office started.
type RegistrationStats struct {
	// Android registrations not counted per device because Play did not
	// evaluate device recall.
	RecallUnevaluated int64
	// Device counts that could not be written after an address was created.
	DeviceCountFailed int64
	// App Attest keys whose key policy the office did not recognise
	// (attest.AppAttest.UnknownKeyPolicies).
	UnknownKeyPolicies int64
	// App Attest keys with neither a key policy nor an OS name
	// (attest.AppAttest.BareKeys).
	BareAppAttestKeys int64
}

// RegistrationStats returns the aggregate registration counters.
func (o *Office) RegistrationStats() RegistrationStats {
	s := RegistrationStats{
		RecallUnevaluated: o.stats.recallUnevaluated.Load(),
		DeviceCountFailed: o.stats.deviceCountFailed.Load(),
	}
	if c, ok := o.cfg.AppAttest.(interface{ UnknownKeyPolicies() int64 }); ok {
		s.UnknownKeyPolicies = c.UnknownKeyPolicies()
	}
	if c, ok := o.cfg.AppAttest.(interface{ BareKeys() int64 }); ok {
		s.BareAppAttestKeys = c.BareKeys()
	}
	return s
}

// logStats logs what the counters gained, at most once an hour and only
// when they changed. Only the sweep calls it.
func (o *Office) logStats(now time.Time) {
	st := &o.stats
	if now.Sub(st.loggedAt) < time.Hour {
		return
	}
	s, l := o.RegistrationStats(), st.logged
	if s != l {
		o.log.Info("registration",
			"recall_unevaluated", s.RecallUnevaluated-l.RecallUnevaluated,
			"device_count_failed", s.DeviceCountFailed-l.DeviceCountFailed,
			"unknown_key_policies", s.UnknownKeyPolicies-l.UnknownKeyPolicies,
			"bare_app_attest_keys", s.BareAppAttestKeys-l.BareAppAttestKeys)
	}
	st.logged, st.loggedAt = s, now
}

func (o *Office) limitNetwork(w http.ResponseWriter, r *http.Request, l *netLimiter) bool {
	if ok, wait := l.allow(o.clientAddr(r), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return false
	}
	return true
}

// rebindEnabled reports whether the office can prove who registered an
// address: it has the sign-in and app checks, whatever the registration
// mode. Closing registration during a spam wave must not lock out owners
// who lost everything.
func (o *Office) rebindEnabled() bool {
	return o.cfg.SignIn != nil && (o.cfg.AppAttest != nil || o.cfg.Play != nil)
}

func (o *Office) handleChallenge(w http.ResponseWriter, r *http.Request) {
	if o.cfg.Registration == RegistrationClosed && !o.rebindEnabled() {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "registration is closed")
		return
	}
	if !o.limitNetwork(w, r, o.challengeLimit) {
		return
	}
	c, exp := o.secrets.newChallenge(o.cfg.Now())
	writeCBOR(w, http.StatusOK, dearpost.RegisterChallenge{Challenge: c, Expires: uint64(exp.Unix())})
}

// maxRegistrationsInFlight is how many registrations one network (an
// IPv4 address or an IPv6 /64) may have in progress at once. Parallel
// registrations of one device can read the same device count, so this
// bounds how far they exceed the device limit (PROTOCOL.md, section 9.1).
const maxRegistrationsInFlight = 2

// inFlight counts requests in progress per network. Entries go when
// their count drops to zero, so it holds at most one per request.
type inFlight struct {
	mu sync.Mutex
	n  map[string]int
}

func (f *inFlight) acquire(key string, limit int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[key] >= limit {
		return false
	}
	f.n[key]++
	return true
}

func (f *inFlight) release(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[key] <= 1 {
		delete(f.n, key)
	} else {
		f.n[key]--
	}
}

func (o *Office) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !o.limitNetwork(w, r, o.registerLimit) {
		return
	}
	// The body must keep arriving (intake.go), and only then does the
	// request take one of its network's in-flight slots: a client that
	// stalls its body holds nothing that others on its network need.
	body, ok := o.readBody(w, r)
	if !ok {
		return
	}
	network, _ := networkKeys(o.clientAddr(r), false)
	if !o.registering.acquire(network, maxRegistrationsInFlight) {
		retryAfter(w, 2*time.Second)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "another registration from this network is in progress")
		return
	}
	defer o.registering.release(network)
	var req dearpost.RegisterRequest
	if !decode(w, body, &req) {
		return
	}
	rec, e := o.register(r.Context(), &req)
	if e != nil {
		o.writeAPIError(w, e)
		return
	}
	// The new address answers with its pending binding (section 16.6), so
	// the device checks it like any sender would.
	stored, p, err := o.kt.proof(r.Context(), rec.Address, 0)
	if err != nil || stored == nil {
		o.internal(w, errors.Join(err, errors.New("registered address has no proof")))
		return
	}
	writeCBOR(w, http.StatusCreated, dearpost.LookupResponse{Record: *stored, KTProof: p})
}

// register creates the address of a register request and returns its
// record: the request's own, or the one stored before for the request's
// identity ("already yours").
func (o *Office) register(ctx context.Context, req *dearpost.RegisterRequest) (dearpost.AddressRecord, *apiError) {
	now := o.cfg.Now()
	rec := req.Record
	encoded := dearpost.MustMarshal(rec)
	// A repeated request for an address that already holds exactly this
	// record succeeds again, however late and even while registration is
	// closed: the first answer may have been lost, and an app that read a
	// refusal would drop the keys of an address that exists. So this comes
	// before every check that depends on the time (the prekeys' expiry,
	// active_from) or on the office's settings. The stored record was
	// verified when it was stored, so these bytes need no verifying again,
	// and a closed office verifies nothing at all. The prekeys were stored
	// with the address and are not added again, so a replay cannot bring
	// back one-time prekeys already handed out.
	row, err := o.store.Address(ctx, rec.Address)
	stored, exists := row.Record, err == nil
	switch {
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return dearpost.AddressRecord{}, internalError(o, err)
	case exists && bytes.Equal(stored, encoded):
		return rec, nil
	case o.cfg.Registration == RegistrationClosed:
		// A closed office lets in only the person its operator vouches for
		// with a grant of exactly this address; it is checked before the
		// signatures, so that requests without one cost a read at most.
		if e := o.closedGrant(ctx, rec.Address, req.Grant, now); e != nil {
			return dearpost.AddressRecord{}, e
		}
	}
	if err := o.recordError(rec.Verify()); err != nil {
		return dearpost.AddressRecord{}, refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
	}
	// An app that lost the bytes of a request whose answer it never got
	// builds it again: other signatures, since ML-DSA signs at random, but
	// the same record. If the address exists with that record under that
	// identity key, the request is answered as the first one was, with the
	// stored record, and changes nothing. Only the holder of the identity
	// key can sign such a request, so no one else learns that the address
	// exists. For a missing address the request's record stands in for the
	// stored one, so the work is the same either way.
	cur, mine := o.alreadyYours(stored, exists, rec, encoded)
	if mine {
		return cur, nil
	}
	_, domain := dearpost.SplitAddress(rec.Address)
	own := o.isOwnDomain(domain)
	if !own && !o.isHosted(domain) {
		return dearpost.AddressRecord{}, refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, "domain is not served here")
	}
	// Somebody who moved to another post office may come back to an address
	// they left here. Whoever holds another key gets the answers of a new
	// address, which say no more than that the name is taken.
	if exists && row.Left() && cur.IdentityKey.Equal(rec.IdentityKey) {
		if back, err := o.mayComeBack(ctx, row.Person, rec.IdentityKey, now); err != nil {
			return dearpost.AddressRecord{}, internalError(o, err)
		} else if back {
			return o.comeBack(ctx, req, row.Person, cur, own, now)
		}
	}
	switch {
	case rec.Version != 1 || len(rec.Devices) != 1 || len(rec.Revoked) != 0 || rec.Rebind != nil:
		return dearpost.AddressRecord{}, refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a new address starts with version 1 and one device")
	}
	dev := rec.Devices[0]
	if e := firstDevice(dev, now); e != nil {
		return dearpost.AddressRecord{}, e
	}
	keys, err := o.checkFirstPrekeys(req.Prekeys, dev)
	if err != nil {
		return dearpost.AddressRecord{}, refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
	}

	// Until the request is attested, only the public rules refuse a name:
	// they are in the code for anyone to read. Whether a name is issued, or
	// listed in the operator's file, is told only after the attestation, and
	// in one answer for both (nameFree).
	// The operator may grant some of them (names.Grantable); the code is
	// compared in nameFree, once the request is attested.
	if o.names.Public(rec.Address, own) && !(len(req.Grant) > 0 && o.names.Grantable(rec.Address, own)) {
		return dearpost.AddressRecord{}, refuse(http.StatusConflict, dearpost.ErrCodeNameReserved, "")
	}
	reg := store.Registration{
		Address:    rec.Address,
		NameHash:   dearpost.AddressHash(rec.Address),
		Skeleton:   dearpost.SkeletonHash(rec.Address),
		Record:     encoded,
		DeviceID:   dev.DeviceID,
		Prekeys:    keys,
		MaxOneTime: maxOneTimePrekeys,
	}
	if len(req.Grant) > maxGrantSize {
		return dearpost.AddressRecord{}, refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, "grant too long")
	}
	// On the office's own domains a grant is the operator's grant of a name
	// (nameFree); on a hosted domain, its owner's grant of an address.
	var nameCode []byte
	if own {
		nameCode = req.Grant
	} else {
		if len(req.Grant) == 0 {
			return dearpost.AddressRecord{}, refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, "this domain's owner gives out its addresses")
		}
		reg.GrantHash = grantHash(req.Grant)
		reg.HostedDomain = domain
		reg.MaxHostedAddresses = o.cfg.MaxHostedAddresses
	}
	// On a hosted domain the grant and the room left are checked before the
	// attestation, which may cost calls to Apple or Google. The transaction
	// checks them again.
	if reg.HostedDomain != "" {
		if e := o.registrationError(o.store.CheckGrant(ctx, reg.GrantHash, reg.HostedDomain, reg.Address, reg.MaxHostedAddresses, now)); e != nil {
			return dearpost.AddressRecord{}, e
		}
	}

	var p *proof
	var count *deviceCount
	if o.cfg.Registration == RegistrationAttested {
		var e *apiError
		att, binding := req.Attestation, req.Binding()
		if p, e = o.startProof(ctx, req.Challenge, att); e != nil {
			return dearpost.AddressRecord{}, e
		}
		play := att.Kind == dearpost.AttestPlayIntegrity
		if !play {
			if e = o.verifyAppAttest(ctx, p, binding, att); e != nil {
				return dearpost.AddressRecord{}, e
			}
		}
		if e = o.signIn(ctx, p, binding, att); e != nil {
			return dearpost.AddressRecord{}, e
		}
		// An address on a domain hosted for a person of the same account has
		// a limit of its own, and one with the operator's grant beyond the
		// limits has none; neither uses the device's. The transaction
		// decides again what the address counts against.
		onOwnDomain, beyond := false, false
		if own {
			g, err := o.nameGrant(ctx, rec.Address, nameCode, now)
			if err != nil {
				return dearpost.AddressRecord{}, internalError(o, err)
			}
			beyond = g != nil && g.Beyond
		} else if onOwnDomain, err = o.store.HostsDomainOf(ctx, domain, p.account); err != nil {
			return dearpost.AddressRecord{}, internalError(o, err)
		}
		if !beyond {
			if room, err := o.store.AccountPlaces(ctx, p.account, onOwnDomain, o.placeLimits(), now); err != nil {
				return dearpost.AddressRecord{}, internalError(o, err)
			} else if room.Left == 0 {
				return dearpost.AddressRecord{}, limitReached(dearpost.ErrCodeAccountLimit, room.Next)
			}
		}
		// A read first, so an account that used up its refusals is answered
		// before Google is asked anything; the slot itself is taken below.
		if n, until, err := o.store.NameRefusals(ctx, p.account, now); err != nil {
			return dearpost.AddressRecord{}, internalError(o, err)
		} else if n >= maxNameRefusals {
			return dearpost.AddressRecord{}, tooManyRefusals(until, now)
		}
		if play {
			if e = o.verifyPlay(ctx, p, binding, att); e != nil {
				return dearpost.AddressRecord{}, e
			}
		}
		// The device's limit comes before the name, so a device that used
		// up its registrations learns nothing about names: every name it is
		// told is free costs it a registration.
		if !beyond && !onOwnDomain {
			if count, e = o.deviceLimit(ctx, p); e != nil {
				return dearpost.AddressRecord{}, e
			}
		}
		reg.Proof = p.store
		reg.Account = p.account
		reg.Places = o.placeLimits()
	}
	free, e := o.checkName(ctx, &reg, p, own, nameCode, now)
	if e != nil {
		return dearpost.AddressRecord{}, e
	}
	if !free {
		return dearpost.AddressRecord{}, refuse(http.StatusConflict, dearpost.ErrCodeNameTaken, "")
	}

	// Apple and Google may have taken their time, and the store may keep
	// the request waiting.
	if e := o.stillInTime(dev); e != nil {
		return dearpost.AddressRecord{}, e
	}
	if o.beforeStore != nil {
		o.beforeStore(rec.Address)
	}
	// The address enters the key transparency log in the transaction that
	// stores it (section 16.6); its index is computed before.
	o.kt.indexOf(rec.Address)
	wctx, cancel := context.WithTimeout(ctx, o.registerWrite)
	err = o.store.Register(wctx, reg, now)
	late := errors.Is(wctx.Err(), context.DeadlineExceeded)
	cancel()
	if err != nil && late && ctx.Err() == nil {
		return dearpost.AddressRecord{}, &apiError{status: http.StatusServiceUnavailable, code: dearpost.ErrCodeUnavailable, msg: "the post office is busy; send the request again", retry: time.Second}
	}
	if err != nil {
		// Another request may have created the same address at once.
		if stored, _, rerr := o.store.Record(ctx, rec.Address); rerr == nil {
			if cur, mine := o.alreadyYours(stored, true, rec, encoded); mine {
				return cur, nil
			}
		}
		if errors.Is(err, store.ErrNameTaken) && p != nil {
			// Taken by another request since checkName: a refusal too.
			if _, _, _, err := o.store.TakeNameRefusal(context.WithoutCancel(ctx), p.account, maxNameRefusals, now, nameRefusalWindow); err != nil {
				o.log.Warn("registration: counting a refusal", "err", err)
			}
		}
		return dearpost.AddressRecord{}, o.registrationError(err)
	}
	o.noteIssued(reg.NameHash, reg.Skeleton)
	if reg.NameGrant != nil {
		o.log.Info("registration: an operator's grant of a name was used")
	}
	if p != nil {
		o.countDevice(ctx, p, count)
	}
	return rec, nil
}

// firstDevice checks the time of the device a request brings: it is active
// now, and the request is not late.
//
// A request held up in transit must not create an address after the app
// gave up on it and dropped its keys: the name would be taken forever and
// the account would lose a place. The app makes active_from when it builds
// the request, so a request whose active_from is older than a challenge
// lives, plus the clock skew, is refused.
func firstDevice(dev dearpost.DeviceCertificate, now time.Time) *apiError {
	if dev.ActiveFrom > uint64(now.Add(dearpost.MaxClockSkew).Unix()) {
		return refuse(http.StatusBadRequest, dearpost.ErrCodeBadRequest, "first device must be active now")
	}
	if int64(dev.ActiveFrom) < now.Add(-dearpost.MaxRegisterAge).Unix() {
		return requestExpired(now)
	}
	return nil
}

// requestExpired carries the office's time, for the app's next active_from.
func requestExpired(now time.Time) *apiError {
	return &apiError{status: http.StatusForbidden, code: dearpost.ErrCodeRequestExpired, msg: "the request is too old; build it again", time: now}
}

// stillInTime checks the time of a request again before it is stored. A
// request must never create an address after a copy of it was told
// request-expired, so it goes on only with lateAgeMargin left before it is
// too old, and the address must be stored within o.registerWrite, well
// inside that margin; otherwise nothing is stored and the app tries again.
// Within the margin a copy that went on before may still be storing the
// address, so the request is told request-expired, which is final, only
// once it is too old: no copy is storing it then. Until then it is told to
// come back.
func (o *Office) stillInTime(dev dearpost.DeviceCertificate) *apiError {
	now := o.cfg.Now()
	if int64(dev.ActiveFrom) >= now.Add(-dearpost.MaxRegisterAge+lateAgeMargin).Unix() {
		return nil
	}
	expires := time.Unix(int64(dev.ActiveFrom), 0).Add(dearpost.MaxRegisterAge)
	if !now.Before(expires) {
		return requestExpired(now)
	}
	return &apiError{status: http.StatusServiceUnavailable, code: dearpost.ErrCodeUnavailable, msg: "send the request again later", retry: expires.Sub(now) + time.Second}
}

// alreadyYours reports whether the stored record of an address (exists)
// is rec but for its signatures, under the same identity key, and returns
// it decoded.
func (o *Office) alreadyYours(stored []byte, exists bool, rec dearpost.AddressRecord, encoded []byte) (dearpost.AddressRecord, bool) {
	if !exists {
		stored = encoded
	}
	// Decoded into a record of its own: decoding into a copy of rec would
	// write into the arrays rec shares with it.
	var cur dearpost.AddressRecord
	if err := dearpost.Unmarshal(stored, &cur); err != nil {
		return cur, false
	}
	// Both compared every time, so the work does not tell which differs.
	sameKey := cur.IdentityKey.Equal(rec.IdentityKey)
	same := cur.SameUnsigned(rec)
	return cur, exists && sameKey && same
}

// Names refused to one account after attestation, within a window: a
// person trying the forms of their own name stays far below it, and an
// account cannot sweep a list of names to learn which are taken.
const (
	maxNameRefusals   = 20
	nameRefusalWindow = 24 * time.Hour
)

// A request goes on to be stored only with lateAgeMargin left before it
// is too old (dearpost.MaxRegisterAge), and must be stored within
// registerWriteTimeout. The difference is left for the commit itself and
// for a copy of the request that comes just as it grows too old: that copy
// reads the store after the commit.
const (
	lateAgeMargin        = time.Minute
	registerWriteTimeout = lateAgeMargin / 2
)

// tooManyRefusals answers an account that used up its refusals until the
// end of the window.
func tooManyRefusals(until, now time.Time) *apiError {
	return &apiError{status: http.StatusTooManyRequests, code: dearpost.ErrCodeRateLimited, msg: "too many names this account asked for were taken", retry: until.Sub(now)}
}

// checkName checks the name of an attested request (p) or of a request to
// an office with open registration (p nil). An attested request takes one
// of its account's refusals first, in one statement with the check of the
// limit, so requests that arrive together cannot all pass it; the slot is
// given back when the name is free.
func (o *Office) checkName(ctx context.Context, reg *store.Registration, p *proof, own bool, code []byte, now time.Time) (bool, *apiError) {
	var slot store.RefusalSlot
	if p != nil {
		var ok bool
		var until time.Time
		var err error
		if slot, ok, until, err = o.store.TakeNameRefusal(ctx, p.account, maxNameRefusals, now, nameRefusalWindow); err != nil {
			return false, internalError(o, err)
		} else if !ok {
			return false, tooManyRefusals(until, now)
		}
	}
	free, err := o.nameFree(ctx, reg, own, code, now)
	if err != nil {
		free = false
	}
	if free || err != nil {
		if rerr := o.store.ReturnNameRefusal(context.WithoutCancel(ctx), slot); rerr != nil {
			o.log.Warn("registration: giving back a refusal", "err", rerr)
		}
	}
	if err != nil {
		return false, internalError(o, err)
	}
	return free, nil
}

// maxGrantSize bounds the grant of a register request: a hosted domain's
// grant and the code of an operator's grant of a name are 16 bytes.
const maxGrantSize = 64

// nameGrantSize is the size of the one-time code of an operator's grant
// of a name.
const nameGrantSize = 16

// nameFree reports whether a name may be given out, once the request is
// attested: it is not issued, does not look like an issued name, and is
// neither listed in the operator's file nor a service name, unless the request carries the code
// of the operator's open grant of exactly this name (postoffice
// grant-name), which reg then uses up. Each of these takes the same
// answer, name-taken, after the same work, so neither the answer nor its
// time tells which. Issued names can be told by a lookup (PROTOCOL.md,
// section 4.2), listed ones only by that difference; the limits on
// accounts, attestations and refusals are what keep anyone from testing
// many names.
func (o *Office) nameFree(ctx context.Context, reg *store.Registration, own bool, code []byte, now time.Time) (bool, error) {
	listed := o.names.Listed(reg.Address, own) || o.names.Grantable(reg.Address, own)
	// A matching grant is used up whether or not the name is kept: at a
	// closed post office it is what lets the person in at all, and one
	// beyond the limits what lets a person with no place left in.
	g, err := o.nameGrant(ctx, reg.Address, code, now)
	if err != nil {
		return false, err
	}
	if g != nil {
		listed, reg.NameGrant = false, g
	}
	issued, err := o.store.NameIssued(ctx, reg.NameHash)
	if err != nil {
		return false, err
	}
	lookalike, err := o.store.SkeletonTaken(ctx, reg.Skeleton)
	if err != nil {
		return false, err
	}
	return !listed && !issued && !lookalike, nil
}

// nameGrant returns the operator's open grant of an address if code is its
// code, and nil otherwise.
func (o *Office) nameGrant(ctx context.Context, address string, code []byte, now time.Time) (*store.NameGrant, error) {
	g := o.secrets.nameGrant(address, code)
	open, err := o.store.OpenNameGrant(ctx, g.Name, now)
	if err != nil {
		return nil, err
	}
	stored := open.Code
	if stored == nil {
		// Compared all the same, so the time does not tell a grant.
		stored = make([]byte, len(g.Code))
	}
	if !hmac.Equal(stored, g.Code) || len(code) == 0 {
		return nil, nil
	}
	return &open, nil
}

// maxOwnDomainAddresses is how many addresses an account may hold on
// domains hosted here for a person of the same account, apart from
// MaxAddressesPerAccount: they use up only names of the person's own
// domain. An owner's grants alone would let one account make as many
// addresses as a domain takes, each with its devices, prekeys and share of
// the cache.
const maxOwnDomainAddresses = 10

func (o *Office) placeLimits() store.PlaceLimits {
	return store.PlaceLimits{Account: o.cfg.MaxAddressesPerAccount, OwnDomain: maxOwnDomainAddresses}
}

// closedGrant lets a register request in at a closed post office: it must
// carry the code of the operator's open grant of exactly its address, on
// one of the office's own domains (PROTOCOL.md, section 9.1). The grant is
// used up when the address is stored (nameFree, store.Register), so a
// second request with the same code is refused like one without. Without
// a valid grant every request gets the same answer, whatever the address.
func (o *Office) closedGrant(ctx context.Context, address string, code []byte, now time.Time) *apiError {
	closed := registrationClosed()
	_, domain := dearpost.SplitAddress(address)
	if len(code) != nameGrantSize || !o.isOwnDomain(domain) {
		return closed
	}
	g, err := o.nameGrant(ctx, address, code, now)
	if err != nil {
		return internalError(o, err)
	}
	if g == nil {
		return closed
	}
	return nil
}

func registrationClosed() *apiError {
	return refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, "registration is closed; it needs the operator's grant of the address")
}

// GrantName makes the operator's grant of the name address (postoffice
// grant-name) for the office whose data directory is dataDir, which may be
// running: a one-time code that lets the next registration of exactly
// that address, carrying the code, pass the reserved file until expires.
// Of the addresses already issued it takes only one whose person left it
// for another post office and has none here: they come back with it
// (comeback.go), which nobody without the identity key can.
// So may a service name that Names.Grantable allows; the other public name
// rules still apply. So does every limit, unless beyond is set: then the
// registration neither needs nor uses a place of the account and a
// registration of the device, and only the sign-in and the attestation of
// the app stay. The office keeps only keyed hashes of the address and of
// the code; a new grant of the name voids the one before.
func GrantName(ctx context.Context, dataDir, address string, beyond bool, expires time.Time) ([]byte, error) {
	// Opening a path that does not exist would make a new, empty database.
	db := filepath.Join(dataDir, databaseFile)
	if _, err := os.Stat(db); err != nil {
		return nil, fmt.Errorf("no post office database in %s: %w", dataDir, err)
	}
	sec, err := readSecret(filepath.Join(dataDir, "registration.key"))
	if err != nil {
		return nil, fmt.Errorf("reading the office's registration.key: %w", err)
	}
	code := make([]byte, nameGrantSize)
	if _, err := rand.Read(code); err != nil {
		return nil, err
	}
	// The running office holds the store; the grant goes in beside it.
	g := sec.nameGrant(address, code)
	g.Beyond = beyond
	err = store.GrantNameAt(ctx, db, address, g, expires)
	if errors.Is(err, store.ErrNameTaken) {
		return nil, errors.New("the address is already issued")
	}
	if err != nil {
		return nil, err
	}
	return code, nil
}

// registrationError maps a store refusal of a registration.
func (o *Office) registrationError(err error) *apiError {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNameTaken):
		return refuse(http.StatusConflict, dearpost.ErrCodeNameTaken, "")
	case errors.Is(err, store.ErrChallengeUsed):
		return refuse(http.StatusForbidden, dearpost.ErrCodeChallengeExpired, "fetch a new challenge")
	case errors.Is(err, store.ErrKeyUsed), errors.Is(err, store.ErrCounter):
		return refuse(http.StatusForbidden, dearpost.ErrCodeAttestationFailed, "App Attest key replayed")
	case errors.Is(err, store.ErrAccountLimit):
		return storeLimit(dearpost.ErrCodeAccountLimit, err)
	case errors.Is(err, store.ErrGrant):
		return refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, "no valid grant for this address")
	case errors.Is(err, store.ErrDeviceInUse):
		// Of somebody else, or of an address its person left here less than
		// a week ago: they may come back to that one (comeback.go).
		return refuse(http.StatusConflict, dearpost.ErrCodeConflict, "device id in use")
	case errors.Is(err, store.ErrDomainFull):
		return refuse(http.StatusForbidden, dearpost.ErrCodeForbidden, "the domain has no room for more addresses")
	}
	if e := o.kt.refusal(err); e != nil {
		return e
	}
	return internalError(o, err)
}

func internalError(o *Office, err error) *apiError {
	o.log.Error("internal", "err", err)
	return &apiError{status: http.StatusInternalServerError, code: "internal"}
}
