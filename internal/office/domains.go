package office

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/DearPost/postoffice/internal/resolver"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Domains hosted for their owners (PROTOCOL.md, section 5.3). The owner of
// a domain publishes two DNS records and needs no server of their own:
//
//	_dearpost-owner.<domain> TXT "v=dearpost1; office=<fingerprint>; token=<token>"
//	_dearpost._tcp.<domain>  SRV 0 0 <port> <this office's API host>
//
// The office checks them when asked and then again every day. Checks run
// a bounded number at a time within a time budget per round, and an
// unverified claim is checked less and less often as it ages, so many
// idle claims cannot crowd out the others. A domain whose records are
// gone for three days in a row is suspended: it is no longer served until
// the records come back. A suspended domain passes to another owner only
// after that owner's records have checked out in every 6-hour slot of at
// least 72 hours, at a random time of each slot that the office picks;
// checks the claimant asks for do not count. The slots start at a random
// time picked when the claim starts waiting, which nobody is shown. The
// previous owner's addresses are then closed until the domain comes back
// to them, if ever.
//
// A domain changes hands without that in two ways. Its owner may hand it
// over to somebody with an address on it (handleHandOver). And a domain
// whose owner deleted the address, which is served on without one, passes
// to somebody with an address on it by the same run of checks as a
// suspended one (store.DomainOwnerless). There the zone need not be signed:
// every answer must be fresh, but it may be unvalidated. Whoever could
// forge the answers of 13 checks at random times over 72 hours, as the
// office's own walk from the root sees them, and also has an address there
// that the last owner gave them, gains the right to give out new names on
// the domain, which they could as well do at a post office of their own by
// pointing the domain there. No address is closed, no letter is seen, and
// nobody loses a domain.
//
// An answer that suspends a domain, brings a suspended one back, or moves
// a claim toward taking it over must be what the zone's own servers serve
// at that check, never an answer a cache kept from a lookup someone else
// caused: else it could be an answer fetched at a time someone chose,
// from a zone they changed for a minute. Such checks go to the counting
// resolver alone (Config.DNS), which must recurse from the root itself,
// keep nothing in its cache and validate DNSSEC; a probe shows that it
// does (resolver.Counts). An answer counts only if it is fresh
// (resolver.Answer.Fresh): it has a TTL of 0 and is, record for record,
// what the zone's own name servers serve right then, which the office asks
// them in a walk of its own from the root servers. So an answer kept in a
// cache anywhere on the resolver's path, its own, a forwarder's or a
// stub's, counts only while it is still true. Toward a suspension or a
// takeover an answer counts only if validated as well, so the zone must be
// signed. A check whose answers are not shown fresh (the counting resolver
// is not proven, answered from a cache, does not answer at all, or its
// answer differs from what the zone's servers serve or they do not
// answer) changes nothing: it neither passes a claimant nor fails an
// owner, it is made again soon, and it is counted (DomainCheckStats) and
// logged. When it is the zone's servers that keep checks from deciding,
// the claim's checks back off (neutralRetry), so a zone that never
// answers costs the office little, and the checks are shared out between
// accounts (fairQueue), so slow zones of some accounts keep no check of
// another from its time. The lookups a claimant can cause (checks they
// ask for, checks of claims on a domain nobody holds or that is served
// for someone else) go to another resolver (Config.LookupDNS) and never
// count: the first activation of a domain nobody holds needs none of this.

// DNS looks up the records that delegate a hosted domain; net.Resolver
// implements it.
type DNS interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// AnsweringDNS tells how each lookup was answered (resolver.Resolver).
type AnsweringDNS interface {
	LookupTXTAnswer(ctx context.Context, name string) ([]string, resolver.Answer, error)
	LookupSRVAnswer(ctx context.Context, service, proto, name string) ([]*net.SRV, resolver.Answer, error)
}

// CountingDNS is a resolver whose answers may count, once Counts shows
// that it validates DNSSEC and keeps nothing in its cache, and Alive tells
// whether it answers at all (resolver.Resolver).
type CountingDNS interface {
	AnsweringDNS
	Counts(ctx context.Context) bool
	Alive(ctx context.Context) bool
}

const (
	domainCheckTimeout   = 30 * time.Second // a whole check: both lookups, the walks that show them fresh, and whether the counting resolver answers at all
	domainAliveReserve   = 5 * time.Second  // of it, kept for asking whether the counting resolver answers at all
	domainProbeWait      = 10 * time.Second // the longest a round waits for the counting resolver's probe
	domainCheckBatch     = 4096             // due claims loaded at a time
	domainDuePerAccount  = 4                // of them, at most this many of one account's
	domainCheckWorkers   = 16               // checks at a time
	domainCountingSlots  = 4                // of them, kept for the checks that may count: lookups that count for nothing use the others
	domainLookupBudget   = 10 * time.Second // for the lookups of a check that counts for nothing
	domainCheckRound     = 45 * time.Second // per round; rounds start every minute
	domainSlotRetries    = 3                // checks made again within a takeover slot after the zone's servers kept one from deciding
	domainRecheckActive  = 24 * time.Hour
	domainRetryPending   = 15 * time.Minute // first checks of a new claim
	domainPendingMax     = 6 * time.Hour    // longest wait between checks of a claim
	maxPendingClaims     = 2                // unverified claims per owner
	maxClaimAdds         = 10               // claims added per registration account (or address without one) in claimAddWindow, or MaxHostedDomains if more
	claimAddWindow       = 24 * time.Hour
	domainRetryFailed    = time.Hour
	domainRetryTransient = 15 * time.Minute
	domainRetryLate      = 5 * time.Minute // a check made again within its takeover slot is due this long before the slot ends
	domainRecheckSuspend = 6 * time.Hour
	domainSuspendAfter   = 72 * time.Hour // without a successful check
	domainSuspendChecks  = 3              // failed checks in a row
	domainClaimTTL       = 7 * 24 * time.Hour
	takeoverSpan         = 72 * time.Hour                     // of validated checks before a domain passes to another owner
	takeoverSlot         = 6 * time.Hour                      // the span is checked in slots, once in each at a random time
	takeoverSlotMargin   = time.Hour                          // no check is scheduled in the last hour of a slot, so a round running late still makes it
	takeoverChecks       = int(takeoverSpan/takeoverSlot) + 1 // one in every slot, the first and the last at least 72 hours apart: 13, or 14 if the 13th falls earlier in its slot than the first
	maxOtherClaims       = 8                                  // TXT records of other claims shown to an owner
	domainAlertEvery     = 24 * time.Hour                     // a claim alerts the owner of a suspended domain at most this often
	grantTTL             = 7 * 24 * time.Hour
	maxOpenGrants        = 50
)

var takeoverRule = store.TakeoverRule{Checks: takeoverChecks, Span: takeoverSpan}

// domainCheckLimits are how many checks run at a time, how many of the
// workers are kept for the checks that may count, and how many due claims
// are loaded at a time: domainCheckWorkers, domainCountingSlots and
// domainCheckBatch.
type domainCheckLimits struct {
	workers, counting, batch int
}

// Problems shown to a claimant whose records check out but who cannot
// have the domain yet.
const (
	problemInUse        = "the domain is served for another owner"
	problemTakeoverWait = "the domain was served for another owner; it passes to you once the post office has found your records in place, at times it picks, for 72 hours"
	problemUnsigned     = "the domain was served for another owner; it passes to you only if its zone is signed with DNSSEC and this post office can validate it"
	problemCNAME        = "the TXT record name must not be a CNAME"
	problemRestoreWait  = "your records are in place; the domain is served again once the post office's own check finds them"
	problemUnfresh      = "the domain was served for another owner; it passes to you only if this post office can see for itself what the domain's name servers answer, which it is not set up to do"
)

// hostedSet is the in-memory set of active hosted domains.
type hostedSet struct {
	mu sync.RWMutex
	m  map[string]bool
}

func (h *hostedSet) has(d string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.m[d]
}

func (h *hostedSet) set(d string, on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if on {
		h.m[d] = true
	} else {
		delete(h.m, d)
	}
}

func (h *hostedSet) replace(ds []string) {
	m := make(map[string]bool, len(ds))
	for _, d := range ds {
		m[d] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.m = m
}

// syncHosted sets whether domain is served from the stored claims. The
// updates run one at a time, so the set ends as the store is however
// saves interleave.
func (o *Office) syncHosted(ctx context.Context, domain string) {
	o.hostedSync.Lock()
	defer o.hostedSync.Unlock()
	served, err := o.store.DomainServed(context.WithoutCancel(ctx), domain)
	if err != nil {
		o.log.Warn("hosted domain state", "err", err) // set again by the next round of checks
		return
	}
	o.hosted.set(domain, served)
}

// loadHosted sets the served domains from the store: at start, and before
// every round of checks, so the set can never drift from the store.
func (o *Office) loadHosted(ctx context.Context) error {
	o.hostedSync.Lock()
	defer o.hostedSync.Unlock()
	ds, err := o.store.ServedDomains(ctx)
	if err != nil {
		return err
	}
	o.hosted.replace(ds)
	return nil
}

// srvTarget is the host and port the SRV record of a hosted domain points
// to: those of the office API.
func (o *Office) srvTarget() (string, uint16) {
	u, err := url.Parse(o.cfg.APIBase)
	if err != nil {
		return "", 0
	}
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	return strings.ToLower(u.Hostname()), uint16(port)
}

func (o *Office) domainStatus(d store.HostedDomain) dearpost.DomainStatus {
	host, port := o.srvTarget()
	st := dearpost.DomainStatus{
		Domain:       d.Domain,
		State:        d.State,
		TXTName:      dearpost.DomainOwnerName(d.Domain),
		TXTValue:     dearpost.DomainOwnerTXT(o.key.Public().Fingerprint(), d.Token),
		SRVName:      "_dearpost._tcp." + d.Domain,
		SRVTarget:    host,
		SRVPort:      uint64(port),
		LastVerified: uint64(d.LastVerified),
		Problem:      shownProblem(d, o.cfg.Now()),
	}
	if d.State != store.DomainPending {
		st.OtherClaims = d.Others
	}
	return st
}

// ownerStatus is domainStatus with what depends on other people: for a
// served or suspended domain whether anybody else has an address on it, for
// a suspended one since when another owner's records check out for it, and
// for a claim that waits whether the domain has no owner any more.
//
// The last is told only to somebody with an address on the domain, whom
// store.OtherClaim calls its heir, and then from the first answer on,
// whatever the claim's records say: waiting until they are right would tell
// the claimant when a check found them.
func (o *Office) ownerStatus(ctx context.Context, d store.HostedDomain) dearpost.DomainStatus {
	st := o.domainStatus(d)
	if d.State == store.DomainPending {
		other, err := o.store.OtherClaim(ctx, d.Domain, d.Owner)
		if err != nil {
			o.log.Warn("the other claim of a domain", "err", err)
		}
		st.Ownerless = other.State == store.DomainOwnerless
		return st
	}
	var err error
	if st.Others, err = o.store.OthersOnDomain(ctx, d.Domain, d.Owner); err != nil {
		o.log.Warn("the addresses on a domain", "err", err)
	}
	if d.State == store.DomainSuspended {
		t, err := o.store.TakeoverSince(ctx, d.Domain, d.Owner)
		if err != nil {
			o.log.Warn("takeover state", "err", err)
		}
		st.TakeoverSince = uint64(t)
	}
	return st
}

// claimable refuses the office's own domains, their subdomains and the
// API host: their DNS belongs to the operator.
func (o *Office) claimable(d string) bool {
	host, _ := o.srvTarget()
	hosts := append([]string{host}, o.cfg.Domains...)
	for _, base := range o.cfg.OtherAPIs {
		if u, err := url.Parse(base); err == nil {
			hosts = append(hosts, strings.ToLower(u.Hostname()))
		}
	}
	for _, own := range hosts {
		if own != "" && (d == own || strings.HasSuffix(d, "."+own)) {
			return false
		}
	}
	return strings.Contains(d, ".")
}

func (o *Office) handleAddDomain(w http.ResponseWriter, r *http.Request) {
	now := o.cfg.Now()
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	var req dearpost.DomainRequest
	if !decode(w, body, &req) {
		return
	}
	d, err := dearpost.NormalizeDomain(req.Domain)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid domain")
		return
	}
	if !o.claimable(d) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this domain belongs to the post office")
		return
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		o.internal(w, err)
		return
	}
	claim := store.HostedDomain{
		Domain: d, Owner: a.person, Token: token, State: store.DomainPending,
		Created: now.Unix(), NextCheck: now.Add(domainRetryPending).Unix(),
	}
	// While another owner holds the domain, the claim shows from the start
	// what its checks will show, and the first check falls at a random
	// time: nothing tells the claimant when the office looks.
	other, err := o.store.OtherClaim(r.Context(), d, a.person)
	if err != nil {
		o.internal(w, err)
		return
	}
	switch {
	case other.State == store.DomainActive:
		claim.Problem = problemInUse
	case mayPass(other.State):
		claim.Problem = problemTakeoverWait
		claim.NextCheck = now.Add(o.jitter(takeoverSlot - takeoverSlotMargin)).Unix()
		claim.SlotAnchor = now.Add(-o.jitter(takeoverSlot)).Unix()
	}
	hd, err := o.store.AddDomain(r.Context(), claim, store.ClaimLimits{
		PerOwner: o.cfg.MaxHostedDomains, Pending: maxPendingClaims, Adds: max(maxClaimAdds, o.cfg.MaxHostedDomains), Window: claimAddWindow,
	}, now)
	var adds *store.AddsError
	if errors.As(err, &adds) {
		retryAfter(w, adds.Until.Sub(now))
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "you added as many domains as this post office allows in a day; try again later")
		return
	}
	if errors.Is(err, store.ErrDomainFull) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "you host as many domains as this post office allows")
		return
	}
	if errors.Is(err, store.ErrTooManyPending) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "verify or remove the domains you already claimed first")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, o.ownerStatus(r.Context(), hd))
}

func (o *Office) handleListDomains(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	ds, err := o.store.OwnerDomains(r.Context(), a.person)
	if err != nil {
		o.internal(w, err)
		return
	}
	out := dearpost.DomainList{Domains: []dearpost.DomainStatus{}}
	for _, d := range ds {
		out.Domains = append(out.Domains, o.ownerStatus(r.Context(), d))
	}
	writeCBOR(w, http.StatusOK, out)
}

// ownedDomain loads the caller's claim for the domain in the path.
func (o *Office) ownedDomain(w http.ResponseWriter, r *http.Request, a *deviceAuth) (store.HostedDomain, bool) {
	d, err := dearpost.NormalizeDomain(r.PathValue("domain"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid domain")
		return store.HostedDomain{}, false
	}
	hd, err := o.store.Domain(r.Context(), d, a.person)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchDomain, "")
		return hd, false
	}
	if err != nil {
		o.internal(w, err)
		return hd, false
	}
	return hd, true
}

func (o *Office) handleDomainStatus(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	if hd, ok := o.ownedDomain(w, r, a); ok {
		writeCBOR(w, http.StatusOK, o.ownerStatus(r.Context(), hd))
	}
}

func (o *Office) handleVerifyDomain(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	hd, ok := o.ownedDomain(w, r, a)
	if !ok {
		return
	}
	if ok, wait := o.domainLimit.allow(a.person, o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	hd, err := o.checkAndSave(r.Context(), hd, false, false)
	if errors.Is(err, store.ErrCacheFull) {
		retryAfter(w, time.Minute) // no room even for the alert the change sends
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeCacheFull, "")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, o.ownerStatus(r.Context(), hd))
}

func (o *Office) handleGrant(w http.ResponseWriter, r *http.Request) {
	now := o.cfg.Now()
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	hd, ok := o.ownedDomain(w, r, a)
	if !ok {
		return
	}
	if hd.State != store.DomainActive {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "the domain is not served yet")
		return
	}
	var req dearpost.GrantRequest
	if !decode(w, body, &req) {
		return
	}
	addr, err := dearpost.NormalizeAddress(req.Address)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid address")
		return
	}
	if _, domain := dearpost.SplitAddress(addr); domain != hd.Domain {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the address is on another domain")
		return
	}
	if o.names.Public(addr, false) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeNameReserved, "")
		return
	}
	taken, err := o.store.NameIssued(r.Context(), dearpost.AddressHash(addr))
	if err == nil && !taken {
		taken, err = o.store.SkeletonTaken(r.Context(), dearpost.SkeletonHash(addr))
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	if taken {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeNameTaken, "")
		return
	}
	if n, err := o.store.HostedAddresses(r.Context(), hd.Domain, a.person); err != nil {
		o.internal(w, err)
		return
	} else if n >= o.cfg.MaxHostedAddresses {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "the domain has no room for more addresses")
		return
	}
	grant := make([]byte, 16)
	if _, err := rand.Read(grant); err != nil {
		o.internal(w, err)
		return
	}
	exp := now.Add(grantTTL)
	err = o.store.AddGrant(r.Context(), grantHash(grant), hd.Domain, a.person, addr, exp.Unix(), maxOpenGrants, now)
	if errors.Is(err, store.ErrDomainFull) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "too many open grants; wait until some are used or expire")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.GrantResponse{Address: addr, Grant: grant, Expires: uint64(exp.Unix())})
}

func grantHash(g []byte) []byte {
	h := sha256.Sum256(g)
	return h[:]
}

func (o *Office) handleRemoveDomain(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	hd, ok := o.ownedDomain(w, r, a)
	if !ok {
		return
	}
	err := o.store.DeleteDomainClaim(r.Context(), hd.Domain, a.person)
	switch {
	case errors.Is(err, store.ErrDomainInUse):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "the domain still has addresses")
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchDomain, "")
	case err != nil:
		o.internal(w, err)
	default:
		o.syncHosted(r.Context(), hd.Domain)
		w.WriteHeader(http.StatusNoContent)
	}
}

// handleHandOver gives a domain to somebody with an address on it. The
// token and with it the DNS records stay valid, no address is closed, and
// every device of both hears about it at once, the one that asks too: if the
// connection broke it has no answer, and could not ask for one either.
func (o *Office) handleHandOver(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	hd, ok := o.ownedDomain(w, r, a)
	if !ok {
		return
	}
	var req dearpost.HandOverRequest
	if !decode(w, body, &req) {
		return
	}
	to, err := dearpost.NormalizeAddress(req.To)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid address")
		return
	}
	if _, domain := dearpost.SplitAddress(to); domain != hd.Domain {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the address is on another domain")
		return
	}
	ctx, now := r.Context(), o.cfg.Now()
	heir, err := o.personOf(ctx, to)
	if err != nil {
		o.internal(w, err)
		return
	}
	var alerts []store.Alert
	for _, person := range []string{a.person, heir} {
		as, err := o.domainAlert(ctx, person, dearpost.DomainAlert{Domain: hd.Domain, Event: dearpost.DomainEventHandedOver, To: to}, now)
		if err != nil {
			o.internal(w, err)
			return
		}
		alerts = append(alerts, as...)
	}
	anchor(r)
	err = o.store.HandOverDomain(ctx, hd.Domain, a.person, to, alerts)
	switch {
	case errors.Is(err, store.ErrNotFound): // removed or handed over meanwhile
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchDomain, "")
		return
	case errors.Is(err, store.ErrDomainPending):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "the domain is not served yet")
		return
	case errors.Is(err, store.ErrNotOnDomain):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "a domain can only be handed over to somebody else who has an address on it")
		return
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "a rebind of one of the addresses is on hold, or the new owner's address is about to be deleted")
		return
	case errors.Is(err, store.ErrCacheFull):
		retryAfter(w, time.Minute) // no room even for the alerts
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeCacheFull, "")
		return
	case err != nil:
		o.internal(w, err)
		return
	}
	for _, al := range alerts {
		o.hub.wakeAddress(al.Item.Address)
	}
	o.pokePush() // the store queued their wake-ups with the alerts
	o.log.Info("a hosted domain was handed over")
	w.WriteHeader(http.StatusNoContent)
}

// ----- checks -----

type checkResult struct {
	ok         bool
	transient  bool     // a lookup failed for now (timeout, server failure)
	officeSide bool     // the counting resolver could not be trusted for this check; it changes nothing
	neutral    bool     // with officeSide: because of the zone's servers (an answer not shown fresh, the walk to them failed), so the claim backs off
	fresh      bool     // through the counting resolver, proven, every answer shown fresh (resolver.Answer.Fresh)
	authentic  bool     // every answer used was validated by DNSSEC
	problem    string   // why the check failed
	txtSeen    bool     // the TXT records were looked up, found or not
	others     []string // TXT records of other claims among them
}

// counts reports whether the result may count toward a suspension or a
// takeover: it rests only on validated answers shown fresh.
func (r checkResult) counts() bool { return r.fresh && r.authentic && !r.transient && !r.officeSide }

// countsFor is counts for a check of a claim waiting for a domain held by
// other: one whose owner is gone passes to somebody with an address on it
// also on answers of an unsigned zone.
func (r checkResult) countsFor(other string) bool {
	r.authentic = r.authentic || other == store.DomainOwnerless
	return r.counts()
}

// mayPass reports whether a domain held by a claim in this state may pass
// to the claim that is checked, by takeoverRule.
func mayPass(other string) bool {
	return other == store.DomainSuspended || other == store.DomainOwnerless
}

// checkDNS looks up the TXT and SRV records of a claim. A check that may
// count (counting) goes to the counting resolver if there is one, and only
// if it was proven at the start of the round (Office.countingProven);
// anything else goes to the lookup resolver and counts for nothing. The
// whole check has domainCheckTimeout, of which the lookups leave
// domainAliveReserve for asking whether the counting resolver answers at
// all, so a zone whose servers are slow holds a worker no longer; lookups
// that count for nothing have domainLookupBudget. A counting answer not
// shown fresh ends the check: it cannot count anyway.
func (o *Office) checkDNS(round context.Context, hd store.HostedDomain, counting, proven bool) checkResult {
	ctx, cancel := context.WithTimeout(round, domainCheckTimeout)
	defer cancel()
	counting = counting && o.cfg.DNS != nil
	budget := domainCheckTimeout - domainAliveReserve
	if !counting {
		budget = domainLookupBudget
	}
	lctx, lcancel := context.WithTimeout(ctx, budget)
	defer lcancel()
	var ad AnsweringDNS
	if counting {
		if !proven {
			o.domainStats.unproven.Add(1)
			return checkResult{officeSide: true}
		}
		ad = o.cfg.DNS
	} else {
		ad, _ = o.cfg.LookupDNS.(AnsweringDNS)
	}
	fresh, cached, walkFailed, authentic, cname := counting, false, false, counting, false
	note := func(a resolver.Answer) {
		fresh = fresh && a.Fresh
		cached = cached || a.TTL > 0
		walkFailed = walkFailed || a.WalkErr != nil
		authentic = authentic && a.Authenticated
		cname = cname || a.CNAME
	}
	// The verdict on the answers so far: a counting answer that is not
	// shown fresh cannot be trusted for this check.
	trusted := func(r checkResult) checkResult {
		if r.officeSide {
			return r
		}
		if counting && !fresh && !r.transient {
			switch {
			case cached:
				o.domainStats.cached.Add(1)
				return checkResult{officeSide: true}
			case walkFailed:
				o.domainStats.walkFailed.Add(1)
			default:
				o.domainStats.unfresh.Add(1)
			}
			return checkResult{officeSide: true, neutral: true}
		}
		if !r.transient {
			r.fresh, r.authentic = fresh, authentic
		}
		return r
	}
	failed := func(err error, what string) checkResult {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return checkResult{problem: "no " + what + " record"}
		}
		// A check cut short because the round ran out of time tells
		// nothing, and there is no time left to ask anything else.
		if round.Err() != nil {
			return checkResult{officeSide: true}
		}
		// A lookup that failed for now is the zone's doing, unless the
		// counting resolver does not answer at all: a resolver that is
		// down is the office's problem, and the check changes nothing.
		if counting && (errors.Is(err, syscall.ECONNREFUSED) || !o.cfg.DNS.Alive(ctx)) {
			o.domainStats.unreachable.Add(1)
			return checkResult{officeSide: true}
		}
		return checkResult{transient: true, problem: what + " lookup failed; will retry"}
	}
	var txts []string
	var err error
	if ad != nil {
		var a resolver.Answer
		txts, a, err = ad.LookupTXTAnswer(lctx, dearpost.DomainOwnerName(hd.Domain))
		note(a)
	} else {
		// The names are rooted, so that no search domain of the host is
		// tried: an answer for another name is not the domain's own.
		owner := dearpost.DomainOwnerName(hd.Domain) + "."
		if txts, err = o.cfg.LookupDNS.LookupTXT(lctx, owner); err == nil {
			cname, err = o.isCNAME(lctx, owner)
		}
	}
	if cname {
		// The resolver followed it already, but its answer counts for
		// nothing: an owner name that points elsewhere lets whoever runs
		// the zone choose when the office's resolver fetches the target.
		return trusted(checkResult{problem: problemCNAME, txtSeen: true})
	}
	if err != nil {
		res := trusted(failed(err, "TXT"))
		res.txtSeen = !res.transient && !res.officeSide
		return res
	}
	// The owner sees the records of other claims of the domain, here or at
	// another post office: someone may be waiting to take it over.
	ours := func(fp []byte) bool {
		return slices.ContainsFunc(o.ownFingerprints(), func(own []byte) bool { return hmac.Equal(fp, own) })
	}
	found := false
	var others []string
	for _, t := range txts {
		fp, tok, err := dearpost.ParseDomainOwnerTXT(t)
		switch {
		case err != nil:
		case ours(fp) && hmac.Equal(tok, hd.Token):
			found = true
		case len(others) < maxOtherClaims:
			others = append(others, dearpost.DomainOwnerTXT(fp, tok))
		}
	}
	res := func(r checkResult) checkResult {
		r = trusted(r)
		if !r.officeSide {
			r.txtSeen, r.others = true, others
		}
		return r
	}
	if !found {
		return res(checkResult{problem: "the TXT record does not name this post office with your token"})
	}
	if counting && !fresh {
		return res(checkResult{})
	}
	var srvs []*net.SRV
	if ad != nil {
		var a resolver.Answer
		srvs, a, err = ad.LookupSRVAnswer(lctx, "dearpost", "tcp", hd.Domain)
		note(a)
	} else {
		_, srvs, err = o.cfg.LookupDNS.LookupSRV(lctx, "dearpost", "tcp", hd.Domain+".")
	}
	if err != nil {
		return res(failed(err, "SRV"))
	}
	host, port := o.srvTarget()
	if len(srvs) == 0 {
		return res(checkResult{problem: "no SRV record"})
	}
	for _, s := range srvs {
		if strings.TrimSuffix(strings.ToLower(s.Target), ".") != host || s.Port != port {
			return res(checkResult{problem: "an SRV record points to another server"})
		}
	}
	return res(checkResult{ok: true})
}

// isCNAME asks a lookup resolver that does not tell how it answered
// (AnsweringDNS) whether a rooted name is a CNAME: net.Resolver follows it
// and says nothing. A name with TXT records only is not found.
func (o *Office) isCNAME(ctx context.Context, name string) (bool, error) {
	d, ok := o.cfg.LookupDNS.(interface {
		LookupCNAME(ctx context.Context, host string) (string, error)
	})
	if !ok {
		return false, nil
	}
	to, err := d.LookupCNAME(ctx, name)
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return false, nil
	}
	return err == nil && !strings.EqualFold(to, name), err
}

// pendingRetry is the wait before the next check of an unverified claim
// of the given age: a quarter of its age, from 15 minutes up to 6 hours.
// The checks of a claim thus space out exponentially, about 40 in the 7
// days a claim lives instead of one every 15 minutes, while an owner who
// just published the records is checked soon (and can ask for a check).
func pendingRetry(age time.Duration) time.Duration {
	return min(max(age/4, domainRetryPending), domainPendingMax)
}

// randomWithin returns a random duration in [0, d), in whole seconds, that
// a claimant cannot predict.
func randomWithin(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(max(int64(d/time.Second), 1)))
	if err != nil {
		return d / 2 // crypto/rand does not fail on supported systems
	}
	return time.Duration(n.Int64()) * time.Second
}

// applyCheck moves a claim to its next state after a check the office
// scheduled, or one a claimant asked for of a claim on a domain nobody
// holds. other is the state of another owner's active or suspended claim
// of the domain, if any; then this claim is pending, as only one claim of
// a domain is ever active or suspended. jitter returns a random duration
// below its argument.
//
// While the other claim is suspended, or is one without an owner that this
// one may inherit (mayPass), the checks of this claim fall at random times,
// one in each takeover slot, so the claimant cannot know when to have the
// records in place. The slots start at the claim's SlotAnchor, a random time that nobody is shown, so neither the claimant
// nor the owner learns them from when a check ran or a run began. The
// domain passes to the claim once a check that counts (checkResult.countsFor)
// has passed in every slot from the first of a run on, the first and the
// last at least takeoverSpan apart; anything else, or a slot without a
// check, starts again.
// An active claim is suspended only after failed checks that count, so a
// domain whose zone is not signed is never suspended by its checks. The
// checks of a served or suspended domain fall at random times too, so
// nobody can time a change of the zone to them.
func applyCheck(hd store.HostedDomain, res checkResult, other string, now time.Time, jitter func(time.Duration) time.Duration) store.HostedDomain {
	return holdProblem(hd, nextClaim(hd, res, other, now, jitter), res, other, now, jitter)
}

// shownProblem is the problem a claim shows at now.
func shownProblem(hd store.HostedDomain, now time.Time) string {
	if hd.ProblemUntil != 0 && now.Unix() >= hd.ProblemUntil {
		return problemTakeoverWait
	}
	return hd.Problem
}

// holdProblem keeps a claimant from learning when her run toward a
// takeover began. A failed check shows its problem at once, but a check
// that passes after it, the first of a run, does not change what the claim
// shows: the problem of the failed check gives way to that of the run at a
// random time within a slot's length (store.HostedDomain.ProblemUntil),
// unless a check fails meanwhile. Checks that change nothing keep the time.
func holdProblem(before, after store.HostedDomain, res checkResult, other string, now time.Time, jitter func(time.Duration) time.Duration) store.HostedDomain {
	switch {
	case res.officeSide, res.transient && after.Problem == before.Problem && after.State == before.State:
		after.ProblemUntil = before.ProblemUntil
	case res.ok && mayPass(other) && after.State == store.DomainPending && after.Problem == problemTakeoverWait &&
		shownProblem(before, now) != problemTakeoverWait && shownProblem(before, now) != "":
		after.Problem, after.ProblemUntil = before.Problem, before.ProblemUntil
		if after.ProblemUntil == 0 {
			after.ProblemUntil = now.Add(time.Minute + jitter(takeoverSlot)).Unix()
		}
	default:
		after.ProblemUntil = 0
	}
	return after
}

// nextClaim is applyCheck before holdProblem.
func nextClaim(hd store.HostedDomain, res checkResult, other string, now time.Time, jitter func(time.Duration) time.Duration) store.HostedDomain {
	at := func(d time.Duration) int64 { return now.Add(d).Unix() }
	// around is a random time from 3/4 to 5/4 of d from now.
	around := func(d time.Duration) int64 { return at(d*3/4 + jitter(d/2)) }
	pendingNext := func() int64 { return at(pendingRetry(now.Sub(time.Unix(hd.Created, 0)))) }
	if mayPass(other) && hd.SlotAnchor == 0 {
		hd.SlotAnchor = now.Add(-jitter(takeoverSlot)).Unix()
	}
	anchor := time.Unix(hd.SlotAnchor, 0)
	slotStart := func(i int) time.Time { return anchor.Add(time.Duration(i) * takeoverSlot) }
	firstSlot := slotIndex(anchor, time.Unix(hd.StreakFirst, 0))
	if res.officeSide {
		// The office could not trust its own resolver for this check, so
		// nothing changes, the problem shown included, and the check is
		// made again soon. When the zone's servers kept it from deciding,
		// the claim backs off (neutralRetry). A run of checks toward a
		// takeover goes on: the check is made again within its slot if
		// there is time left, though only domainSlotRetries times in a row
		// for the zone's servers; after that the claim is checked once in
		// a slot, as any claim waiting for the domain, until a check
		// decides.
		retry := domainRetryTransient
		if res.neutral {
			hd.Neutral++
			retry = neutralRetry(hd.Neutral, normalRecheck(hd, other, now))
		}
		hd.NextCheck = around(retry)
		if mayPass(other) && hd.StreakChecks > 0 {
			slotEnd := slotStart(firstSlot + hd.StreakChecks + 1)
			end := slotEnd.Add(-domainRetryLate)
			if left := end.Sub(now) - time.Minute; left > 0 && (!res.neutral || hd.Neutral <= domainSlotRetries) {
				hd.NextCheck = at(time.Minute + jitter(min(left, retry)))
			} else if res.neutral {
				hd.NextCheck = max(hd.NextCheck, slotEnd.Add(jitter(takeoverSlot-takeoverSlotMargin)).Unix())
			}
		}
		return hd
	}
	if res.transient {
		hd.Neutral++
	} else {
		hd.Neutral = 0
	}
	if !mayPass(other) || !res.ok || !res.countsFor(other) {
		hd.StreakChecks, hd.StreakFirst = 0, 0
	}
	if res.txtSeen {
		hd.Others = res.others
	}
	if res.ok {
		// A pending claim lives 7 days from its last successful check, and
		// only checks made while no other claim is active keep it alive: a
		// claim planted next to a served domain expires, instead of waiting
		// for the day its owner's records go missing. The time is kept
		// apart from LastVerified and never shown: a claimant who saw when
		// its checks pass would know when to have the records in place.
		if other != store.DomainActive {
			hd.Alive = now.Unix()
		}
		switch {
		case other == store.DomainActive:
			hd.Problem, hd.NextCheck = problemInUse, pendingNext()
			return hd
		case mayPass(other):
			if !res.countsFor(other) {
				// The zone is not signed, or the office has no counting
				// resolver: the domain cannot pass on such answers.
				hd.Problem, hd.NextCheck = problemUnsigned, at(jitter(takeoverSlot))
				if other == store.DomainOwnerless {
					hd.Problem = problemUnfresh
				}
				return hd
			}
			slot := slotIndex(anchor, now)
			switch {
			case hd.StreakChecks == 0 || slot > firstSlot+hd.StreakChecks:
				// The first check of a run, or a slot went by without one.
				hd.StreakFirst, hd.StreakChecks, firstSlot = now.Unix(), 1, slot
			case slot == firstSlot+hd.StreakChecks:
				hd.StreakChecks++
			}
			// A second check within a slot already passed counts nothing.
			if !takeoverRule.Allows(hd, now) {
				// The next check falls at a random time of the next slot,
				// early enough that a round running late still makes it.
				next := slotStart(firstSlot + hd.StreakChecks).Add(jitter(takeoverSlot - takeoverSlotMargin))
				hd.Problem, hd.NextCheck = problemTakeoverWait, next.Unix()
				return hd
			}
		}
		// The first activation, a takeover, a suspended claim whose
		// records are back, or a routine recheck.
		hd.State, hd.Failures, hd.Problem, hd.NextCheck = store.DomainActive, 0, "", around(domainRecheckActive)
		hd.LastVerified = now.Unix()
		return hd
	}
	// While the claimant waits for the domain, a lookup that failed
	// for now leaves the problem as it was: a changing problem would tell
	// the claimant that a check ran.
	quiet := mayPass(other) && hd.State == store.DomainPending && res.transient && hd.Problem != ""
	if !quiet {
		hd.Problem = res.problem
	}
	switch hd.State {
	case store.DomainPending:
		hd.NextCheck = pendingNext()
		switch {
		case mayPass(other):
			hd.NextCheck = at(jitter(takeoverSlot))
		case res.transient:
			// The zone's servers did not answer: its checks back off up to
			// the longest wait of a claim, however young the claim.
			hd.NextCheck = max(hd.NextCheck, around(neutralRetry(hd.Neutral, domainPendingMax)))
		}
	case store.DomainSuspended:
		hd.NextCheck = around(domainRecheckSuspend)
	case store.DomainActive:
		switch {
		case res.transient:
			hd.NextCheck = around(neutralRetry(hd.Neutral, domainRecheckActive))
		case !res.counts():
			// An unsigned zone, or no counting resolver: a failure here may
			// be forged, and never suspends the owner.
			hd.NextCheck = around(domainRecheckActive)
		default:
			hd.Failures++
			hd.NextCheck = around(domainRetryFailed)
			if hd.Failures >= domainSuspendChecks && now.Sub(time.Unix(hd.LastVerified, 0)) >= domainSuspendAfter {
				hd.State, hd.NextCheck = store.DomainSuspended, around(domainRecheckSuspend)
			}
		}
	}
	return hd
}

// normalRecheck is how long a claim waits for its next check after one
// that decided something: a day for a served domain, 6 hours for a
// suspended one, a slot for a claim that waits for the domain to pass to
// it, and pendingRetry for any other claim.
func normalRecheck(hd store.HostedDomain, other string, now time.Time) time.Duration {
	switch {
	case hd.State == store.DomainActive:
		return domainRecheckActive
	case hd.State == store.DomainSuspended:
		return domainRecheckSuspend
	case mayPass(other):
		return takeoverSlot
	}
	return pendingRetry(now.Sub(time.Unix(hd.Created, 0)))
}

// neutralRetry is the wait after the n-th check in a row that the zone's
// servers kept from deciding anything: 15 minutes, doubling with each,
// never longer than the normal wait.
func neutralRetry(n int, normal time.Duration) time.Duration {
	d := domainRetryTransient
	for i := 1; i < n && d < normal; i++ {
		d *= 2
	}
	return min(d, max(normal, domainRetryTransient))
}

// slotIndex returns the index of the takeover slot that t falls in, the
// slots starting at anchor.
func slotIndex(anchor, t time.Time) int {
	d := t.Sub(anchor)
	i := int(d / takeoverSlot)
	if d < 0 && d%takeoverSlot != 0 {
		i--
	}
	return i
}

// applyVerify applies a check that the owner of an active or suspended
// claim asked for. It went to the lookup resolver and counts for nothing:
// it shows the owner what the records look like now, and if they are in
// place it brings a suspended domain back at once (SaveDomain refuses that
// while anyone else claims the domain). The office's own check follows
// soon and decides: the failures counted so far stay until it passes, so
// if the records are not really there the domain is suspended again.
func applyVerify(hd store.HostedDomain, res checkResult, now time.Time, jitter func(time.Duration) time.Duration) store.HostedDomain {
	if res.txtSeen {
		hd.Others = res.others
	}
	hd.Problem = res.problem
	if res.ok && hd.State == store.DomainSuspended {
		hd.State = store.DomainActive
		hd.NextCheck = min(hd.NextCheck, now.Add(domainRetryTransient/2+jitter(domainRetryTransient)).Unix())
	}
	return hd
}

// checkAndSave checks a claim, stores the result and updates the set of
// served domains. A result computed from a claim that changed meanwhile
// is dropped, and the claim as stored is returned. scheduled is false for
// a check the claimant asked for: it goes to the lookup resolver, counts
// for nothing (applyVerify), never puts off the next scheduled check, and
// while another owner holds the domain it is not made at all, so the
// claimant chooses neither when the office sees the records nor what a
// resolver's cache holds. proven tells whether the counting resolver was
// shown at the start of the round to validate and keep nothing.
func (o *Office) checkAndSave(ctx context.Context, hd store.HostedDomain, scheduled, proven bool) (store.HostedDomain, error) {
	now := o.cfg.Now()
	// A pending claim lives 7 days from when it was made or last checked
	// out while the domain was free or suspended (applyCheck).
	if hd.State == store.DomainPending && now.Sub(time.Unix(max(hd.Created, hd.Alive), 0)) > domainClaimTTL {
		if err := o.store.DeleteDomainClaim(ctx, hd.Domain, hd.Owner); err != nil && !errors.Is(err, store.ErrNotFound) {
			return hd, err
		}
		hd.Problem = "the claim expired; add the domain again"
		return hd, nil
	}
	other, err := o.store.OtherClaim(ctx, hd.Domain, hd.Owner)
	if err != nil {
		return hd, err
	}
	if !scheduled && other.State != "" {
		if hd.Problem == "" { // not checked yet
			hd.Problem = problemInUse
			if mayPass(other.State) {
				hd.Problem = problemTakeoverWait
			}
		}
		return hd, nil
	}
	save := store.DomainSave{Other: other, Rule: takeoverRule}
	var next store.HostedDomain
	if !scheduled && hd.State != store.DomainPending {
		next = applyVerify(hd, o.checkDNS(ctx, hd, false, false), now, o.jitter)
		save.FastRestore = next.State != hd.State
	} else {
		// The checks of a held domain and of the claims it may pass to may
		// count; the others go to the lookup resolver.
		counting := scheduled && (hd.State != store.DomainPending || mayPass(other.State))
		next = applyCheck(hd, o.checkDNS(ctx, hd, counting, proven), other.State, now, o.jitter)
		if !scheduled {
			next.NextCheck = min(next.NextCheck, hd.NextCheck)
		}
	}
	if hd.State == store.DomainActive && next.State == store.DomainSuspended {
		// From now on the checks of the other claims count toward taking
		// the domain over; they show it now, not at their first such check.
		save.Waiting = func() (string, int64, int64) {
			return problemTakeoverWait, now.Add(o.jitter(takeoverSlot - takeoverSlotMargin)).Unix(), now.Add(-o.jitter(takeoverSlot)).Unix()
		}
	}
	if save.Alerts, err = o.domainAlerts(ctx, hd, &next, other, now); err != nil {
		return hd, err
	}
	ch, err := o.store.SaveDomain(ctx, next, save, now)
	if save.FastRestore && errors.Is(err, store.ErrTakeoverWait) {
		// Someone else claims the domain: the office's own check, which
		// comes soon, decides whose it is.
		next.State, next.Problem = hd.State, problemRestoreWait
		save.FastRestore = false
		ch, err = o.store.SaveDomain(ctx, next, save, now)
	}
	switch {
	case errors.Is(err, store.ErrStale), errors.Is(err, store.ErrDomainInUse), errors.Is(err, store.ErrTakeoverWait):
		cur, err := o.store.Domain(ctx, hd.Domain, hd.Owner)
		if errors.Is(err, store.ErrNotFound) {
			hd.Problem = "the claim was removed"
			return hd, nil
		}
		return cur, err
	case errors.Is(err, store.ErrNotFound):
		// Removed by its owner while the lookups ran; it is not served.
		hd.Problem = "the claim was removed"
		return hd, nil
	case err != nil:
		return hd, err
	}
	next.Rev++
	if next.State != hd.State {
		o.syncHosted(ctx, next.Domain)
	}
	for _, a := range save.Alerts {
		o.hub.wakeAddress(a.Item.Address)
	}
	if len(save.Alerts) > 0 {
		o.pokePush() // the store queued their wake-ups with the alerts
	}
	for _, a := range ch.Closed {
		o.hub.dropAddress(a)
	}
	if len(ch.Closed) > 0 {
		o.returnsQueued() // letters waiting for the closed addresses go back
	}
	if len(ch.Closed) > 0 || len(ch.Restored) > 0 {
		o.log.Info("hosted domain passed to another owner", "closed", len(ch.Closed), "restored", len(ch.Restored))
	}
	return next, nil
}

// domainAlerts returns the alerts that the change of a claim from before
// to after sends at once to the owner of the domain (PROTOCOL.md, section
// 5.3): their claim was suspended, another owner's records began to check
// out for it (at most once a day per claim, noted in after), or it passed
// to another owner. other is the other owner's claim at the check.
func (o *Office) domainAlerts(ctx context.Context, before store.HostedDomain, after *store.HostedDomain, other store.OtherClaim, now time.Time) ([]store.Alert, error) {
	var owner, event string
	switch {
	case before.State == store.DomainActive && after.State == store.DomainSuspended:
		owner, event = before.Owner, dearpost.DomainEventSuspended
	case other.State == store.DomainSuspended && after.State == store.DomainActive:
		owner, event = other.Owner, dearpost.DomainEventPassed
	case other.State == store.DomainSuspended && after.StreakChecks == 1 && after.StreakFirst == now.Unix() &&
		now.Sub(time.Unix(before.Alerted, 0)) >= domainAlertEvery:
		owner, event = other.Owner, dearpost.DomainEventTakeover
		after.Alerted = now.Unix()
	default:
		return nil, nil
	}
	return o.domainAlert(ctx, owner, dearpost.DomainAlert{Domain: before.Domain, Event: event}, now)
}

// domainAlert returns alert for every active device of a person, or none if
// there is nobody to tell. The claim names its owner by the person
// (person.go); a domain whose owner deleted the address has none.
func (o *Office) domainAlert(ctx context.Context, person string, alert dearpost.DomainAlert, now time.Time) ([]store.Alert, error) {
	rec, err := o.mailboxRecord(ctx, person)
	if noMailbox(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, d := dearpost.SplitAddress(rec.Address); alert.Event == dearpost.DomainEventPassed && d == alert.Domain {
		return nil, nil // the owner's own address is closed with the domain
	}
	var devices [][]byte
	for _, d := range rec.ActiveDevices(now) {
		devices = append(devices, d.DeviceID)
	}
	if len(devices) == 0 {
		return nil, nil
	}
	alert.ID, alert.At = make([]byte, 16), uint64(now.Unix())
	if _, err := rand.Read(alert.ID); err != nil {
		return nil, err
	}
	return []store.Alert{{
		Item: store.Item{ID: alert.ID, Address: rec.Address, Expires: now.Add(dearpost.EnvelopeTTL).Unix(), Data: dearpost.MustMarshal(alert),
			// Only a claim of somebody else's is a warning that must
			// reach an app that is closed (section 11.5): it is what the
			// owner has days to stop.
			Warns: alert.Event == dearpost.DomainEventTakeover},
		Devices: devices,
	}}, nil
}

// countingProven reports whether the counting resolver is shown to
// validate DNSSEC and keep nothing in its cache. It waits for a probe no
// longer than domainProbeWait, and only while there is no good verdict.
func (o *Office) countingProven(ctx context.Context) bool {
	if o.cfg.DNS == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, domainProbeWait)
	defer cancel()
	return o.cfg.DNS.Counts(ctx)
}

// domainStats counts the checks put off because the office could not show
// their answers fresh.
type domainStats struct {
	unproven    atomic.Int64
	cached      atomic.Int64
	unfresh     atomic.Int64
	walkFailed  atomic.Int64
	unreachable atomic.Int64
}

// DomainCheckStats are aggregate counters of hosted domain checks since
// the office started.
type DomainCheckStats struct {
	// Unproven: checks put off because the counting resolver was not
	// shown to validate DNSSEC and keep nothing in its cache.
	Unproven int64
	// Cached: checks put off because the counting resolver answered with
	// a TTL above 0, so it may have answered from its cache.
	Cached int64
	// Unfresh: checks put off because an answer was not shown fresh: it
	// differed from what the zone's name servers serve, or nothing in it
	// said how long it may be kept (a negative answer without an SOA
	// record, a CNAME chain too long to follow).
	Unfresh int64
	// WalkFailed: checks put off because the walk to the zone's name
	// servers failed: they did not answer over TCP in time, or the walk
	// went past its bounds. Many of them, across many zones, mean that the
	// office cannot reach name servers over TCP.
	WalkFailed int64
	// Unreachable: checks put off because the counting resolver did not
	// answer at all.
	Unreachable int64
}

// DomainCheckStats returns the aggregate hosted domain check counters.
func (o *Office) DomainCheckStats() DomainCheckStats {
	return DomainCheckStats{Unproven: o.domainStats.unproven.Load(), Cached: o.domainStats.cached.Load(),
		Unfresh: o.domainStats.unfresh.Load(), WalkFailed: o.domainStats.walkFailed.Load(), Unreachable: o.domainStats.unreachable.Load()}
}

// logPutOff logs the checks of a round that were put off because the
// office could not show their answers fresh. Unless it is a moment's
// mismatch with a zone that just changed, an operator must fix the
// counting resolver, or no hosted domain is suspended, comes back or
// passes on.
func (o *Office) logPutOff(before DomainCheckStats) {
	after := o.DomainCheckStats()
	if n := after.Unproven - before.Unproven; n > 0 {
		o.log.Error("hosted domain checks put off: the counting DNS resolver is not shown to validate DNSSEC and keep nothing in its cache", "checks", n)
	}
	if n := after.Cached - before.Cached; n > 0 {
		o.log.Error("hosted domain checks put off: the counting DNS resolver answered from its cache", "checks", n)
	}
	if n := after.Unreachable - before.Unreachable; n > 0 {
		o.log.Error("hosted domain checks put off: the counting DNS resolver does not answer", "checks", n)
	}
	if n := after.WalkFailed - before.WalkFailed; n > 0 {
		o.log.Error("hosted domain checks put off: the walk to the zones' name servers failed, as they did not answer over TCP in time; for many zones at once, the office cannot reach name servers over TCP port 53", "checks", n)
	}
	if n := after.Unfresh - before.Unfresh; n > 0 {
		o.log.Warn("hosted domain checks put off: answers not shown fresh, as they differ from what the zones' name servers serve now", "checks", n)
	}
}

// CheckDueDomains checks the claims whose next check is due,
// domainCheckWorkers at a time, until none is due or the round's time
// budget is used; what is left waits for the next round. The counting
// resolver is proven once for the round, before its checks. The checks
// that may count go first, by kind (store.DueRestore first): an owner's
// check that may bring a domain back before a run toward a takeover, the
// checks of such runs, the claims waiting to start one, then the checks of
// held domains, so a flood of held domains on zones that never answer
// does not keep a run from its slots. domainCountingSlots workers are kept
// for them: lookups that count for nothing, which anyone with an address
// can cause, never keep them from their time. Within each kind the checks are shared out between
// accounts (fairQueue), so the claims of one account cannot keep another
// account's check from its time; with many accounts the lookups that count
// for nothing take turns and may wait some rounds.
func (o *Office) CheckDueDomains(ctx context.Context) {
	proven := o.countingProven(ctx)
	defer o.logPutOff(o.DomainCheckStats())
	start := o.cfg.Now()
	if err := o.loadHosted(ctx); err != nil {
		o.log.Warn("served domains", "err", err)
	}
	ctx, cancel := context.WithTimeout(ctx, domainCheckRound+domainCheckTimeout)
	defer cancel()
	lim := o.checks
	sem := make(chan struct{}, lim.workers)
	lookups := make(chan struct{}, lim.workers-lim.counting)
	var wg sync.WaitGroup
	defer wg.Wait()
	seen := map[[2]string]bool{}
	waited := false
	for o.cfg.Now().Sub(start) < domainCheckRound && ctx.Err() == nil {
		due, err := o.store.DueDomains(ctx, start, lim.batch, domainDuePerAccount)
		if err != nil {
			if ctx.Err() == nil {
				o.log.Warn("due domains", "err", err)
			}
			return
		}
		var todo []store.DueDomain
		for _, d := range due {
			// A claim being checked, or whose check could not be saved,
			// is still due; it is not checked again in this round.
			if k := [2]string{d.Domain, d.Owner}; !seen[k] {
				seen[k] = true
				todo = append(todo, d)
			}
		}
		if len(todo) == 0 {
			// The claims being checked may hide others of their accounts
			// (domainDuePerAccount): look again once they are done.
			if waited {
				return
			}
			wg.Wait()
			waited = true
			continue
		}
		waited = false
		for _, d := range o.fair.order(todo, o.cfg.Now()) {
			if o.cfg.Now().Sub(start) >= domainCheckRound {
				return
			}
			if !d.Counting {
				select {
				case lookups <- struct{}{}:
				case <-ctx.Done():
					return
				}
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				if !d.Counting {
					<-lookups
				}
				return
			}
			o.fair.started(d.Account, o.cfg.Now())
			wg.Add(1)
			go func() {
				defer func() {
					<-sem
					if !d.Counting {
						<-lookups
					}
					wg.Done()
				}()
				if _, err := o.checkAndSave(ctx, d.HostedDomain, true, proven); err != nil && ctx.Err() == nil {
					o.log.Warn("domain check", "err", err)
				}
			}()
		}
	}
}

// fairQueue orders due checks by kind (store.DueRestore first): the
// owner's check that may bring a domain back before a takeover, the checks
// of a run toward a takeover, the claims waiting to start one, the other
// checks that may count, then the lookups that count for nothing. Within
// each kind every account has its turn: the accounts whose last check
// started longest ago go first, and they take turns, one claim each. It remembers when each account's last check started for a day,
// which is longer than any claim waits between checks.
type fairQueue struct {
	mu   sync.Mutex
	seq  uint64
	last map[string]fairTurn
}

type fairTurn struct {
	seq uint64
	at  time.Time
}

// order returns due checks, oldest first, in the order to start them.
func (q *fairQueue) order(due []store.DueDomain, now time.Time) []store.DueDomain {
	q.mu.Lock()
	defer q.mu.Unlock()
	for k, t := range q.last {
		if now.Sub(t.at) > domainRecheckActive {
			delete(q.last, k)
		}
	}
	var kinds [store.DueLookup + 1][]store.DueDomain
	for _, d := range due {
		k := min(max(d.Kind, 0), store.DueLookup)
		kinds[k] = append(kinds[k], d)
	}
	out := make([]store.DueDomain, 0, len(due))
	for _, k := range kinds {
		out = append(out, q.turns(k)...)
	}
	return out
}

// turns orders due checks so that accounts take turns, one claim each,
// those whose last check started longest ago first. q.mu is held.
func (q *fairQueue) turns(due []store.DueDomain) []store.DueDomain {
	groups := map[string][]store.DueDomain{}
	var keys []string
	for _, d := range due {
		if _, ok := groups[d.Account]; !ok {
			keys = append(keys, d.Account)
		}
		groups[d.Account] = append(groups[d.Account], d)
	}
	sort.SliceStable(keys, func(i, j int) bool { return q.last[keys[i]].seq < q.last[keys[j]].seq })
	out := make([]store.DueDomain, 0, len(due))
	for i := 0; len(out) < len(due); i++ {
		for _, k := range keys {
			if i < len(groups[k]) {
				out = append(out, groups[k][i])
			}
		}
	}
	return out
}

// started notes that a check of an account's claims started.
func (q *fairQueue) started(account string, now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.last == nil {
		q.last = map[string]fairTurn{}
	}
	q.seq++
	q.last[account] = fairTurn{q.seq, now}
}
