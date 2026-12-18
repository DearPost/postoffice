// Package office implements a DearPost post office: addresses, keys and
// prekeys, a bounded envelope cache with direct pass, returns, and
// federation with other post offices over HTTPS.
package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Registration modes (PROTOCOL.md, section 9.1).
const (
	RegistrationClosed   = "closed"   // no new addresses
	RegistrationOpen     = "open"     // anyone may register; for tests and private offices
	RegistrationAttested = "attested" // the office's app on a real device, signed in with Apple or Google
)

// Config configures a post office.
type Config struct {
	Domains      []string // served domains; the first is the primary one
	APIBase      string   // public base URL of this office's API
	DataDir      string
	CacheBytes   int64
	Registration string
	ReservedFile string
	// PushGateways are the push gateways (PROTOCOL.md, section 11) this
	// office signals through, by origin URL. Devices register only with
	// these. Empty: no push signals.
	PushGateways []string
	Peers        map[string]string // domain -> base URL overrides for discovery
	HTTPClient   *http.Client
	Logger       *slog.Logger
	Now          func() time.Time

	DirectPassTimeout time.Duration
	SweepEvery        time.Duration

	// Attested registration (section 9.1). SignIn is required; at least one
	// of AppAttest and Play is.
	SignIn                 IDTokenVerifier
	AppAttest              AppAttestVerifier
	Play                   PlayVerifier
	DeviceCheck            DeviceBitsService // optional, for DeviceLimit on iOS
	MaxAddressesPerAccount int               // addresses ever issued per account; default 3
	DeviceLimit            int               // registrations per device within DeviceWindow, 1 to 3; 0 = no limit
	DeviceWindow           time.Duration     // default 365 days

	// Reverse proxies whose X-Forwarded-For is believed when limiting
	// unauthenticated requests per network.
	TrustedProxies []netip.Prefix

	// Domains hosted for their owners (section 5.3). DNS is the counting
	// resolver: only its answers suspend a domain, bring it back or pass
	// it to another owner, and only while it is shown to validate DNSSEC
	// and keep nothing in its cache; without one none of that happens.
	// LookupDNS takes the lookups a claimant can cause, which count for
	// nothing; default net.DefaultResolver.
	DNS                CountingDNS
	LookupDNS          DNS
	MaxHostedDomains   int // per owner; default 3
	MaxHostedAddresses int // per hosted domain; default 1000
}

// Office is a running post office.
type Office struct {
	cfg      Config
	store    *store.Store
	key      *dearpost.SigningKey
	secrets  *secrets
	names    *Names
	hosted   *hostedSet
	resolver *Resolver
	fed      *fedClient
	hub      *hub
	nonces   *nonceCache
	log      *slog.Logger
	push     *pushState

	sendLimit      *limiter
	lookupLimit    *limiter
	fedLimit       *limiter
	domainLimit    *limiter
	registerLimit  *netLimiter
	challengeLimit *netLimiter
	rebindLimit    *netLimiter
	registering    inFlight                          // registrations in progress per network
	jitter         func(time.Duration) time.Duration // random times of takeover checks
	bodyTimeout    time.Duration                     // for the body of a registration, plus its length at bodyRate
	bodyRate       int64                             // bytes per second
	registerWrite  time.Duration                     // the most a registration may take to be stored (lateAgeMargin)
	beforeStore    func(address string)              // tests: runs just before a registration is stored
	hostedSync     sync.Mutex

	stats          regStats
	domainStats    domainStats
	fair           fairQueue // shares the hosted domain checks out between accounts
	checks         domainCheckLimits
	skeletonsReady atomic.Bool // registration waits until old addresses have skeletons
	stop           context.CancelFunc
	background     sync.WaitGroup
}

// New opens the office state in cfg.DataDir, creating the domain key on
// first start.
func New(cfg Config) (*Office, error) {
	if len(cfg.Domains) == 0 {
		return nil, errors.New("office: no domains")
	}
	for i, d := range cfg.Domains {
		cfg.Domains[i] = strings.ToLower(strings.TrimSpace(d))
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.CacheBytes <= 0 {
		cfg.CacheBytes = 5 << 30
	}
	if cfg.DirectPassTimeout <= 0 {
		cfg.DirectPassTimeout = 5 * time.Second
	}
	if cfg.SweepEvery <= 0 {
		cfg.SweepEvery = time.Minute
	}
	if cfg.Registration == "" {
		cfg.Registration = RegistrationClosed
	}
	if err := checkRegistrationConfig(&cfg); err != nil {
		return nil, err
	}
	if cfg.LookupDNS == nil {
		cfg.LookupDNS = net.DefaultResolver
	}
	push, err := newPushState(cfg.PushGateways)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	key, err := loadOrCreateKey(filepath.Join(cfg.DataDir, "domain.key"))
	if err != nil {
		return nil, err
	}
	sec, err := loadOrCreateSecret(filepath.Join(cfg.DataDir, "registration.key"))
	if err != nil {
		return nil, err
	}
	names, err := NewNames(cfg.ReservedFile)
	if err != nil {
		return nil, err
	}
	if cfg.Registration == RegistrationOpen && len(names.people) > 0 {
		// Open registration has no account to limit refused names by, so
		// anyone could learn the people listed by trying their names.
		return nil, errors.New("office: the reserved file lists people (person: lines), which open registration would let anyone learn by trying names; list them only with -registration attested or closed")
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "postoffice.db"))
	if err != nil {
		return nil, err
	}
	res := &Resolver{Client: cfg.HTTPClient, Overrides: cfg.Peers, CacheFor: time.Hour, Now: cfg.Now}
	o := &Office{
		cfg:      cfg,
		store:    st,
		key:      key,
		secrets:  sec,
		names:    names,
		hosted:   &hostedSet{m: map[string]bool{}},
		resolver: res,
		fed:      &fedClient{resolver: res, key: key, now: cfg.Now},
		hub:      newHub(),
		nonces:   newNonceCache(),
		log:      cfg.Logger,
		push:     push,
		// Limits are far above what a person does; they stop scripts.
		sendLimit:   newLimiter(200, 100),
		lookupLimit: newLimiter(300, 100),
		fedLimit:    newLimiter(20000, 2000),
		domainLimit: newLimiter(30, 10),
		// Per network: many people share one IPv4 address behind carrier
		// NAT, so the narrow limit leaves room for them. Rebinds have a
		// budget of their own, so a flood of registrations from the same
		// /24 or /48 does not lock an owner out of their address.
		// Challenges cost nothing to issue and count only the narrow
		// network; the requests that use them are limited.
		registerLimit:  newNetLimiter(30, 10, 120, 30, 100_000),
		challengeLimit: newNarrowLimiter(120, 30, 100_000),
		rebindLimit:    newRebindLimit(),
		registering:    inFlight{n: map[string]int{}},
		jitter:         randomWithin,
		bodyTimeout:    30 * time.Second,
		bodyRate:       4 << 10,
		registerWrite:  registerWriteTimeout,
		checks:         domainCheckLimits{domainCheckWorkers, domainCountingSlots, domainCheckBatch},
	}
	ctx, stop := context.WithCancel(context.Background())
	o.stop = stop
	if err := o.loadHosted(ctx); err != nil {
		stop()
		st.Close()
		return nil, err
	}
	if err := o.startSkeletonBackfill(ctx); err != nil {
		stop()
		st.Close()
		return nil, err
	}
	return o, nil
}

// checkRegistrationConfig fills defaults and refuses configurations that
// would accept registrations without the checks their mode promises.
func checkRegistrationConfig(cfg *Config) error {
	if cfg.MaxAddressesPerAccount <= 0 {
		cfg.MaxAddressesPerAccount = 3
	}
	if cfg.DeviceWindow <= 0 {
		cfg.DeviceWindow = 365 * 24 * time.Hour
	}
	if cfg.MaxHostedDomains <= 0 {
		cfg.MaxHostedDomains = 3
	}
	if cfg.MaxHostedAddresses <= 0 {
		cfg.MaxHostedAddresses = 1000
	}
	if cfg.DeviceLimit < 0 || cfg.DeviceLimit > 3 {
		return errors.New("office: the device limit is between 0 (none) and 3, which two DeviceCheck bits can count")
	}
	switch cfg.Registration {
	case RegistrationClosed, RegistrationOpen:
	case RegistrationAttested:
		if cfg.SignIn == nil {
			return errors.New("office: attested registration needs Sign in with Apple or Google")
		}
		if cfg.AppAttest == nil && cfg.Play == nil {
			return errors.New("office: attested registration needs App Attest or Play Integrity")
		}
		if cfg.DeviceLimit > 0 && cfg.AppAttest != nil && cfg.DeviceCheck == nil {
			return errors.New("office: a device limit for iPhone and Mac needs DeviceCheck")
		}
	default:
		return fmt.Errorf("office: unknown registration mode %q", cfg.Registration)
	}
	return nil
}

// Skeletons of addresses issued before skeletons were kept are stored in
// the background, in bounded batches, so a large office starts at once.
// Until they are all stored, registration answers "retry in a minute":
// a name could otherwise slip past an older look-alike.
const (
	skeletonsDoneKey   = "skeletons_backfilled"
	skeletonBatch      = 1000
	skeletonBatchPause = 10 * time.Millisecond
)

func (o *Office) startSkeletonBackfill(ctx context.Context) error {
	if _, err := o.store.Meta(ctx, skeletonsDoneKey); err == nil {
		o.skeletonsReady.Store(true)
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	// A small office is done with the first batch, before New returns.
	after, done, err := o.backfillBatch(ctx, "")
	if err != nil {
		return err
	}
	if done {
		o.skeletonsReady.Store(true)
		return nil
	}
	o.background.Add(1)
	go func() {
		defer o.background.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(skeletonBatchPause):
			}
			next, done, err := o.backfillBatch(ctx, after)
			switch {
			case err != nil && ctx.Err() != nil:
				return
			case err != nil:
				o.log.Error("skeleton backfill", "err", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Minute):
				}
			case done:
				o.skeletonsReady.Store(true)
				return
			default:
				after = next
			}
		}
	}()
	return nil
}

// backfillBatch stores the skeletons of the next batch of addresses after
// the given one, in one transaction, and marks the backfill done after the
// last batch. Stopping between batches is safe: the next start begins
// again from the first address, and storing a skeleton twice is harmless.
func (o *Office) backfillBatch(ctx context.Context, after string) (next string, done bool, err error) {
	page, err := o.store.AddressesAfter(ctx, after, skeletonBatch)
	if err != nil {
		return after, false, err
	}
	hashes := make([][]byte, 0, len(page))
	for _, a := range page {
		hashes = append(hashes, dearpost.SkeletonHash(a))
	}
	key := ""
	if len(page) < skeletonBatch {
		key = skeletonsDoneKey
	}
	if err := o.store.AddSkeletons(ctx, hashes, key); err != nil {
		return after, false, err
	}
	if key != "" {
		return "", true, nil
	}
	return page[len(page)-1], false, nil
}

// Close releases the office state.
func (o *Office) Close() error {
	o.stop()
	o.background.Wait()
	return o.store.Close()
}

// DomainKey returns the public domain key.
func (o *Office) DomainKey() dearpost.HybridPublicKey { return o.key.Public() }

func loadOrCreateKey(path string) (*dearpost.SigningKey, error) {
	seed, err := os.ReadFile(path)
	if err == nil {
		return dearpost.SigningKeyFromSeed(seed)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := dearpost.NewSigningKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, k.Seed(), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// isOwnDomain reports whether the domain is one of the office's own.
func (o *Office) isOwnDomain(domain string) bool { return slices.Contains(o.cfg.Domains, domain) }

// isHosted reports whether the domain is hosted here for its owner and
// currently served.
func (o *Office) isHosted(domain string) bool { return o.hosted.has(domain) }

// isLocal reports whether addresses on the domain live at this office.
func (o *Office) isLocal(domain string) bool { return o.isOwnDomain(domain) || o.isHosted(domain) }

// Descriptor returns the signed descriptor for one of the served domains.
func (o *Office) Descriptor(domain string) (dearpost.OfficeDescriptor, error) {
	if !o.isLocal(domain) {
		return dearpost.OfficeDescriptor{}, fmt.Errorf("office: %s is not served here", domain)
	}
	d := dearpost.OfficeDescriptor{
		V:          dearpost.Version,
		Domain:     domain,
		API:        o.cfg.APIBase,
		KT:         false,
		ValidUntil: uint64(o.cfg.Now().Add(30 * 24 * time.Hour).Unix()),
	}
	if len(o.push.gateways) > 0 {
		d.PushGateway = o.push.gateways[0] // informative; devices ask GET /v0/push/gateways
	}
	err := d.Sign(o.key)
	return d, err
}

// ----- Records -----

// localRecord returns the record of an address served here. An address
// closed when its hosted domain passed to another owner is not served
// (PROTOCOL.md, section 5.3): errAddressClosed.
func (o *Office) localRecord(ctx context.Context, address string) (dearpost.AddressRecord, error) {
	closed, err := o.addressClosed(ctx, address)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	if !closed.IsZero() {
		return dearpost.AddressRecord{}, errAddressClosed
	}
	return o.storedRecord(ctx, address)
}

// addressClosed returns when an address on a hosted domain was closed, or
// the zero time.
func (o *Office) addressClosed(ctx context.Context, address string) (time.Time, error) {
	if _, domain := dearpost.SplitAddress(address); o.isOwnDomain(domain) {
		return time.Time{}, nil
	}
	return o.store.AddressClosed(ctx, address)
}

// storedRecord returns the stored record of an address, served or not.
func (o *Office) storedRecord(ctx context.Context, address string) (dearpost.AddressRecord, error) {
	raw, _, err := o.store.Record(ctx, address)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	var r dearpost.AddressRecord
	err = dearpost.Unmarshal(raw, &r)
	return r, err
}

// writeClosed answers for a closed address: 410 address-closed, never "no
// such address", so senders do not fall back to ordinary email, with the
// move pointer its owner left, if any (PROTOCOL.md, sections 5.3 and 6.8).
func (o *Office) writeClosed(w http.ResponseWriter, ctx context.Context, address string) {
	e := dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressClosed, Message: "the address is closed"}
	raw, err := o.store.MovePointer(ctx, address, o.cfg.Now().Add(-dearpost.MovePointerKept))
	if err != nil {
		o.log.Warn("move pointer", "err", err)
	}
	var m dearpost.MovePointer
	if raw != nil && dearpost.Unmarshal(raw, &m) == nil {
		e.Move = &m
	}
	writeCBOR(w, http.StatusGone, e)
}

// claimLocalPrekeys hands out one prekey per active device of a local address.
func (o *Office) claimLocalPrekeys(ctx context.Context, address string) (dearpost.PrekeyBundle, error) {
	rec, err := o.localRecord(ctx, address)
	if err != nil {
		return dearpost.PrekeyBundle{}, err
	}
	b := dearpost.PrekeyBundle{Record: rec}
	now := o.cfg.Now()
	var low [][]byte
	for _, d := range rec.ActiveDevices(now) {
		raw, err := o.store.ClaimPrekey(ctx, d.DeviceID, now)
		if errors.Is(err, store.ErrNotFound) {
			continue // device has no prekey; the sender cannot reach it now
		}
		if err != nil {
			return dearpost.PrekeyBundle{}, err
		}
		var p dearpost.Prekey
		if err := dearpost.Unmarshal(raw, &p); err != nil {
			return dearpost.PrekeyBundle{}, err
		}
		b.Prekeys = append(b.Prekeys, p)
		if n, _ := o.store.OneTimeCount(ctx, d.DeviceID); n < lowPrekeys {
			low = append(low, d.DeviceID)
		}
	}
	if len(low) > 0 {
		// Connected devices check their stock now; the others are woken
		// by a push signal so they upload more (PROTOCOL.md, section 13.5).
		o.hub.wakeAddress(address)
		if err := o.store.QueueRefill(ctx, low); err != nil {
			o.log.Warn("queue prekey refill", "err", err)
		} else {
			o.pokePush()
		}
	}
	if len(b.Prekeys) == 0 {
		return b, store.ErrNotFound
	}
	return b, nil
}

// ----- Delivery -----

// Delivery outcomes.
var (
	errNoAddress     = errors.New("no such address")
	errNoDevices     = errors.New("no active device")
	errCacheFull     = errors.New("cache full")
	errAddressClosed = errors.New("address closed")
	errStaleRecord   = errors.New("envelope sealed to devices that are not active")
)

// deliverLocal takes an envelope for one of our addresses (PROTOCOL.md,
// section 8.2): direct pass to a connected device, otherwise the cache.
func (o *Office) deliverLocal(ctx context.Context, env dearpost.Envelope, from string) error {
	rec, err := o.localRecord(ctx, env.To)
	if errors.Is(err, store.ErrNotFound) {
		return errNoAddress
	}
	if err != nil {
		return err
	}
	blocked, err := o.store.IsBlocked(ctx, env.To, dearpost.AddressHash(from))
	if err != nil {
		return err
	}
	if blocked {
		return nil // discarded silently, no return
	}
	item := dearpost.InboxItem{Kind: dearpost.ItemEnvelope, Envelope: &env}
	var active [][]byte
	for _, d := range rec.ActiveDevices(o.cfg.Now()) {
		active = append(active, d.DeviceID)
	}
	// With no active device there is nothing to seal for yet: the sender
	// waits, as for missing prekeys. An envelope none of the active
	// devices can open (sealed from an old record, for example to the
	// devices a rebind retired) is refused, so the sender fetches the
	// record and seals again at once.
	if len(active) == 0 {
		return errNoDevices
	}
	if !sealedForAny(env, active) {
		return errStaleRecord
	}
	if o.hub.passDirect(env.To, active, item, o.cfg.DirectPassTimeout) {
		return nil
	}
	return o.storeItem(ctx, rec, item, from)
}

func (o *Office) storeItem(ctx context.Context, rec dearpost.AddressRecord, item dearpost.InboxItem, from string) error {
	now := o.cfg.Now()
	var devices [][]byte
	for _, d := range rec.ActiveDevices(now) {
		devices = append(devices, d.DeviceID)
	}
	if len(devices) == 0 {
		return errNoDevices
	}
	var data []byte
	var err error
	if item.Envelope != nil {
		data, err = dearpost.Marshal(item.Envelope)
	} else {
		data, err = dearpost.Marshal(item.Return)
	}
	if err != nil {
		return err
	}
	_, fromDomain := dearpost.SplitAddress(from)
	q := store.Quota{Total: o.cfg.CacheBytes - o.alertReserve(), SenderShare: o.cfg.CacheBytes / 20}
	if !o.isLocal(fromDomain) {
		q.DomainShare = o.cfg.CacheBytes / 4
		q.SenderDomain = fromDomain
	}
	if item.Kind == dearpost.ItemReturn {
		q = store.Quota{Total: o.cfg.CacheBytes - o.alertReserve()/2} // tiny, never refused for fairness
	}
	err = o.store.PutItem(ctx, store.Item{
		Kind:    item.Kind,
		ID:      item.ID(),
		Address: rec.Address,
		Sender:  from,
		Size:    int64(len(data)),
		Expires: now.Add(dearpost.EnvelopeTTL).Unix(),
		Data:    data,
	}, devices, q)
	if errors.Is(err, store.ErrCacheFull) {
		return errCacheFull
	}
	if err != nil {
		return err
	}
	// Connected devices fetch the item now. For devices with a push handle
	// the store queued a wake-up in the same transaction; the push sender
	// sends it, or lets the stream deliver it (push.go).
	o.hub.wakeAddress(rec.Address)
	o.pokePush()
	return nil
}

// alertReserve is the part of the cache envelopes never use: returns may
// use half of it, and rebind and domain alerts all of it, so the alert
// that lets an owner stop a stolen address or domain never waits for
// room. Alerts are a few hundred bytes, and rare.
func (o *Office) alertReserve() int64 {
	return min(max(o.cfg.CacheBytes/1000, 1<<20), o.cfg.CacheBytes/10)
}

// sealedForAny reports whether the envelope has a key for one of the
// devices.
func sealedForAny(env dearpost.Envelope, devices [][]byte) bool {
	for _, k := range env.Keys {
		for _, d := range devices {
			if bytes.Equal(k.DeviceID, d) {
				return true
			}
		}
	}
	return false
}

// deliverReturn gives a return notice to the devices of a local sender.
func (o *Office) deliverReturn(ctx context.Context, sender string, rn dearpost.ReturnNotice) error {
	rec, err := o.localRecord(ctx, sender)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, errAddressClosed) {
		return nil // sender address is gone or closed; nothing to do
	}
	if err != nil {
		return err
	}
	return o.storeItem(ctx, rec, dearpost.InboxItem{Kind: dearpost.ItemReturn, Return: &rn}, "")
}

// Sweep deletes expired items and sends returns for envelopes nobody
// picked up. It runs periodically; tests call it directly.
func (o *Office) Sweep(ctx context.Context) {
	o.finishRebinds(ctx)
	now := o.cfg.Now()
	unpicked, err := o.store.Expired(ctx, now)
	if err != nil {
		o.log.Error("sweep", "err", err)
		return
	}
	for _, it := range unpicked {
		if it.Sender == "" {
			continue
		}
		rn := dearpost.ReturnNotice{EnvelopeID: it.ID, Reason: dearpost.ReturnExpired}
		if closed, err := o.addressClosed(ctx, it.Address); err != nil {
			o.log.Warn("return reason", "err", err)
		} else if !closed.IsZero() {
			rn.Reason = dearpost.ReturnClosed
		}
		_, domain := dearpost.SplitAddress(it.Sender)
		if o.isLocal(domain) {
			if err := o.deliverReturn(ctx, it.Sender, rn); err != nil {
				o.log.Warn("local return", "err", err)
			}
			continue
		}
		if err := o.store.QueueReturn(ctx, store.OutboundReturn{EnvelopeID: it.ID, Sender: it.Sender, Reason: rn.Reason}, now, 24*time.Hour); err != nil {
			o.log.Warn("queue return", "err", err)
		}
	}
	due, err := o.store.DueReturns(ctx, now)
	if err != nil {
		o.log.Warn("due returns", "err", err)
	}
	for _, r := range due {
		_, domain := dearpost.SplitAddress(r.Sender)
		body := dearpost.MustMarshal(dearpost.FederatedReturn{
			Return: dearpost.ReturnNotice{EnvelopeID: r.EnvelopeID, Reason: r.Reason},
			To:     r.Sender,
		})
		resp, _, err := o.fed.do(ctx, domain, http.MethodPost, "/v0/federation/returns", o.cfg.Domains[0], body)
		if err == nil && resp.StatusCode/100 == 2 {
			o.store.ReturnSent(ctx, r.EnvelopeID)
			continue
		}
		if errors.Is(err, ErrNoOffice) || (resp != nil && resp.StatusCode/100 == 4) {
			o.store.ReturnSent(ctx, r.EnvelopeID) // cannot be delivered; drop
			continue
		}
		o.store.ReturnFailed(ctx, r.EnvelopeID, r.Attempts, now)
	}
	if err := o.store.PruneHistory(ctx, now.Add(-30*24*time.Hour)); err != nil {
		o.log.Warn("prune history", "err", err)
	}
	if err := o.store.PruneRegistration(ctx, now, 2*365*24*time.Hour, 30*24*time.Hour, dearpost.MovePointerKept); err != nil {
		o.log.Warn("prune registration", "err", err)
	}
	o.nonces.cleanup(now)
	for _, l := range []*limiter{o.sendLimit, o.lookupLimit, o.fedLimit, o.domainLimit} {
		l.cleanup(now)
	}
	for _, l := range []*netLimiter{o.registerLimit, o.challengeLimit, o.rebindLimit} {
		l.cleanup(now)
	}
	o.logStats(now)
}

// Run sweeps, checks hosted domains and sends push signals until ctx is
// done. Domain checks wait on DNS, so they run apart from the sweep.
func (o *Office) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Add(2)
	go func() {
		defer wg.Done()
		o.pushLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				o.CheckDueDomains(ctx)
			}
		}
	}()
	t := time.NewTicker(o.cfg.SweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			o.Sweep(ctx)
		}
	}
}
