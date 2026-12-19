// Package office implements a DearPost post office: addresses, keys and
// prekeys, a bounded envelope cache that every envelope passes through,
// returns, and federation with other post offices over HTTPS.
package office

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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

// Registration modes (PROTOCOL.md, section 9.1), named as the descriptor
// states them (section 5.1).
const (
	RegistrationClosed   = dearpost.RegistrationClosed   // no new addresses
	RegistrationOpen     = dearpost.RegistrationOpen     // anyone may register; for tests and private offices
	RegistrationAttested = dearpost.RegistrationAttested // the office's app on a real device, signed in with Apple or Google
)

// MaxKTNewPerEpoch is the most new addresses one epoch of the log admits:
// half of an epoch, so that changes of existing addresses always find room.
const MaxKTNewPerEpoch = dearpost.MaxKTChanges / 2

// Config configures a post office.
type Config struct {
	Domains      []string // served domains; the first is the primary one
	APIBase      string   // public base URL of this office's API
	DataDir      string
	CacheBytes   int64  // size of the envelope cache area, reserved on disk at start
	CachePath    string // file of the cache area; default DataDir/cache.area
	Registration string
	ReservedFile string
	// ProjectNames are names of the operator's service, such as the name
	// in its domain: nobody registers them, names that contain them or
	// names made to look like them on the office's own domains.
	ProjectNames []string
	// PushGateways are the push gateways (PROTOCOL.md, section 11) this
	// office signals through, by origin URL. Devices register only with
	// these. Empty: no push signals.
	PushGateways []string
	Peers        map[string]string // domain -> base URL overrides for discovery
	HTTPClient   *http.Client
	Logger       *slog.Logger
	Now          func() time.Time

	// Attested registration (section 9.1). SignIn is required; at least one
	// of AppAttest and Play is.
	SignIn                 IDTokenVerifier
	AppAttest              AppAttestVerifier
	Play                   PlayVerifier
	DeviceCheck            DeviceBitsService // optional, for DeviceLimit on iOS
	MaxAddressesPerAccount int               // addresses ever issued per account; default 3
	DeviceLimit            int               // registrations per device within DeviceWindow, 1 to 3; 0 = no limit
	DeviceWindow           time.Duration     // default 365 days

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

	// Fair shares of the cache (PROTOCOL.md, section 13.4), as fractions
	// of the cache: the most one sender address may send in any 7 days
	// (default 1/20), and one registrable domain of other post offices
	// (default 1/4), counting each letter for its 7 days whether it was
	// picked up or not; and the most all other post offices together may
	// hold at once (default 3/4), so local senders always keep room.
	SenderShare float64
	DomainShare float64
	RemoteShare float64
	// MemoryBytes bounds the memory held for request and answer bodies at
	// once. Default 256 MiB, at least 48 MiB. See memoryPlan.
	MemoryBytes int64
	// NetworkRequests bounds the requests in flight from one network (an
	// IPv4 address or IPv6 /64; four times that for a /24 or /48), streams
	// apart. Default 256: generous for carrier-grade NAT.
	NetworkRequests int

	// Key transparency (PROTOCOL.md, section 16).
	KTWitnesses  []string // witness domains asked to cosign this office's heads
	KTWitnessFor []string // logs this office audits and cosigns as a witness
	// KTNewGeneration, if not 0, starts that generation of the log when it
	// is the next one; it does nothing once the log is in it.
	KTNewGeneration uint64
	// KTNewPerEpoch is the most new addresses one epoch of the log admits,
	// at most MaxKTNewPerEpoch; 0 means that.
	KTNewPerEpoch int

	// TrustedProxies are the reverse proxies in front of the office
	// (-trusted-proxy). Only on their connections is X-Forwarded-For
	// believed: every limit per client address or network counts the
	// address the proxy appended there. Without them, behind a proxy all
	// clients would share the proxy's limits.
	TrustedProxies []netip.Prefix

	// ServiceAddress is the DearPost address of the operator that answers
	// for abuse@, privacy@ and the other service addresses of Domains
	// (PROTOCOL.md, section 5.4); "" if none does. It may be at another
	// post office, and need not exist yet.
	ServiceAddress string

	SweepEvery  time.Duration // housekeeping (history, limiters) and retries of returns
	ExpireEvery time.Duration // expiry of cached items, in bounded batches

	// OldMail configures old email (PROTOCOL.md, section 12).
	OldMail OldMailConfig

	noFullFsync bool          // tests on macOS: see store.Options.NoFullFsync
	chunkDelay  time.Duration // tests: see store.Options.ChunkDelay
	// answerStep replaces defaultAnswerStep; below zero, envelopes are
	// answered as soon as they are stored (tests that send many).
	answerStep time.Duration
}

// Defaults.
const (
	DefaultCacheBytes      = 5 << 30
	DefaultSenderShare     = 1.0 / 20
	DefaultDomainShare     = 1.0 / 4
	DefaultRemoteShare     = 3.0 / 4
	DefaultMemoryBytes     = 256 << 20
	DefaultNetworkRequests = 256
)

// SoftMemoryLimit is the Go runtime memory limit for an office with the
// given body budget: the budget, half again for garbage not yet collected,
// and room for the rest of the process. The garbage collector works harder
// as the heap nears it, so memory stays bounded under any load.
func SoftMemoryLimit(memoryBytes int64) int64 {
	return memoryBytes + memoryBytes/2 + 128<<20
}

// withDefaults fills unset fields.
func (c Config) withDefaults() Config {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if c.CacheBytes == 0 {
		c.CacheBytes = DefaultCacheBytes
	}
	if c.CachePath == "" && c.DataDir != "" {
		c.CachePath = filepath.Join(c.DataDir, "cache.area")
	}
	if c.SenderShare == 0 {
		c.SenderShare = DefaultSenderShare
	}
	if c.DomainShare == 0 {
		c.DomainShare = DefaultDomainShare
	}
	if c.RemoteShare == 0 {
		c.RemoteShare = DefaultRemoteShare
	}
	if c.NetworkRequests <= 0 {
		c.NetworkRequests = DefaultNetworkRequests
	}
	if c.MemoryBytes == 0 {
		c.MemoryBytes = DefaultMemoryBytes
	}
	if c.SweepEvery <= 0 {
		c.SweepEvery = time.Minute
	}
	if c.ExpireEvery <= 0 {
		c.ExpireEvery = time.Second
	}
	if c.Registration == "" {
		c.Registration = RegistrationClosed
	}
	if a, err := dearpost.NormalizeAddress(c.ServiceAddress); err == nil {
		c.ServiceAddress = a
	}
	return c
}

// Validate checks the configuration and explains what is wrong.
func (c Config) Validate() error {
	c = c.withDefaults()
	var errs []error
	if len(c.Domains) == 0 {
		errs = append(errs, errors.New("no domains: name at least one domain this post office serves"))
	}
	for _, d := range c.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if _, err := dearpost.NormalizeAddress("xxx@" + d); err != nil || d == "" {
			errs = append(errs, fmt.Errorf("domain %q is not a valid domain name", d))
		}
	}
	if u, err := url.Parse(c.APIBase); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		errs = append(errs, fmt.Errorf("API base URL %q must be an absolute http(s) URL without a path, e.g. https://post.example.org", c.APIBase))
	}
	if c.DataDir == "" {
		errs = append(errs, errors.New("no data directory"))
	}
	if c.CacheBytes < store.MinAreaBytes {
		errs = append(errs, fmt.Errorf("cache size %d bytes is below the minimum of %d bytes (64 MiB)", c.CacheBytes, store.MinAreaBytes))
	}
	if !(c.SenderShare > 0 && c.SenderShare <= 1) {
		errs = append(errs, fmt.Errorf("sender share %v must be a fraction in (0, 1]", c.SenderShare))
	}
	if !(c.DomainShare > 0 && c.DomainShare <= 1) {
		errs = append(errs, fmt.Errorf("domain share %v must be a fraction in (0, 1]", c.DomainShare))
	}
	if !(c.RemoteShare > 0 && c.RemoteShare < 1) {
		errs = append(errs, fmt.Errorf("remote share %v must be a fraction in (0, 1): local senders keep the rest", c.RemoteShare))
	}
	if c.MemoryBytes < minMemoryBytes {
		errs = append(errs, fmt.Errorf("memory budget %d bytes is below the minimum of %d bytes (48 MiB)", c.MemoryBytes, int64(minMemoryBytes)))
	}
	switch c.Registration {
	case RegistrationClosed, RegistrationOpen, RegistrationAttested:
	default:
		errs = append(errs, fmt.Errorf("registration %q must be %q, %q or %q", c.Registration, RegistrationClosed, RegistrationOpen, RegistrationAttested))
	}
	if c.ServiceAddress != "" {
		if _, err := dearpost.NormalizeAddress(c.ServiceAddress); err != nil {
			errs = append(errs, fmt.Errorf("service address %q is not a DearPost address", c.ServiceAddress))
		} else if dearpost.IsServiceName(c.ServiceAddress) {
			errs = append(errs, fmt.Errorf("service address %s is a service name itself: name the address of a person who answers", c.ServiceAddress))
		}
	}
	for d, u := range c.Peers {
		if p, err := url.Parse(u); err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
			errs = append(errs, fmt.Errorf("peer %s: %q is not an absolute http(s) URL", d, u))
		}
	}
	return errors.Join(errs...)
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
	fed      *fedClient // calls for senders: lookups, claims, deliveries
	retFed   *fedClient // calls of the return workers, apart from senders'
	ktFed    *fedClient // calls of key transparency, apart from both
	twins    twins      // identical envelopes in flight wait for each other
	hub      *hub
	nonces   *nonceCache
	log      *slog.Logger
	push     *pushState
	sec      *officeSecrets // keys of report tags, standing and acceptances
	ab       *abuse
	om       *oldMail

	acceptKeys *acceptanceKeys

	otherOffices *officeNames // for the limits people here are held to there

	replaceLimit   *limiter // prekey stock replaces per device
	sendLimit      *limiter
	lookupLimit    *limiter
	fedLimit       *limiter
	domainLimit    *limiter
	registerLimit  *netLimiter
	challengeLimit *netLimiter
	rebindLimit    *netLimiter
	registering    inFlight                          // registrations in progress per network
	jitter         func(time.Duration) time.Duration // random times of takeover checks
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
	metrics        *metrics

	// Memory for bodies: senders, pickups and the return workers have
	// budgets of their own, so nothing a sender is told depends on a
	// pickup or a return going out (intake.go).
	sendMem *budget
	pickMem *budget
	retMem  *budget

	// Bodies of requests not yet authenticated have a pool of their own,
	// so they can never hold memory that signed requests need, and a cap
	// per network within it (intake.go).
	unauthMem *budget
	inNetwork inflight // unauthenticated body bytes per network
	upCount   inflight // uploads in flight per sender, domain and network
	upBytes   inflight // bytes reserved by uploads in flight per network
	pickups   inflight // inbox pages and item downloads per device
	requests  inflight // requests in flight per network

	returnsDue chan struct{} // returns were queued

	// partLimit counts upload parts per device (PUT /v0/uploads).
	partLimit *limiter

	// Requests signed by an identity key (ownlookup.go): those that fail
	// per network, lookups that pass per address. decoyIdentity is what a
	// request about an address without a record is checked against.
	identityFailures *netLimiter
	ownLookups       *limiter
	decoyIdentity    dearpost.HybridPublicKey

	// spread is the random part added to a Retry-After of a full cache
	// (writeFull); tests set it to nothing to compare answers exactly.
	spread func(wait time.Duration) time.Duration

	// steps is the step on which requests that may take the database
	// writer are answered (step.go).
	steps answerSteps
	// acks writes devices' acknowledgements in batches (acks.go).
	acks *ackWriter

	draining atomic.Bool

	kt *ktEngine
}

// New opens the office state in cfg.DataDir, creating the domain key on
// first start, and reserves the envelope cache on disk.
func New(cfg Config) (*Office, error) {
	cfg = cfg.withDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("office: invalid configuration: %w", err)
	}
	for i, d := range cfg.Domains {
		cfg.Domains[i] = strings.ToLower(strings.TrimSpace(d))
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
	if cfg.KTWitnesses, err = ktDomainList(cfg.KTWitnesses, cfg.Domains); err != nil {
		return nil, fmt.Errorf("office: witnesses: %w", err)
	}
	switch {
	case cfg.KTNewPerEpoch == 0:
		cfg.KTNewPerEpoch = ktNewPerEpoch
	case cfg.KTNewPerEpoch < 0 || cfg.KTNewPerEpoch > ktNewPerEpoch:
		return nil, fmt.Errorf("office: new addresses per epoch must be between 1 and %d", ktNewPerEpoch)
	}
	if len(cfg.KTWitnesses) > ktMaxWitnesses {
		return nil, fmt.Errorf("office: at most %d witnesses", ktMaxWitnesses)
	}
	if cfg.KTWitnessFor, err = ktDomainList(cfg.KTWitnessFor, cfg.Domains); err != nil {
		return nil, fmt.Errorf("office: witnessed logs: %w", err)
	}
	if err := prepareDataDir(cfg.DataDir, cfg.Logger); err != nil {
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
	names, err := NewNames(cfg.ReservedFile, cfg.ProjectNames...)
	if err != nil {
		return nil, err
	}
	if cfg.Registration == RegistrationOpen && len(names.people) > 0 {
		// Open registration has no account to limit refused names by, so
		// anyone could learn the people listed by trying their names.
		return nil, errors.New("office: the reserved file lists people (person: lines), which open registration would let anyone learn by trying names; list them only with -registration attested or closed")
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "postoffice.db"), store.Options{
		AreaPath:    cfg.CachePath,
		AreaBytes:   cfg.CacheBytes,
		Now:         cfg.Now,
		NoFullFsync: cfg.noFullFsync,
		ChunkDelay:  cfg.chunkDelay,
	})
	if err != nil {
		return nil, err
	}
	osec, err := loadOfficeSecrets(filepath.Join(cfg.DataDir, "office.secret"))
	if err != nil {
		st.Close()
		return nil, err
	}
	om, err := newOldMail(cfg.OldMail, cfg.Domains, cfg.CacheBytes)
	if err != nil {
		st.Close()
		return nil, err
	}
	decoy, err := dearpost.NewSigningKey()
	if err != nil {
		st.Close()
		return nil, err
	}
	res := &Resolver{Client: cfg.HTTPClient, Overrides: cfg.Peers, CacheFor: time.Hour, Now: cfg.Now}
	o := &Office{
		cfg:          cfg,
		store:        st,
		key:          key,
		secrets:      sec,
		names:        names,
		hosted:       &hostedSet{m: map[string]bool{}},
		resolver:     res,
		fed:          &fedClient{resolver: res, client: noTimeout(cfg.HTTPClient), key: key, now: cfg.Now, gate: newOutGate(outGlobal, outPerDomain)},
		hub:          newHub(),
		nonces:       newNonceCache(),
		log:          cfg.Logger,
		push:         push,
		sec:          osec,
		ab:           newAbuse(),
		acceptKeys:   newAcceptanceKeys(),
		om:           om,
		otherOffices: newOfficeNames(),
		// Limits are far above what a person does; they stop scripts.
		sendLimit:   newLimiter(sendPerHour, sendBurst),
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
		registerWrite:  registerWriteTimeout,
		checks:         domainCheckLimits{domainCheckWorkers, domainCountingSlots, domainCheckBatch},
		metrics:        &metrics{},

		returnsDue: make(chan struct{}, 1),
		spread:     spreadWait,
		acks:       newAckWriter(st),
		// A 32 MiB letter at 64 KiB a part is 512 parts; a bad link may
		// need each several times.
		partLimit: newLimiter(6000, 600),

		// A person coming back with the recovery code looks the address
		// up a few times; failures count per network, successes per
		// address, so nobody can lock the owner out (ownlookup.go).
		identityFailures: newNarrowLimiter(identityFailuresPerHour, identityFailuresBurst, identityNetworks),
		ownLookups:       newLimiter(ownLookupsPerHour, ownLookupsBurst),
		decoyIdentity:    decoy.Public(),
	}
	step := defaultAnswerStep
	switch {
	case cfg.answerStep < 0:
		step = 0
	case cfg.answerStep > 0:
		step = cfg.answerStep
	}
	if err := o.initSteps(context.Background(), step); err != nil {
		o.acks.close()
		st.Close()
		return nil, err
	}
	o.sendMem, o.pickMem, o.retMem, o.unauthMem = newMemory(cfg.MemoryBytes)
	o.fed.mem = o.sendMem
	o.retFed = &fedClient{resolver: res, client: o.fed.client, key: key, now: cfg.Now, gate: newOutGate(returnWorkers, 2), mem: o.retMem}
	o.ktFed = &fedClient{resolver: res, client: o.fed.client, key: key, now: cfg.Now, gate: newOutGate(ktOutGlobal, ktOutPerDomain), mem: newBudget(ktOutMemory)}
	ctx, stop := context.WithCancel(context.Background())
	o.stop = stop
	if err := o.loadHosted(ctx); err != nil {
		stop()
		o.acks.close()
		st.Close()
		return nil, err
	}
	if err := o.startSkeletonBackfill(ctx); err != nil {
		stop()
		o.acks.close()
		st.Close()
		return nil, err
	}
	if o.kt, err = newKTEngine(o); err != nil {
		stop()
		o.background.Wait()
		o.acks.close()
		st.Close()
		return nil, err
	}
	// A device replaces its stock weekly, and after a restore or a lost
	// answer: 12 at once, then one an hour.
	o.replaceLimit = newLimiter(1, 12)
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

// noTimeout copies an HTTP client without its overall timeout: a call to
// another post office carries its own deadline, as long as its body needs.
func noTimeout(c *http.Client) *http.Client {
	cc := *c
	cc.Timeout = 0
	return &cc
}

// Close releases the office state. Call Shutdown first to end streams.
func (o *Office) Close() error {
	o.stop()
	o.background.Wait()
	o.kt.witness.wait()
	o.acks.close()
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
	if err := writeFileAtomic(path, k.Seed(), 0o600); err != nil {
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
		V:            dearpost.Version,
		Domain:       domain,
		API:          o.cfg.APIBase,
		KT:           true,
		KTLog:        o.kt.log,
		KTGeneration: o.kt.gen,
		KTStart:      uint64(o.kt.genStart),
		VRFKey:       o.kt.vrf.Public(),
		Registration: o.cfg.Registration, // apps ask for a sign-in only where it is needed
		ValidUntil:   uint64(o.cfg.Now().Add(30 * 24 * time.Hour).Unix()),
	}
	if o.isOwnDomain(domain) {
		d.ServiceAddress = o.cfg.ServiceAddress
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

// claimant is who claims prekeys of a local address (section 13.5).
type claimant struct {
	writer  string // the address that will write
	domain  string // the requesting post office; "" for a local writer
	history bool   // the claim carries a valid acceptance from the recipient
}

// claimLocalPrekeys hands out one prekey per active device of a local
// address: a one-time prekey within the limits of section 13.5, otherwise
// its last-resort prekey, so that nobody can empty a device's stock. A
// claimant with history may take one-time prekeys while there are any;
// others take them only within their own share and the device's hourly
// share for strangers, and never the last historyReserve.
func (o *Office) claimLocalPrekeys(ctx context.Context, address string, c claimant) (dearpost.PrekeyBundle, error) {
	rec, err := o.localRecord(ctx, address)
	if err != nil {
		return dearpost.PrekeyBundle{}, err
	}
	b := dearpost.PrekeyBundle{Record: rec}
	now := o.cfg.Now()
	var low [][]byte
	for _, d := range rec.ActiveDevices(now) {
		var raw []byte
		dev := string(d.DeviceID)
		switch {
		case c.history && o.allowOneTime(now, o.ab.historyClaims, keyedName(o.sec.memory, "history-claims", dev)):
			raw, err = o.store.ClaimPrekey(ctx, d.DeviceID, now)
		case !c.history && o.allowOneTime(now, o.ab.strangerClaims, keyedName(o.sec.memory, "stranger-claims", dev), o.shareOf(c, dev)...):
			raw, err = o.store.ClaimPrekeyKeeping(ctx, d.DeviceID, historyReserve, now)
		default:
			raw, err = o.store.LastResortPrekey(ctx, d.DeviceID, now)
		}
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

// shareKey is a limiter with the key of one claimant's share of a device.
type shareKey struct {
	l   *limiter
	key string
}

// shareOf is the share of a device's one-time prekeys a claimant without
// history draws from: its post office's, or its own for a local writer.
func (o *Office) shareOf(c claimant, device string) []shareKey {
	if c.domain != "" {
		return []shareKey{{o.ab.domainShares, keyedName(o.sec.memory, "domain-share", device, c.domain)}}
	}
	return []shareKey{{o.ab.writerShares, keyedName(o.sec.memory, "writer-share", device, o.personKey(c.writer))}}
}

// allowOneTime takes a token from the device limiter and from every share
// only if all of them have one, so a refused claim spends nothing.
func (o *Office) allowOneTime(now time.Time, l *limiter, key string, shares ...shareKey) bool {
	if _, blocked := l.blocked(key, now); blocked {
		return false
	}
	for _, s := range shares {
		if _, blocked := s.l.blocked(s.key, now); blocked {
			return false
		}
	}
	for _, s := range shares {
		s.l.allow(s.key, now)
	}
	ok, _ := l.allow(key, now)
	return ok
}

// lastResortBundle returns the record of a local address with the
// last-resort prekey of each active device, which old email is sealed to
// (section 12.5). It takes no one-time prekeys.
func (o *Office) lastResortBundle(ctx context.Context, rec dearpost.AddressRecord) (dearpost.PrekeyBundle, error) {
	b := dearpost.PrekeyBundle{Record: rec}
	now := o.cfg.Now()
	for _, d := range rec.ActiveDevices(now) {
		raw, err := o.store.LastResortPrekey(ctx, d.DeviceID, now)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return b, err
		}
		var p dearpost.Prekey
		if err := dearpost.Unmarshal(raw, &p); err != nil {
			return b, err
		}
		b.Prekeys = append(b.Prekeys, p)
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
	errAddressClosed = errors.New("address closed")
	errStaleRecord   = errors.New("envelope sealed to devices that are not active")
)
