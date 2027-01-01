// Package office implements a DearPost post office: addresses, keys and
// prekeys, a bounded envelope cache that every envelope passes through,
// returns, and federation with other post offices over HTTPS.
package office

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/postoffice/internal/outgoing"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// Registration modes (PROTOCOL.md, section 9.1), named as the descriptor
// states them (section 5.1).
const (
	RegistrationClosed   = dearpost.RegistrationClosed   // new addresses only with the operator's grant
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

	// OtherAPIs are further base URLs the API answers at, such as those it
	// had before: devices sign their requests for the host they know
	// (signedhost.go).
	OtherAPIs []string
	// RequireSignedHost refuses requests that do not name the post office
	// they are made for, as the test versions of the apps made them.
	RequireSignedHost bool

	// Attested registration (section 9.1). SignIn is required; at least one
	// of AppAttest and Play is.
	SignIn                 IDTokenVerifier
	AppAttest              AppAttestVerifier
	Play                   PlayVerifier
	DeviceCheck            DeviceBitsService // optional, for DeviceLimit on iOS
	MaxAddressesPerAccount int               // addresses in use per account; default 3. The place of a deleted one comes back by steps (section 9.1)
	DeviceLimit            int               // registrations per device within DeviceWindow, 1 to 3; 0 = no limit
	DeviceWindow           time.Duration     // default 30 days, from the first of the month of the last one (attest.DeviceCountEnds)

	// MaxAddressChanges is how often a person may change the address here
	// at once (PROTOCOL.md, section 6.8), counted per registration account;
	// as many more come back by steps. 0 means the default of 3, below 0 no
	// limit. Every change uses up a name.
	MaxAddressChanges int
	// MaxOwnDomainChanges is how often a person may change the address to a
	// new name on a domain they host here at once, counted apart from
	// MaxAddressChanges and in the same way: such a change uses up only a
	// name of their own domain. 0 means the default of 10, below 0 no
	// limit, which only goes with no limit on the other changes, since apps
	// count these with the others where the post office gives no number.
	MaxOwnDomainChanges int
	// DeletionDelay is how long an address stays in use after its owner
	// asked to delete it, while any of their devices can cancel (section
	// 6.9). Default and least 7 days.
	DeletionDelay time.Duration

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
	// NetworkRegistrations bounds the registrations per hour from one
	// network (an IPv4 address or IPv6 /64; four times that for a /24 or
	// /48), with a third of it at once. Default 30. A test or a private
	// office whose people share one address may raise it.
	NetworkRegistrations int

	// Key transparency (PROTOCOL.md, section 16).
	KTWitnesses  []string // witness domains asked to cosign this office's heads
	KTWitnessFor []string // logs this office audits and cosigns as a witness
	// KTNewGeneration, if not 0, starts that generation of the log when it
	// is the next one; it does nothing once the log is in it.
	KTNewGeneration uint64
	// KTNewPerEpoch is the most new addresses one epoch of the log admits,
	// at most MaxKTNewPerEpoch; 0 means that.
	KTNewPerEpoch int

	// DirectoryKeys are the public keys that sign the directory of post
	// offices (PROTOCOL.md, section 15). Without them the office holds no
	// directory.
	DirectoryKeys []dearpost.HybridPublicKey
	// DirectoryFile is a signed directory, looked at every minute. Each new
	// one is put there, or at another post office that confirms the
	// directory and hands it on. An older one changes nothing.
	DirectoryFile string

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
	// RoleMailFrom names the domains of other post offices whose role
	// mail this office takes for its ServiceAddress, one of its own
	// (PROTOCOL.md, section 12.10): the operator's other offices that
	// name the same address.
	RoleMailFrom []string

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
	DefaultCacheBytes           = 5 << 30
	DefaultSenderShare          = 1.0 / 20
	DefaultDomainShare          = 1.0 / 4
	DefaultRemoteShare          = 3.0 / 4
	DefaultMemoryBytes          = 256 << 20
	DefaultNetworkRequests      = 256
	DefaultNetworkRegistrations = 30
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
		c.HTTPClient = outgoing.Public(30*time.Second, answerWait, slices.Collect(maps.Values(c.Peers))...)
		c.HTTPClient.Timeout = 30 * time.Second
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
	if c.NetworkRegistrations <= 0 {
		c.NetworkRegistrations = DefaultNetworkRegistrations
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
	if _, err := c.signedHosts(); err != nil {
		errs = append(errs, err)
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
	if len(c.RoleMailFrom) > 0 {
		// Role mail arrives only for the service address, which must
		// live here and take old email (section 12.10).
		_, domain := dearpost.SplitAddress(c.ServiceAddress)
		if c.ServiceAddress == "" || !slices.Contains(c.Domains, domain) {
			errs = append(errs, errors.New("role mail from other post offices needs a service address on one of the domains served here"))
		}
		if _, err := ktDomainList(c.RoleMailFrom, c.Domains); err != nil {
			errs = append(errs, fmt.Errorf("role mail from: %w", err))
		}
	}
	if pm, err := dearpost.NormalizeAddress(c.OldMail.Postmaster); err == nil {
		// Role mail goes to another post office only as mail for the
		// service address: it takes it for no other (section 12.10).
		sa, _ := dearpost.NormalizeAddress(c.ServiceAddress)
		if _, domain := dearpost.SplitAddress(pm); !slices.Contains(c.Domains, domain) && pm != sa {
			errs = append(errs, fmt.Errorf("old email postmaster %s is at another post office: it must be the service address", pm))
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
	cfg   Config
	store *store.Store
	key   *dearpost.SigningKey
	// keyChange is the statement of the domain key before this one that it
	// was replaced, or nil.
	keyChange *dearpost.KeyChange
	secrets   *secrets
	names     *Names
	hosted    *hostedSet
	resolver  *Resolver
	fed       *fedClient // calls for senders: lookups, claims, deliveries
	retFed    *fedClient // calls of the return workers, apart from senders'
	ktFed     *fedClient // calls of key transparency, apart from both
	twins     twins      // identical envelopes in flight wait for each other
	hub       *hub
	nonces    *nonceCache
	log       *slog.Logger
	push      *pushState
	sec       *officeSecrets // keys of report tags, standing and acceptances
	ab        *abuse
	om        *oldMail

	directory      *directory // of post offices; nil without directory keys
	directoryLimit *netLimiter

	descriptors ownDescriptors // signed lately
	acceptKeys  *acceptanceKeys
	issuedMu    sync.Mutex // one name at a time into issuedFile

	otherOffices *officeNames // for the limits people here are held to there

	signerRate     *limiter // all signed requests of a device or an identity key (signers.go)
	replaceLimit   *limiter // prekey stock replaces per device
	streamOpens    *limiter // streams a device opens (hub.go)
	sendLimit      *limiter
	lookupLimit    *limiter
	fedLimit       *officeRate
	domainLimit    *limiter
	returnLimit    *limiter // return notices, per other post office and person (cache.go)
	changeLimit    *limiter // changes, moves and deletions of an address, per device (change.go)
	registerLimit  *netLimiter
	challengeLimit *netLimiter
	rebindLimit    *netLimiter
	selfAddLimit   *netLimiter                       // records from devices that no address knows
	registering    inFlight                          // registrations in progress per network
	jitter         func(time.Duration) time.Duration // random times of takeover checks
	registerWrite  time.Duration                     // the most a registration may take to be stored (lateAgeMargin)
	beforeStore    func(address string)              // tests: runs just before a registration is stored
	hostedSync     sync.Mutex

	stats       regStats
	domainStats domainStats
	fair        fairQueue // shares the hosted domain checks out between accounts
	checks      domainCheckLimits
	running     context.Context // done once Close stops the office; streams live in it
	stop        context.CancelFunc
	background  sync.WaitGroup
	metrics     *metrics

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
	pickups   inflight // inbox pages, item downloads and acknowledgements per device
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

	// Requests of other post offices whose keys are not known here yet:
	// the descriptors fetched for them (strangers.go), and the domains
	// remembered per registrable domain (domainkeys.go).
	strangers     *strangerLookups
	newDomainKeys *limiter

	// spread is the random part added to a Retry-After of a full cache
	// (writeFull); tests set it to nothing to compare answers exactly.
	spread func(wait time.Duration) time.Duration

	// steps is the step on which requests that may take the database
	// writer are answered (step.go).
	steps answerSteps
	// acks writes devices' acknowledgements in batches (acks.go).
	acks *ackWriter

	// signedHosts are the hosts that requests here are signed for
	// (signedhost.go).
	signedHosts []string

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
	hosts, err := cfg.signedHosts()
	if err != nil {
		return nil, err
	}
	if err := checkChangeConfig(&cfg); err != nil {
		return nil, err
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
	if cfg.RoleMailFrom, err = ktDomainList(cfg.RoleMailFrom, cfg.Domains); err != nil {
		return nil, fmt.Errorf("office: role mail from: %w", err)
	}
	if err := prepareDataDir(cfg.DataDir, cfg.Logger); err != nil {
		return nil, err
	}
	key, change, err := loadDomainKey(cfg.DataDir, cfg.Logger)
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
	st, err := store.Open(filepath.Join(cfg.DataDir, databaseFile), store.Options{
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
	om, err := newOldMail(cfg.OldMail, cfg.Domains)
	if err != nil {
		st.Close()
		return nil, err
	}
	om.kt = kt.NewVerifier()
	om.kt.Now = cfg.Now
	decoy, err := dearpost.NewSigningKey()
	if err != nil {
		st.Close()
		return nil, err
	}
	res := &Resolver{Client: cfg.HTTPClient, Overrides: cfg.Peers, CacheFor: time.Hour, Now: cfg.Now}
	o := &Office{
		cfg:          cfg,
		signedHosts:  hosts,
		store:        st,
		key:          key,
		keyChange:    change,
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
		signerRate:  newLimiter(signerPerHour, signerBurst),
		sendLimit:   newLimiter(sendPerHour, sendBurst),
		lookupLimit: newLimiter(300, 100),
		streamOpens: newLimiter(streamsPerHour, streamsBurst),
		fedLimit:    newOfficeRate(20000, 2000),
		domainLimit: newLimiter(30, 10),
		changeLimit: newLimiter(changesPerHour, changesBurst),
		returnLimit: newLimiter(returnsPerPerson/dearpost.ReturnNoticeTTL.Hours(), returnsPerPerson),
		// Per network: many people share one IPv4 address behind carrier
		// NAT, so the narrow limit leaves room for them. Rebinds have a
		// budget of their own, so a flood of registrations from the same
		// /24 or /48 does not lock an owner out of their address.
		// Challenges cost nothing to issue and count only the narrow
		// network; the requests that use them are limited.
		registerLimit:  newNetLimiter(float64(cfg.NetworkRegistrations), max(10, cfg.NetworkRegistrations/3), float64(4*cfg.NetworkRegistrations), max(30, cfg.NetworkRegistrations), 100_000),
		challengeLimit: newNarrowLimiter(120, 30, 100_000),
		rebindLimit:    newRebindLimit(),
		selfAddLimit:   newNarrowLimiter(60, 30, 100_000),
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

		directoryLimit: newNarrowLimiter(directoryPerHour, directoryBurst, directoryNetworks),

		strangers:     newStrangerLookups(cfg.Now),
		newDomainKeys: newLimiter(newDomainKeysPerDay/24.0, newDomainKeysPerDay),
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
	o.fed.keyCounts = o.domainKeyCounts
	o.retFed = &fedClient{resolver: res, client: o.fed.client, key: key, now: cfg.Now, gate: newOutGate(returnWorkers, 2), mem: o.retMem, keyCounts: o.domainKeyCounts}
	o.ktFed = &fedClient{resolver: res, client: o.fed.client, key: key, now: cfg.Now, gate: newOutGate(ktOutGlobal, ktOutPerDomain), mem: newBudget(ktOutMemory), keyCounts: o.domainKeyCounts}
	ctx, stop := context.WithCancel(context.Background())
	o.running, o.stop = ctx, stop
	if err := o.loadHosted(ctx); err != nil {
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
	o.directory = o.openDirectory(ctx)
	return o, nil
}

// checkRegistrationConfig fills defaults and refuses configurations that
// would accept registrations without the checks their mode promises.
func checkRegistrationConfig(cfg *Config) error {
	if cfg.MaxAddressesPerAccount <= 0 {
		cfg.MaxAddressesPerAccount = 3
	}
	if cfg.DeviceWindow <= 0 {
		cfg.DeviceWindow = 30 * 24 * time.Hour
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

// answerWait is how long another post office that has a whole request may
// take to begin its answer. It is long because the end of a letter still
// waits in this host's send buffers, megabytes at the slowest rate allowed
// (minOfficeRate), when the request counts as sent.
const answerWait = 5 * time.Minute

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
	return o.signedDescriptor(domain)
}

// signedDescriptor is Descriptor for any domain with addresses given out
// here, served now or not: the proofs of key transparency carry it, which a
// person gets for their own address also while its domain is suspended. A
// signature is used again for descriptorKept, unless anything the
// descriptor says has changed: anyone may ask for one, as often as they
// like.
func (o *Office) signedDescriptor(domain string) (dearpost.OfficeDescriptor, error) {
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
	}
	d.KeyChange = o.keyChange
	if o.isOwnDomain(domain) {
		d.ServiceAddress = o.serviceAddress(context.Background())
	}
	if len(o.push.gateways) > 0 {
		d.PushGateway = o.push.gateways[0] // informative; devices ask GET /v0/push/gateways
	}
	now := o.cfg.Now()
	if kept, ok := o.descriptors.get(d, now); ok {
		return kept, nil
	}
	says := d
	d.ValidUntil = uint64(now.Add(30 * 24 * time.Hour).Unix())
	if err := d.Sign(o.key); err != nil {
		return d, err
	}
	o.descriptors.put(says, d, now)
	return d, nil
}

const (
	descriptorKept  = 5 * time.Minute
	keptDescriptors = 1000 // domains whose descriptor is kept: about 12 MB
)

// ownDescriptors keeps the descriptors signed lately, by domain.
type ownDescriptors struct {
	mu sync.Mutex
	m  map[string]ownDescriptor
}

type ownDescriptor struct {
	says   dearpost.OfficeDescriptor // without its time and signature
	signed dearpost.OfficeDescriptor
	at     time.Time
}

func (k ownDescriptor) fresh(now time.Time) bool {
	age := now.Sub(k.at)
	return age >= 0 && age < descriptorKept
}

// get returns the descriptor signed lately that says what says does.
func (c *ownDescriptors) get(says dearpost.OfficeDescriptor, now time.Time) (dearpost.OfficeDescriptor, bool) {
	c.mu.Lock()
	k, ok := c.m[says.Domain]
	c.mu.Unlock()
	if !ok || !k.fresh(now) || !reflect.DeepEqual(k.says, says) {
		return dearpost.OfficeDescriptor{}, false
	}
	return k.signed, true
}

func (c *ownDescriptors) put(says, signed dearpost.OfficeDescriptor, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[says.Domain]; !ok && len(c.m) >= keptDescriptors {
		maps.DeleteFunc(c.m, func(_ string, k ownDescriptor) bool { return !k.fresh(now) })
		if len(c.m) >= keptDescriptors {
			return // signed for each request until some are old
		}
	}
	if c.m == nil {
		c.m = map[string]ownDescriptor{}
	}
	c.m[says.Domain] = ownDescriptor{says, signed, now}
}

// ----- Records -----

// claimant is who claims prekeys of a local address (section 13.5).
type claimant struct {
	writer  string // who will write: the person of a local address (person.go)
	domain  string // the requesting post office; "" for a local writer
	history bool   // the claim carries a valid acceptance from the recipient
	// roleMail marks the claim of a post office that forwards role mail
	// to its service address here (section 12.10): it gets the
	// last-resort prekeys only, outside the claim limits.
	roleMail bool
}

// claimLocalPrekeys hands out one prekey per active device of a local
// address: a one-time prekey within the limits of section 13.5, otherwise
// its last-resort prekey, so that nobody can empty a device's stock. A
// claimant with history may take one-time prekeys while there are any;
// others take them only within their own share and the device's hourly
// share for strangers, and never the last historyReserve, or the last
// silentReserve of a device without a valid last-resort prekey.
func (o *Office) claimLocalPrekeys(ctx context.Context, address string, c claimant) (dearpost.PrekeyBundle, error) {
	rec, err := o.localRecord(ctx, address)
	if err != nil {
		return dearpost.PrekeyBundle{}, err
	}
	b := dearpost.PrekeyBundle{Record: rec}
	now := o.cfg.Now()
	low := false
	var refill [][]byte // devices to signal
	for _, d := range rec.ActiveDevices(now) {
		var raw []byte
		dev := string(d.DeviceID)
		switch {
		case c.history && o.allowOneTime(now, o.ab.historyClaims, keyedName(o.sec.memory, "history-claims", dev)):
			raw, err = o.store.ClaimPrekey(ctx, d.DeviceID, now)
		case !c.history && o.allowOneTime(now, o.ab.strangerClaims, keyedName(o.sec.memory, "stranger-claims", dev), o.shareOf(c, dev)...):
			raw, err = o.store.ClaimPrekeyKeeping(ctx, d.DeviceID, historyReserve, now)
			if errors.Is(err, store.ErrNotFound) {
				raw, err = o.store.ClaimPrekeyKeeping(ctx, d.DeviceID, silentReserve, now)
			}
		default:
			raw, err = o.store.LastResortPrekey(ctx, d.DeviceID, now)
		}
		// A device that gives nothing needs prekeys most of all.
		if n, _ := o.store.OneTimeCount(ctx, d.DeviceID); n < lowPrekeys {
			low = true
			if ok, _ := o.ab.pushLow.allow(keyedName(o.sec.memory, "push-low", dev), now); ok {
				refill = append(refill, d.DeviceID)
			}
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
	}
	// Connected devices check their stock now; the others are woken by a
	// push signal so they upload more, at most once an hour (PROTOCOL.md,
	// section 13.5).
	if low {
		o.hub.wakeAddress(address)
	}
	if len(refill) > 0 {
		if err := o.store.QueueRefill(ctx, refill); err != nil {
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
// history draws from: its registrable domain's, or its own for a local
// writer. All names under a private suffix draw from one share: a claim
// past it gets the last-resort prekey, so no letter waits for it.
func (o *Office) shareOf(c claimant, device string) []shareKey {
	if c.domain != "" {
		return []shareKey{{o.ab.domainShares, keyedName(o.sec.memory, "domain-share", device, domOf(c.domain).group)}}
	}
	return []shareKey{{o.ab.writerShares, keyedName(o.sec.memory, "writer-share", device, c.writer)}}
}

// allowOneTime takes a token from the device limiter and from every share,
// or none if one of them has none left, so a refused claim spends nothing.
// They are asked first, so that a claim that will be refused does not hold
// a token for a moment that another at the same time would get.
func (o *Office) allowOneTime(now time.Time, l *limiter, key string, shares ...shareKey) bool {
	if _, blocked := l.blocked(key, now); blocked {
		return false
	}
	for _, s := range shares {
		if _, blocked := s.l.blocked(s.key, now); blocked {
			return false
		}
	}
	all := append([]shareKey{{l, key}}, shares...)
	for i, s := range all {
		if ok, _ := s.l.allow(s.key, now); !ok {
			for _, taken := range all[:i] {
				taken.l.refund(taken.key)
			}
			return false
		}
	}
	return true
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
	errAddressMoved  = errors.New("address changed")
	errStaleRecord   = errors.New("envelope sealed to devices that are not active")
)
