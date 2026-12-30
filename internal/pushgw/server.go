// Package pushgw implements the DearPost push gateway (PROTOCOL.md, section
// 11). Only the publisher of an app can send pushes to it, so every post
// office sends its empty "check your mail" signals through the gateway of
// the app, which relays them to Apple's and Google's push services.
//
// The gateway keeps no database. A device's push token lives only inside
// the opaque handle that the gateway encrypted to itself and that the
// device's own post office stores. On disk the gateway has two secret keys;
// in memory it has rate limits, the keys of post offices, the last push
// time per post office and device, and the tokens the push services
// reported as unregistered, all bounded and under keyed hashes.
package pushgw

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// OfficeResolver finds and verifies the descriptor of a post office domain
// (PROTOCOL.md, section 5.1).
type OfficeResolver interface {
	Descriptor(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error)
	Forget(domain string)
}

// Config configures a gateway. Zero values take the defaults named.
type Config struct {
	URL       string // public origin, as in the descriptor
	Keys      *Keys
	Resolver  OfficeResolver
	Providers map[string]Provider // by platform: dearpost.PushPlatformAPNs, dearpost.PushPlatformFCM
	Now       func() time.Time
	Logger    *slog.Logger

	// Window: at most one push per window to a device from one post
	// office. Apple asks for no more than two or three background
	// notifications an hour. Default 20 minutes.
	Window time.Duration
	// SendConcurrency: sends running at once to each push service.
	// Default 256.
	SendConcurrency int
	// SlotWait: how long a signal waits for a send slot before it is
	// answered "later". Default 2 seconds.
	SlotWait time.Duration
	// MaxWindows and MaxDeadTokens bound the in-memory tables; when one is
	// full, older entries make room. Default 1<<20 entries each (about
	// 40 MB each at most).
	MaxWindows    int
	MaxDeadTokens int
	// MaxRequests: authenticated requests handled at once, over all post
	// offices. Default 512. They are shared fairly among registrable
	// domains (fairSlots): when none is free, a request waits up to
	// SlotWait, and freed ones go to the waiting domains in turn; once the
	// domains known for less than a week hold a quarter of them, freed ones
	// go to established domains first. Per registrable domain at once:
	// signal requests
	// (MaxOfficeRequests, default 8) and, separately so that signals never
	// starve them, registrations (MaxOfficeRegistrations, default 4); up
	// to the larger of the two more of each may wait.
	MaxRequests            int
	MaxOfficeRequests      int
	MaxOfficeRegistrations int
	// SendShare: sends at once to one push service for one registrable
	// domain, so that a few busy post offices cannot take every send slot.
	// Default a quarter of SendConcurrency. The send slots are shared
	// fairly as the request slots are (see MaxRequests).
	SendShare int

	// Per registrable domain: handles signalled and tokens registered per
	// hour. See docs/push-gateway-limits.md for sizing.
	OfficeSignalsPerHour       float64 // default 1,000,000
	OfficeSignalBurst          int     // default 50,000
	OfficeRegistrationsPerHour float64 // default 200,000
	OfficeRegistrationBurst    int     // default 20,000
	// Per registrable domain: requests whose signature is checked, per
	// hour (default 720,000, burst 24,000), taken before the check and
	// given back when it fails, so that only the post office's own
	// requests spend them. They bound the signature checks of a post
	// office that can skip the limits of its network (tickets).
	OfficeRequestsPerHour float64
	OfficeRequestBurst    int
	// MaxVerifies: signature checks at once, over all post offices,
	// shared fairly among registrable domains as the request slots are.
	// Default twice the number of CPUs the process may use.
	MaxVerifies int

	// Before authentication, per connecting address (IPv6: per /64):
	// requests per hour (default 360,000, burst 2,000) and requests at once
	// (default 16).
	PeerRequestsPerHour float64
	PeerRequestBurst    int
	MaxPeerRequests     int
	// Post office lookups (see officeKeys): slots for first-time lookups
	// (default 24), for post offices already known (default 64) and for
	// known post offices after a bad signature (default 8); at once per
	// connecting address (default 1); first-time lookups per hour over all
	// addresses (default 3,600, burst 60), of which the failed ones first
	// draw on a bucket of their own (FailedLookupsPerHour, default 3,600,
	// burst 60), so that naming domains without a post office does not
	// spend what new post offices need; first-time lookups per hour of the
	// subdomains of one registrable domain (NewOfficesPerDomain, default
	// 60, burst 10). In front of those global rates, the lookups that
	// requests from one network may cause: per IPv4 /24 and IPv6 /64
	// NetworkLookupsPerHour (default 60, burst 5), per IPv6 /48 four times
	// and per /32 sixteen times that; a lookup that finds no post office
	// costs FailedLookupCost of them (default 4). The known post offices of one
	// registrable domain may take OfficeLookupSeconds of lookup time an
	// hour (default 60, burst half of it). One lookup may take
	// LookupTimeout (default 5 seconds).
	NewOfficeLookups      int
	KnownOfficeLookups    int
	RefetchLookups        int
	PeerLookups           int
	NewOfficesPerHour     float64
	NewOfficeBurst        int
	FailedLookupsPerHour  float64
	NewOfficesPerDomain   float64
	NetworkLookupsPerHour float64
	NetworkLookupBurst    int
	FailedLookupCost      int
	OfficeLookupSeconds   float64
	LookupTimeout         time.Duration
	// Offices keeps the keys of known post offices across restarts; nil
	// keeps them in memory only. MaxOffices bounds them (default 20,000,
	// about 2 KB each), and MaxOfficesPerDomain those of one registrable
	// domain (default 64, whatever MaxOffices is); a key used within
	// KeepOffices (default 30 days) is never evicted to make room for a new
	// one.
	Offices             OfficeStore
	MaxOffices          int
	MaxOfficesPerDomain int
	KeepOffices         time.Duration
	// MaxNonces bounds the replay cache (default 1<<20, about 40 MB).
	// NonceQuota is the share of one registrable domain; by default what
	// its rate limits allow within the time a nonce is kept, at most a
	// quarter of MaxNonces.
	MaxNonces  int
	NonceQuota int

	// ClientIPHeader names a header in which a trusted reverse proxy passes
	// the client's address (for example X-Real-IP or X-Forwarded-For). It is
	// read only on connections from TrustedProxies, which it requires;
	// entries are taken from the right, skipping the trusted proxies
	// themselves. Empty: use the connection's address. Addresses are used
	// for rate limits in memory only and never logged.
	ClientIPHeader string
	TrustedProxies []netip.Prefix

	// BlockedOffices are refused outright, with their subdomains: a
	// registrable domain blocks all its post offices.
	BlockedOffices []string

	// Directory lists the post offices that can show a person a notice.
	// nil: none can, and what they ask for goes out as an ordinary signal.
	Directory *Directory
}

// Gateway is a push gateway.
type Gateway struct {
	cfg      Config
	url      string
	keys     *Keys
	send     *sender
	sending  sendCounts // the sends that signal requests under way carry
	Stats    Stats
	log      *slog.Logger
	nonces   *nonceCache
	offices  *officeKeys
	bodyWait time.Duration
	signals  *limiter
	regs     *limiter
	// officeReqs: requests whose signature is checked, per registrable
	// domain. busyChecks: those of them given back after a busy answer
	// (unspendCheck), at most as many again.
	officeReqs *limiter
	busyChecks *limiter
	peers      *tiered
	// ticketFails counts requests with a valid ticket whose signature did
	// not verify, per registrable domain.
	ticketFails *limiter
	blocked     map[string]bool

	inflightMu sync.Mutex
	// requests: the authenticated requests running, shared fairly among
	// registrable domains; keys "sig:" and "reg:" and the domain.
	requests *fairSlots
	// verifies: the signature checks running, shared fairly among
	// registrable domains, verifyShare at most for one.
	verifies    *fairSlots
	verifyShare int
	// officeChecks: per registrable domain, the requests with a ticket
	// whose signature is being checked, or whose body is being read after
	// it verified. openChecks: the same for requests without one, which
	// anyone can send in a post office's name, apart from those, so that
	// they cannot take the slots of its own: openChecksPerDomain at once,
	// shared fairly among registrable domains, waiting up to SlotWait.
	officeChecks map[string]int
	openChecks   *fairSlots
	peerRequests map[string]int

	descMu    sync.Mutex
	desc      []byte
	descEpoch uint32

	masterMu   sync.Mutex
	masterSeen map[string]time.Time // established registrable domains that sent handles of another master secret, last time
	handles    handleTraffic
	// While the gateway knows few established domains (a new instance),
	// the handles of every post office: all of them, the domains that sent
	// some of another master secret, how many since the start and whether
	// one of this instance's was among them.
	handlesAny handleTraffic
	foreignAny map[string]time.Time
	sinceStart int64
	ownSeen    bool
	estCount   int       // established registrable domains, as counted at estCounted
	estCounted time.Time // zero: never

	// held counts the units that checks under way took from their bills.
	held reservations

	headerMissing, headerBad sync.Once
}

// Request size limits and timeouts.
const (
	maxRegisterBody  = 4 << 10
	maxSignalBody    = dearpost.MaxSignalHandles*(dearpost.MaxPushHandleSize+4) + 64
	bodyReadTimeout  = 5 * time.Second
	signalDeadline   = 30 * time.Second
	handlesInFlight  = 16 // handles of one request sent at once
	busyRetry        = 5 * time.Second
	descriptorMaxAge = time.Hour
)

// sendCounts counts the sends at once that the signal requests under way
// carry, per registrable domain and per name under a private suffix; an
// entry lives only while its requests run.
type sendCounts struct {
	mu sync.Mutex
	m  map[string]int
}

// add counts n sends of a request of d until the returned function runs.
func (c *sendCounts) add(d dom, n int) func() {
	keys := []string{d.group}
	if d.name != "" {
		keys = append(keys, d.nameKey())
	}
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]int{}
	}
	for _, k := range keys {
		c.m[k] += n
	}
	c.mu.Unlock()
	return sync.OnceFunc(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, k := range keys {
			if c.m[k] -= n; c.m[k] <= 0 {
				delete(c.m, k)
			}
		}
	})
}

// get returns the sends at once of d's registrable domain and of its name.
func (c *sendCounts) get(d dom) (group, name int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	group = c.m[d.group]
	if d.name != "" {
		name = c.m[d.nameKey()]
	}
	return group, name
}

// ticketFailBurst: the failed requests with a valid ticket a registrable
// domain may have at once (Gateway.ticketFails), then 60 an hour.
const ticketFailBurst = 10

// New creates a gateway.
func New(cfg Config) (*Gateway, error) {
	if cfg.Keys == nil || cfg.Resolver == nil {
		return nil, errors.New("pushgw: keys and resolver are required")
	}
	u, err := dearpost.NormalizeGatewayURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	if cfg.ClientIPHeader != "" && len(cfg.TrustedProxies) == 0 {
		return nil, errors.New("pushgw: a client IP header needs the trusted proxies that set it")
	}
	if len(cfg.Providers) == 0 {
		return nil, errors.New("pushgw: no push provider configured")
	}
	for platform := range cfg.Providers {
		if platform != dearpost.PushPlatformAPNs && platform != dearpost.PushPlatformFCM {
			return nil, errors.New("pushgw: unknown platform " + platform)
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	defDur := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	defFloat := func(v *float64, d float64) {
		if *v <= 0 {
			*v = d
		}
	}
	defInt := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	defDur(&cfg.Window, 20*time.Minute)
	defDur(&cfg.SlotWait, 2*time.Second)
	defInt(&cfg.SendConcurrency, 256)
	defInt(&cfg.MaxWindows, 1<<20)
	defInt(&cfg.MaxDeadTokens, 1<<20)
	defInt(&cfg.MaxRequests, 512)
	defInt(&cfg.MaxOfficeRequests, 8)
	defInt(&cfg.MaxOfficeRegistrations, 4)
	defInt(&cfg.SendShare, max(1, cfg.SendConcurrency/4))
	defFloat(&cfg.OfficeSignalsPerHour, 1_000_000)
	defInt(&cfg.OfficeSignalBurst, 50_000)
	defFloat(&cfg.OfficeRegistrationsPerHour, 200_000)
	defInt(&cfg.OfficeRegistrationBurst, 20_000)
	defFloat(&cfg.OfficeRequestsPerHour, 720_000)
	defInt(&cfg.OfficeRequestBurst, 24_000)
	defInt(&cfg.MaxVerifies, 2*runtime.GOMAXPROCS(0))
	defFloat(&cfg.PeerRequestsPerHour, 360_000)
	defInt(&cfg.PeerRequestBurst, 2_000)
	defInt(&cfg.MaxPeerRequests, 16)
	defInt(&cfg.NewOfficeLookups, 24)
	defInt(&cfg.KnownOfficeLookups, 64)
	defInt(&cfg.RefetchLookups, 8)
	defInt(&cfg.PeerLookups, 1)
	defFloat(&cfg.NewOfficesPerHour, 3_600)
	defInt(&cfg.NewOfficeBurst, 60)
	defFloat(&cfg.FailedLookupsPerHour, 3_600)
	defFloat(&cfg.NewOfficesPerDomain, 60)
	defFloat(&cfg.NetworkLookupsPerHour, 60)
	defInt(&cfg.NetworkLookupBurst, 5)
	defInt(&cfg.FailedLookupCost, 4)
	defFloat(&cfg.OfficeLookupSeconds, 60)
	defDur(&cfg.LookupTimeout, 5*time.Second)
	defInt(&cfg.MaxOffices, 20_000)
	defInt(&cfg.MaxOfficesPerDomain, 64)
	defDur(&cfg.KeepOffices, 30*24*time.Hour)
	defInt(&cfg.MaxNonces, 1<<20)
	defInt(&cfg.NonceQuota, defaultNonceQuota(cfg))
	for _, b := range []struct {
		what        string
		burst, most float64
	}{
		{"OfficeSignalBurst", float64(cfg.OfficeSignalBurst), dearpost.MaxSignalHandles},
		{"OfficeRegistrationBurst", float64(cfg.OfficeRegistrationBurst), 1},
		{"OfficeRequestBurst", float64(cfg.OfficeRequestBurst), 1},
	} {
		if err := checkNameBurst(b.what, b.burst, b.most); err != nil {
			return nil, err
		}
	}
	if newGroupBurst(cfg.NewOfficesPerDomain) < namePart {
		return nil, fmt.Errorf("pushgw: NewOfficesPerDomain must be at least %d: its burst is a sixth of it, and must be at least %d so that each name under a private suffix gets a part of it", 6*namePart, namePart)
	}

	g := &Gateway{
		cfg:        cfg,
		url:        u,
		keys:       cfg.Keys,
		log:        cfg.Logger,
		nonces:     newNonceCache(cfg.MaxNonces, cfg.NonceQuota, nonceTTL),
		signals:    newLimiter(cfg.OfficeSignalsPerHour, cfg.OfficeSignalBurst, 100_000),
		regs:       newLimiter(cfg.OfficeRegistrationsPerHour, cfg.OfficeRegistrationBurst, 100_000),
		officeReqs: newLimiter(cfg.OfficeRequestsPerHour, cfg.OfficeRequestBurst, 100_000),
		busyChecks: newLimiter(cfg.OfficeRequestsPerHour, cfg.OfficeRequestBurst, 100_000),
		// About 30 MB at most.
		peers:        newTiered(cfg.PeerRequestsPerHour, cfg.PeerRequestBurst, 32, 1<<18),
		blocked:      map[string]bool{},
		peerRequests: map[string]int{},
		officeChecks: map[string]int{},
		openChecks: newFairSlots(cfg.MaxRequests, cfg.MaxRequests/4).limitWaiting(
			2*openChecksPerDomain, cfg.MaxRequests, cfg.MaxRequests/4),
		requests: newFairSlots(cfg.MaxRequests, cfg.MaxRequests/4).limitWaiting(
			max(cfg.MaxOfficeRequests, cfg.MaxOfficeRegistrations), cfg.MaxRequests, cfg.MaxRequests/4),
		verifies: newFairSlots(cfg.MaxVerifies, cfg.MaxVerifies/4).limitWaiting(
			cfg.MaxOfficeRequests+cfg.MaxOfficeRegistrations, 16*cfg.MaxVerifies, 4*cfg.MaxVerifies),
		verifyShare: max(1, cfg.MaxVerifies/4),
		// Failed requests with a valid ticket, per registrable domain.
		ticketFails: newLimiter(60, ticketFailBurst, 100_000),
		masterSeen:  map[string]time.Time{},
		foreignAny:  map[string]time.Time{},
		bodyWait:    bodyReadTimeout,
	}
	g.offices = newOfficeKeys(cfg.Resolver, cfg.Offices, cfg.Now, cfg.Logger, officeLimits{
		max:          cfg.MaxOffices,
		maxPerGroup:  cfg.MaxOfficesPerDomain,
		maxPending:   4096,
		keep:         cfg.KeepOffices,
		forget:       3 * cfg.KeepOffices,
		refresh:      6 * time.Hour,
		timeout:      cfg.LookupTimeout,
		wait:         time.Second,
		perPeer:      cfg.PeerLookups,
		knownSlots:   cfg.KnownOfficeLookups,
		newSlots:     cfg.NewOfficeLookups,
		refetchSlots: cfg.RefetchLookups,
		groupSeconds: cfg.OfficeLookupSeconds,
		newPerHour:   cfg.NewOfficesPerHour,
		newBurst:     cfg.NewOfficeBurst,
		failPerHour:  cfg.FailedLookupsPerHour,
		groupPerHour: cfg.NewOfficesPerDomain,
		netPerHour:   cfg.NetworkLookupsPerHour,
		netBurst:     cfg.NetworkLookupBurst,
		failCost:     cfg.FailedLookupCost,
	})
	if err := g.offices.load(); err != nil {
		// A cache of public keys: without it, post offices are looked up
		// again as their requests come.
		g.log.Error("the known post offices cannot be loaded; starting without them", "err", err)
	}
	for _, d := range cfg.BlockedOffices {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			g.blocked[d] = true
		}
	}
	g.send = newSender(cfg.Now, cfg.Providers, cfg.SendConcurrency, cfg.SendShare, cfg.SlotWait, cfg.Window, cfg.MaxWindows, cfg.MaxDeadTokens, &g.Stats, cfg.Logger)
	g.send.carried = func(d dom) (int, int) {
		group, name := g.sending.get(d)
		// All names of a private suffix together carry no more than one
		// registrable domain can: so they hold no more send slots at once,
		// held and waiting, than one domain.
		return min(group, cfg.MaxOfficeRequests*handlesInFlight), name
	}
	g.send.delivered = func(office string, d dom, token [16]byte) {
		g.offices.delivered(office, d, token, cfg.Now())
	}
	return g, nil
}

// Handles of another master secret: when they come from otherMasterDomains
// established registrable domains within otherMasterWindow, and are at
// least otherMasterShare of the handles established post offices sent in
// that time and otherMasterMin of them, the likely cause is this
// instance's handles.key.
const (
	otherMasterDomains = 3
	otherMasterWindow  = time.Hour
	otherMasterTrack   = 16 // registrable domains remembered
	otherMasterShare   = 0.1
	otherMasterMin     = 10
)

// A new instance knows fewer than otherMasterDomains established domains,
// so it cannot tell its handles.key is wrong that way. Then it warns when
// at least newMasterShare of at least newMasterMin handles of any post
// offices within otherMasterWindow named another master secret and came
// from otherMasterDomains registrable domains, or when none of the first
// newMasterMin handles since the start named its own.
const (
	newMasterShare = 0.9
	newMasterMin   = 100
)

// handleTraffic counts the handles that established post offices sent, and
// those of them that named another master secret, in the current and the
// previous otherMasterWindow. Under Gateway.masterMu.
type handleTraffic struct {
	start       time.Time
	cur, prev   [2]int64 // all handles, of another master secret
	initialized bool
}

func (h *handleTraffic) add(now time.Time, other bool) {
	if d := now.Sub(h.start); !h.initialized || d >= otherMasterWindow || d < 0 {
		h.prev = h.cur
		if !h.initialized || d >= 2*otherMasterWindow || d < 0 {
			h.prev = [2]int64{}
		}
		h.cur, h.start, h.initialized = [2]int64{}, now, true
	}
	h.cur[0]++
	if other {
		h.cur[1]++
	}
}

func (h *handleTraffic) totals() (all, other int64) {
	return h.cur[0] + h.prev[0], h.cur[1] + h.prev[1]
}

// countHandle counts a handle a post office sent, for otherMaster.
func (g *Gateway) countHandle(o *office, other bool) {
	now := g.cfg.Now()
	g.masterMu.Lock()
	defer g.masterMu.Unlock()
	if o.established {
		g.handles.add(now, other)
	}
	g.handlesAny.add(now, other)
	g.sinceStart++
	g.ownSeen = g.ownSeen || !other
}

// otherMaster notes a handle that names another master secret. Any post
// office can send such a handle, by mistake or to make noise, so it is
// logged at Info, at most once a minute. When they come from several
// established registrable domains within an hour and are a good part of
// what those send, this instance probably runs with the wrong
// handles.key, and that is logged as a warning. Domains made for the
// purpose are new, and the share needs as much traffic as real post
// offices have, so that others cannot raise a false alarm.
func (g *Gateway) otherMaster(o *office, id [4]byte) {
	g.send.note(slog.LevelInfo, "other-master", "a handle made with another master secret arrived; answered later",
		"handle_master_id", hex.EncodeToString(id[:]), "master_id", g.keys.MasterID(), "office", o.domain)
	if !o.established {
		return
	}
	now := g.cfg.Now()
	g.masterMu.Lock()
	for d, t := range g.masterSeen {
		if !recent(now, t, otherMasterWindow) {
			delete(g.masterSeen, d)
		}
	}
	if _, ok := g.masterSeen[o.dom.group]; ok || len(g.masterSeen) < otherMasterTrack {
		g.masterSeen[o.dom.group] = now
	}
	domains := len(g.masterSeen)
	all, other := g.handles.totals()
	g.masterMu.Unlock()
	if domains >= otherMasterDomains && other >= otherMasterMin && float64(other) >= otherMasterShare*float64(all) {
		g.send.note(slog.LevelWarn, "other-master-many", "handles made with another master secret arrive from several post offices; this instance's handles.key is probably not the one that issued them. Restore the right file; until then these signals are answered later",
			"master_id", g.keys.MasterID(), "domains", domains, "share", fmt.Sprintf("%.0f%%", 100*float64(other)/float64(max(all, 1))))
	}
}

// otherMasterNew is otherMaster for any post office, while the gateway
// knows few established domains (newMasterShare).
func (g *Gateway) otherMasterNew(o *office) {
	now := g.cfg.Now()
	g.masterMu.Lock()
	if g.estCounted.IsZero() || !recent(now, g.estCounted, time.Minute) {
		g.estCount, g.estCounted = g.offices.countEstablished(now), now
	}
	if g.estCount >= otherMasterDomains {
		g.masterMu.Unlock()
		return
	}
	for d, t := range g.foreignAny {
		if !recent(now, t, otherMasterWindow) {
			delete(g.foreignAny, d)
		}
	}
	if _, ok := g.foreignAny[o.dom.group]; ok || len(g.foreignAny) < otherMasterTrack {
		g.foreignAny[o.dom.group] = now
	}
	domains := len(g.foreignAny)
	all, other := g.handlesAny.totals()
	none := !g.ownSeen && g.sinceStart >= newMasterMin
	g.masterMu.Unlock()
	switch {
	case domains >= otherMasterDomains && all >= newMasterMin && float64(other) >= newMasterShare*float64(all):
		g.send.note(slog.LevelWarn, "other-master-new", "nearly all handles that post offices send were made with another master secret; this instance's handles.key is probably not the one that issued them. Restore the right file; until then these signals are answered later",
			"master_id", g.keys.MasterID(), "domains", domains, "share", fmt.Sprintf("%.0f%%", 100*float64(other)/float64(max(all, 1))))
	case none:
		g.send.note(slog.LevelWarn, "other-master-none", "none of the handles post offices sent since the start was made with this instance's master secret; if it replaced another instance, its handles.key is probably not the one that issued them",
			"master_id", g.keys.MasterID(), "handles", newMasterMin)
	}
}

// nonceTTL: a nonce is remembered at least this long, the whole time a
// request with it could pass the clock check.
const nonceTTL = 2 * dearpost.MaxClockSkew

// defaultNonceQuota is what the rate limits of one registrable domain let
// it use within the time nonces are kept (up to twice nonceTTL), with one
// handle per signal request at worst, but at most a quarter of the cache, so
// that a few domains cannot fill it.
func defaultNonceQuota(cfg Config) int {
	q := (cfg.OfficeSignalsPerHour+cfg.OfficeRegistrationsPerHour)*(2*nonceTTL).Seconds()/3600 + float64(cfg.OfficeSignalBurst+cfg.OfficeRegistrationBurst)
	return int(max(min(q, float64(cfg.MaxNonces/4)), 1))
}

// Run cleans the in-memory tables, saves the keys of known post offices
// every minute, looks at the post office directory and logs counters until
// ctx is done.
func (g *Gateway) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	if g.cfg.Directory != nil {
		wg.Go(func() { g.cfg.Directory.run(ctx) })
	}
	cleanup := time.NewTicker(time.Minute)
	defer cleanup.Stop()
	report := time.NewTicker(10 * time.Minute)
	defer report.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-cleanup.C:
			g.Cleanup()
			if err := g.SaveOffices(); err != nil {
				g.log.Error("saving known post offices", "err", err)
			}
		case <-report.C:
			known, pending := g.offices.size()
			g.log.Info("push gateway",
				"sent", g.Stats.Sent.Swap(0), "gone", g.Stats.Gone.Swap(0), "later", g.Stats.Later.Swap(0),
				"failed", g.Stats.Failed.Swap(0), "busy", g.Stats.Busy.Swap(0), "unserved", g.Stats.Unserved.Swap(0),
				"notices", g.Stats.Notices.Swap(0), "notices_held", g.Stats.NoticesHeld.Swap(0),
				"notices_unlisted", g.Stats.NoticesUnlisted.Swap(0),
				"sig_checks", g.Stats.SigChecks.Swap(0),
				"unproven_refused", g.Stats.UnprovenRefused.Swap(0), "cut_refused", g.Stats.CutRefused.Swap(0), "unproven_invalid", g.Stats.UnprovenInvalid.Swap(0),
				"other_master", g.Stats.OtherMaster.Swap(0),
				"breaker_open", g.Stats.BreakerOpen.Swap(0),
				"windows", g.send.windows.size(), "dead_tokens", g.send.dead.size(),
				"offices", known, "offices_pending", pending, "nonces", g.nonces.size())
		}
	}
}

// SaveOffices writes the keys of known post offices that changed to
// Config.Offices. Run does it every minute; call it once more after the
// HTTP server has stopped.
func (g *Gateway) SaveOffices() error { return g.offices.save() }

// Cleanup drops expired in-memory state.
func (g *Gateway) Cleanup() {
	now := g.cfg.Now()
	g.nonces.cleanup(now)
	g.offices.cleanup(now)
	for _, l := range []*limiter{g.signals, g.regs, g.officeReqs, g.busyChecks, g.ticketFails} {
		l.cleanup(now)
	}
	g.peers.cleanup(now)
	g.send.cleanup(now)
}

// Handler returns the HTTP handler.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v0/descriptor", g.handleDescriptor)
	mux.HandleFunc("POST /v0/register", g.handleRegister)
	mux.HandleFunc("POST /v0/signal", g.handleSignal)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

// ----- helpers -----

func writeCBOR(w http.ResponseWriter, status int, v any) {
	data, err := dearpost.Marshal(v)
	if err != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", dearpost.ContentType)
	w.WriteHeader(status)
	w.Write(data)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeCBOR(w, status, dearpost.ErrorResponse{Error: code, Message: msg})
}

func busy(w http.ResponseWriter, d time.Duration) {
	retryAfter(w, d)
	writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeBusy, "")
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int((d+time.Second-1)/time.Second)))
}

// peerAddr returns the rate-limit key of the connecting server. Behind
// trusted reverse proxies it is read from ClientIPHeader: from the right,
// the first entry that is not itself a trusted proxy. Entries further left
// come from the client and prove nothing. On a connection from anywhere
// else the header is ignored. When a trusted proxy sends no usable entry,
// the address before it is used, and that is logged once: all clients
// behind that proxy then share its limits.
func (g *Gateway) peerAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return peerKey(host)
	}
	addr = addr.Unmap()
	if h := g.cfg.ClientIPHeader; h != "" && g.trustedProxy(addr) {
		var entries []string
		for _, v := range r.Header.Values(h) {
			entries = append(entries, strings.Split(v, ",")...)
		}
		if len(entries) == 0 {
			g.headerMissing.Do(func() {
				g.log.Warn("a trusted proxy sent a request without the client IP header; the proxy's own address is used for its rate limits", "header", h)
			})
		}
		for i := len(entries) - 1; i >= 0; i-- {
			ip, ok := headerAddr(entries[i])
			if !ok {
				g.headerBad.Do(func() {
					g.log.Warn("an entry of the client IP header is not an address; the address before it is used for rate limits. Check what the reverse proxy writes there", "header", h)
				})
				break
			}
			addr = ip
			if !g.trustedProxy(addr) {
				break
			}
		}
	}
	return peerKey(addr.String())
}

// headerAddr reads one entry of a client address header: an address, with
// or without a port, an IPv6 address with or without brackets.
func headerAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}

func (g *Gateway) trustedProxy(a netip.Addr) bool {
	for _, p := range g.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// inflightPeer counts a request of the connecting address peer before it
// is authenticated: up to MaxPeerRequests at once per IPv4 address or IPv6
// /64, and the multiples of tierFactor per IPv6 /48 and /32.
func (g *Gateway) inflightPeer(peer string) bool {
	keys := tierKeys(peer, 32)
	g.inflightMu.Lock()
	defer g.inflightMu.Unlock()
	for i, k := range keys {
		if g.peerRequests[k] >= g.cfg.MaxPeerRequests*tierFactor[i] {
			return false
		}
	}
	for _, k := range keys {
		g.peerRequests[k]++
	}
	return true
}

func (g *Gateway) donePeer(peer string) {
	for _, k := range tierKeys(peer, 32) {
		g.done(g.peerRequests, k)
	}
}

// inflight counts a request of key in m, up to max at once.
func (g *Gateway) inflight(m map[string]int, key string, max int) bool {
	g.inflightMu.Lock()
	defer g.inflightMu.Unlock()
	if m[key] >= max {
		return false
	}
	m[key]++
	return true
}

func (g *Gateway) done(m map[string]int, key string) {
	g.inflightMu.Lock()
	defer g.inflightMu.Unlock()
	if m[key]--; m[key] <= 0 {
		delete(m, key)
	}
}

// trustKey returns the key its connections are trusted for (Listener):
// its registrable domain, or its name under a private suffix once that is
// established. The new names of a private suffix share one key, as many
// of them cost nothing.
func (o *office) trustKey() string {
	if o.dom.name == "" || o.established {
		return o.dom.unit()
	}
	return "\x00\x00" + o.dom.group
}

// office is an authenticated request of a post office.
type office struct {
	domain      string                   // as signed
	key         dearpost.HybridPublicKey // the one its signature verified with
	dom         dom                      // the key of its limits
	established bool                     // the registrable domain (or name) has been known for long
	body        []byte
	nonce       []byte
}

// authOffice verifies the request signature of a post office (PROTOCOL.md,
// section 10.1), records its nonce and reads the body. On failure it has
// written the answer. The caller then checks its limits.
//
// A request whose nonce was seen is refused before anything is spent on
// it. A request of a known post office that names the hash of its body
// (DearPost-Body-SHA256) is verified from its headers first, so nothing
// that others on its network do holds it up: with a valid ticket its
// signature is checked within the limits of its registrable domain alone,
// without one also within its network's budget, and a failed check is
// charged to the ticket's domain or the network. Its body is read
// afterwards, against the signed hash, within the post office's own limit.
// Any other request, of an unknown post office or from a sender without
// the hash header, is bounded per connecting address before it is
// verified: its rate, the time its body may take, its requests at once,
// and its post office lookups. Every check takes a request of its
// registrable domain (OfficeRequestsPerHour), one of its slots
// (officeChecks with a ticket, else openChecks) and a slot of the gateway
// (verifies).
func (g *Gateway) authOffice(w http.ResponseWriter, r *http.Request, limit int64) (*office, bool) {
	// HTTP/1: until the body is read, an answer closes the connection, and
	// the server does not wait for the rest of a body nobody wants. HTTP/2
	// ends only the stream: the server resets one whose body the handler
	// left unread, and the connection, with the post office's other
	// requests on it, goes on (a Connection header would make the server
	// close it with GOAWAY).
	h1 := r.ProtoMajor < 2
	if h1 {
		w.Header().Set("Connection", "close")
	}
	o, ok := g.auth(w, r, limit)
	if h1 && !ok && w.Header().Get("Connection") == "close" {
		// Not after the body was read: a read that fails then cancels
		// the connection's context, which the next request on it shares.
		http.NewResponseController(w).SetReadDeadline(time.Now())
	}
	if ok {
		// Its connection is a post office's now (Listener): only after the
		// signature verified and the nonce was new.
		trustConn(r.Context(), o.trustKey(), o.established)
	}
	return o, ok
}

func (g *Gateway) auth(w http.ResponseWriter, r *http.Request, limit int64) (*office, bool) {
	now := g.cfg.Now()
	peer := g.peerAddr(r)
	p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderOffice, now)
	var domain string
	if err == nil {
		domain = strings.ToLower(p.Signer)
		_, err = dearpost.NormalizeAddress("xxx@" + domain)
	}
	if err != nil {
		// Cheap to refuse, but a request of the address all the same.
		if ok, wait := g.peers.allow(peer, 1, now); !ok {
			retryAfter(w, wait)
			writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
			return nil, false
		}
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return nil, false
	}
	if g.isBlocked(domain) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this post office may not use the gateway")
		return nil, false
	}
	// A replay, of a request answered or refused before or being checked
	// now, costs no check. The nonce stays reserved until it is recorded
	// (useNonce) or the request is refused.
	if !g.nonces.reserve(domain, p.Nonce, now) {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return nil, false
	}
	defer g.nonces.release(domain, p.Nonce)
	if p.BodyHashed() && g.offices.isKnown(domain) {
		return g.authKnown(w, r, p, domain, peer, limit, now)
	}
	return g.authOther(w, r, p, domain, peer, limit, now)
}

// authKnown authenticates a request of a known post office that names the
// hash of its body.
func (g *Gateway) authKnown(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth, domain, peer string, limit int64, now time.Time) (*office, bool) {
	d := domOf(domain)
	expires, validTicket := g.keys.checkTicket(r.Header.Get(dearpost.HeaderTicket), domain, now)
	// A failed check is charged before the check, and given back when it
	// verifies, so that checks at once cannot overdraw the bill. A ticket
	// whose requests keep failing has leaked: once its domain's failures
	// are spent, it no longer gets the post office past the network's
	// budget.
	var paid *prepaid
	if validTicket {
		paid, _ = g.held.take(r.Context(), domainBill{g.ticketFails, d, "ticket:"}, g.cfg.Now, g.cfg.SlotWait)
	}
	ticketed := paid != nil
	if paid == nil {
		var wait time.Duration
		if paid, wait = g.held.take(r.Context(), netBill{g.offices.nets, peer}, g.cfg.Now, g.cfg.SlotWait); paid == nil {
			retryAfter(w, wait)
			writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
			return nil, false
		}
	}
	key, done, err := g.verifyRequest(r.Context(), p, domain, d, peer, paid, ticketed, now)
	if !g.authFailed(w, err) {
		return nil, false
	}
	// The post office's own slot, not its address's, bounds its bodies.
	defer done()
	o := g.authenticated(w, p, domain, key, validTicket, expires, now)
	if !g.useNonce(w, o) {
		return nil, false
	}
	body, ok := g.readBody(w, r, limit)
	if !ok {
		return nil, false
	}
	if err := p.Body(body); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the body does not match "+dearpost.HeaderBodySHA256)
		return nil, false
	}
	o.body = body
	return o, true
}

// authOther authenticates a request of a post office the gateway does not
// know yet, or one that does not name the hash of its body.
func (g *Gateway) authOther(w http.ResponseWriter, r *http.Request, p *dearpost.ParsedRequestAuth, domain, peer string, limit int64, now time.Time) (*office, bool) {
	if ok, wait := g.peers.allow(peer, 1, now); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return nil, false
	}
	// The body first: a slow one holds no slot of the address.
	body, ok := g.readBody(w, r, limit)
	if !ok {
		return nil, false
	}
	if !g.inflightPeer(peer) {
		busy(w, busyRetry)
		return nil, false
	}
	defer g.donePeer(peer)
	if err := p.Body(body); err != nil {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return nil, false
	}
	// A signature check takes CPU, and each one that fails counts against
	// the network, as a lookup does.
	paid, wait := g.held.take(r.Context(), netBill{g.offices.nets, peer}, g.cfg.Now, g.cfg.SlotWait)
	if paid == nil {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return nil, false
	}
	key, done, err := g.verifyRequest(r.Context(), p, domain, domOf(domain), peer, paid, false, now)
	if !g.authFailed(w, err) {
		return nil, false
	}
	done()
	o := g.authenticated(w, p, domain, key, false, time.Time{}, now)
	if !g.useNonce(w, o) {
		return nil, false
	}
	o.body = body
	return o, true
}

// readBody reads a request body of at most limit bytes within bodyWait.
func (g *Gateway) readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(g.bodyWait))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeBadRequest, "body too large")
		} else {
			writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "body not received in time")
		}
		return nil, false
	}
	// The deadline was for the body. Left in place, it would end the
	// request (its context) while lookups or sends still run.
	rc.SetReadDeadline(time.Time{})
	w.Header().Del("Connection")
	return body, true
}

// reservations counts, per payer of a bill, the signature checks under
// way. A check pays one unit before it starts (prepaid), which the lookups
// it causes use first and which goes back when the request verifies, so
// that checks at once cannot overdraw a budget by more than their own
// failures. A check that finds its payer's budget spent while others of
// the same payer are under way waits for them: they usually give their
// units back within a fraction of a millisecond, and so honest requests at
// once are not refused for each other.
type reservations struct {
	mu   sync.Mutex
	held map[string]*reserved
}

type reserved struct {
	n    int
	free chan struct{} // closed, and replaced, whenever a check ends
}

// take pays one unit of b for a check, waiting up to wait while checks of
// the same payer are under way. If none ends in time, it returns how long
// the payer waits for its budget.
func (r *reservations) take(ctx context.Context, b bill, clock func() time.Time, wait time.Duration) (*prepaid, time.Duration) {
	var timer <-chan time.Time
	for {
		// Under r.mu, so that checks at once of one payer take its units
		// one after another and never overdraw it.
		r.mu.Lock()
		ok, retry := b.allow(1, clock())
		if r.held == nil {
			r.held = map[string]*reserved{}
		}
		h := r.held[b.payer()]
		if ok {
			if h == nil {
				h = &reserved{free: make(chan struct{})}
				r.held[b.payer()] = h
			}
			h.n++
			r.mu.Unlock()
			return &prepaid{bill: b, left: 1}, 0
		}
		if h == nil {
			r.mu.Unlock()
			return nil, retry
		}
		free := h.free
		r.mu.Unlock()
		if timer == nil {
			t := time.NewTimer(wait)
			defer t.Stop()
			timer = t.C
		}
		select {
		case <-free:
		case <-timer:
			return nil, retry
		case <-ctx.Done():
			return nil, retry
		}
	}
}

// settle ends a check paid with p: a failed one costs a unit, and what is
// left of the payment goes back.
func (r *reservations) settle(p *prepaid, failed bool, now time.Time) {
	if failed {
		p.charge(1, now)
	}
	if p.left > 0 {
		p.bill.refund(p.left, now)
		p.left = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.held[p.payer()]
	if h == nil {
		return
	}
	close(h.free)
	h.free = make(chan struct{})
	if h.n--; h.n <= 0 {
		delete(r.held, p.payer())
	}
}

// errVerifyBusy: no slot for a signature check in time.
var errVerifyBusy = errors.New("pushgw: too many signature checks at once")

// verifyRequest checks the signature of p against the keys of domain, of
// the registrable domain group, looking the domain up again if no key the
// gateway has verifies it. The check was paid for with paid, which the
// lookups it causes are charged to and which it settles: a failed check
// costs one unit, the rest goes back. ticketed: paid is the bill of a
// valid ticket. It also takes a request of group, given back unless the
// request verified, one of group's slots (checkSlots) and one of the
// gateway's. On success done releases group's slot, which the caller holds
// while it reads the body. errBadSignature: the post office exists but the
// request did not verify.
func (g *Gateway) verifyRequest(ctx context.Context, p *dearpost.ParsedRequestAuth, domain string, d dom, peer string, paid *prepaid, ticketed bool, now time.Time) (key dearpost.HybridPublicKey, done func(), err error) {
	defer func() { g.held.settle(paid, errors.Is(err, errBadSignature), now) }()
	if ok, wait := g.officeReqs.allowDom(d, 1, now); !ok {
		return key, nil, lookupLimitedError{wait}
	}
	defer func() {
		// Only a request that verified spends one of its domain's.
		if err != nil {
			g.officeReqs.refundDom(d, 1, now)
		}
	}()
	established := g.offices.established(d, now)
	keys, err := g.offices.keys(ctx, domain, paid)
	if err != nil {
		return key, nil, err
	}
	key, done, err = g.checkKeys(ctx, p, d, established, ticketed, keys)
	if !errors.Is(err, errBadSignature) {
		return key, done, err
	}
	// The post office may have changed its key since it was looked up. A
	// bad signature never makes the gateway forget the key it has.
	keys, err = g.offices.refetch(ctx, domain, paid)
	switch {
	case err == nil:
		return g.checkKeys(ctx, p, d, established, ticketed, keys)
	case errors.Is(err, errNoOffice):
		return key, nil, errBadSignature
	}
	return key, nil, err
}

// openChecksPerDomain: the checks at once of a registrable domain's
// requests without a valid ticket (Gateway.openChecks).
const openChecksPerDomain = 4

// checkSlot takes a slot of group for a check: with a valid ticket one of
// the post office's own, as many as its requests at once; without, one of
// a few apart from them, waiting for it in turn.
func (g *Gateway) checkSlot(ctx context.Context, d dom, established, ticketed bool) (func(), bool) {
	if !ticketed {
		return g.openChecks.acquireDom(ctx, "", d, openChecksPerDomain, !established, g.cfg.SlotWait)
	}
	n := g.cfg.MaxOfficeRequests + g.cfg.MaxOfficeRegistrations
	if d.name == "" {
		if !g.inflight(g.officeChecks, d.group, n) {
			return nil, false
		}
		return func() { g.done(g.officeChecks, d.group) }, true
	}
	// Under a private suffix, a namePart-th of them per name.
	if !g.inflight(g.officeChecks, d.nameKey(), max(1, n/namePart)) {
		return nil, false
	}
	if !g.inflight(g.officeChecks, d.group, n) {
		g.done(g.officeChecks, d.nameKey())
		return nil, false
	}
	return func() {
		g.done(g.officeChecks, d.group)
		g.done(g.officeChecks, d.nameKey())
	}, true
}

// checkKeys checks p against keys within one of group's slots and one of
// the gateway's. On success the caller holds group's slot until done.
func (g *Gateway) checkKeys(ctx context.Context, p *dearpost.ParsedRequestAuth, d dom, established, ticketed bool, keys []dearpost.HybridPublicKey) (dearpost.HybridPublicKey, func(), error) {
	done, ok := g.checkSlot(ctx, d, established, ticketed)
	if !ok {
		return dearpost.HybridPublicKey{}, nil, errVerifyBusy
	}
	// Checks of requests without a ticket wait for the gateway's slots
	// under a key of their own, so that forgeries take none of the
	// waiting room of the post office's requests with its ticket.
	prefix := ""
	if !ticketed {
		prefix = "open:"
	}
	release, ok := g.verifies.acquireDom(ctx, prefix, d, g.verifyShare, !established, g.cfg.SlotWait)
	if !ok {
		done()
		return dearpost.HybridPublicKey{}, nil, errVerifyBusy
	}
	key, n, err := verifyAny(p, keys)
	release()
	g.Stats.SigChecks.Add(int64(n))
	if err != nil {
		done()
		return dearpost.HybridPublicKey{}, nil, err
	}
	return key, done, nil
}

// authFailed writes the answer for an error of verifyRequest and reports
// whether there was none.
func (g *Gateway) authFailed(w http.ResponseWriter, err error) bool {
	var limited lookupLimitedError
	switch {
	case err == nil:
		return true
	case errors.As(err, &limited):
		retryAfter(w, limited.wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
	case errors.Is(err, errLookupsBusy), errors.Is(err, errVerifyBusy):
		g.Stats.Busy.Add(1)
		busy(w, busyRetry)
	default:
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
	}
	return false
}

// authenticated records the verified request and, unless it carried a
// valid ticket good for another day, gives the post office a new one.
func (g *Gateway) authenticated(w http.ResponseWriter, p *dearpost.ParsedRequestAuth, domain string, key dearpost.HybridPublicKey, validTicket bool, expires, now time.Time) *office {
	g.offices.confirm(domain, key)
	if !validTicket || expires.Sub(now) < ticketRenew {
		w.Header().Set(dearpost.HeaderTicket, g.keys.issueTicket(domain, now))
	}
	d := domOf(domain)
	return &office{domain: domain, key: key, dom: d, established: g.offices.established(d, now), nonce: p.Nonce}
}

// errBadSignature: the post office exists, but the request does not
// verify with any key it has.
var errBadSignature = errors.New("pushgw: bad request signature")

// verifyAny returns the first of keys that the request verifies with, and
// how many keys it tried.
func verifyAny(p *dearpost.ParsedRequestAuth, keys []dearpost.HybridPublicKey) (dearpost.HybridPublicKey, int, error) {
	for i, k := range keys {
		if p.Verify(k) == nil {
			return k, i + 1, nil
		}
	}
	return dearpost.HybridPublicKey{}, len(keys), errBadSignature
}

// isBlocked reports whether domain, or a parent domain of it up to its
// registrable domain, is in BlockedOffices.
func (g *Gateway) isBlocked(domain string) bool {
	if len(g.blocked) == 0 {
		return false
	}
	group := registrable(domain)
	for d := domain; ; {
		if g.blocked[d] {
			return true
		}
		_, parent, ok := strings.Cut(d, ".")
		if !ok || len(d) <= len(group) {
			return false
		}
		d = parent
	}
}

// useNonce records the nonce of a request whose signature verified, so
// that a replay of it, even of one answered busy, is refused before any
// check.
func (g *Gateway) useNonce(w http.ResponseWriter, o *office) bool {
	now := g.cfg.Now()
	switch g.nonces.use(o.domain, o.dom, o.nonce, now) {
	case nil:
		return true
	case errNonceQuota:
		g.unspendCheck(o, now)
		busy(w, time.Minute)
	default:
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
	}
	return false
}

// admit takes a request slot for the post office's registrable domain, of
// kind "sig:" or "reg:", at most share of them at once, waiting up to
// SlotWait for one. It returns a function that gives it back. It comes
// before the rate limits, so a request answered busy spends none, nor the
// check it took (unspendCheck).
func (g *Gateway) admit(w http.ResponseWriter, r *http.Request, o *office, kind string, share int) (func(), bool) {
	release, ok := g.requests.acquireDom(r.Context(), kind, o.dom, share, !o.established, g.cfg.SlotWait)
	if !ok {
		g.unspendCheck(o, g.cfg.Now())
		g.Stats.Busy.Add(1)
		busy(w, busyRetry)
		return nil, false
	}
	return release, true
}

// unspendCheck gives back the request of its registrable domain
// (OfficeRequestsPerHour) that the verified request of o spent, when it is
// answered busy: a post office that retries a busy answer spends nothing
// for it. Its nonce stays recorded, so the request itself cannot be sent
// again for a second check; a new one is checked and paid for anew. As
// many checks again as the budget may be given back (busyChecks), so that
// a post office whose own requests are answered busy over and over still
// has its checks bounded.
func (g *Gateway) unspendCheck(o *office, now time.Time) {
	if ok, _ := g.busyChecks.allowDom(o.dom, 1, now); ok {
		g.officeReqs.refundDom(o.dom, 1, now)
	}
}

// ----- endpoints -----

func (g *Gateway) handleDescriptor(w http.ResponseWriter, r *http.Request) {
	now := g.cfg.Now()
	e := Epoch(now)
	g.descMu.Lock()
	if g.desc == nil || g.descEpoch != e {
		d, err := g.keys.Descriptor(g.url, now)
		if err != nil {
			g.descMu.Unlock()
			g.log.Error("descriptor", "err", err)
			writeErr(w, http.StatusInternalServerError, "internal", "")
			return
		}
		g.desc, g.descEpoch = dearpost.MustMarshal(d), e
	}
	data := g.desc
	g.descMu.Unlock()
	w.Header().Set("Content-Type", dearpost.ContentType)
	w.Write(data)
}

func (g *Gateway) handleRegister(w http.ResponseWriter, r *http.Request) {
	o, ok := g.authOffice(w, r, maxRegisterBody)
	if !ok {
		return
	}
	now := g.cfg.Now()
	var req dearpost.GatewayRegisterRequest
	if err := dearpost.Unmarshal(o.body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "")
		return
	}
	release, ok := g.admit(w, r, o, "reg:", g.cfg.MaxOfficeRegistrations)
	if !ok {
		return
	}
	defer release()
	if ok, wait := g.regs.allowDom(o.dom, 1, now); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	seed, ok := g.keys.kemSeedFor(req.Sealed.KEMKeyID, now)
	if !ok {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the gateway key is retired; fetch the descriptor again")
		return
	}
	t, err := dearpost.OpenPushToken(seed, o.domain, req.Sealed)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "sealed push token does not open for this post office")
		return
	}
	if d := now.Sub(time.Unix(int64(t.Time), 0)); d > dearpost.PushTokenMaxAge || d < -dearpost.PushTokenMaxAge {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "sealed push token is too old")
		return
	}
	p := g.cfg.Providers[t.Platform]
	if p == nil || !p.Accepts(t.App, t.Sandbox) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this gateway does not serve the app")
		return
	}
	h, expires, err := g.keys.sealHandle(o.domain, t, now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "")
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.GatewayRegisterResponse{Handle: h, Expires: uint64(expires.Unix())})
}

func (g *Gateway) handleSignal(w http.ResponseWriter, r *http.Request) {
	o, ok := g.authOffice(w, r, maxSignalBody)
	if !ok {
		return
	}
	now := g.cfg.Now()
	var req dearpost.SignalRequest
	if err := dearpost.Unmarshal(o.body, &req); err != nil || len(req.Handles) == 0 || len(req.Handles) > dearpost.MaxSignalHandles {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "")
		return
	}
	release, ok := g.admit(w, r, o, "sig:", g.cfg.MaxOfficeRequests)
	if !ok {
		return
	}
	defer release()
	if ok, wait := g.signals.allowDom(o.dom, float64(len(req.Handles)), now); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}

	notice := g.noticeOf(o, req)
	ctx, cancel := context.WithTimeout(r.Context(), signalDeadline)
	defer cancel()
	defer g.sending.add(o.dom, min(handlesInFlight, len(req.Handles)))()
	results := make([]dearpost.SignalResult, len(req.Handles))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(handlesInFlight, len(req.Handles)) {
		wg.Go(func() {
			for i := range next {
				results[i] = g.signalOne(ctx, o, req.Handles[i], notice)
			}
		})
	}
	for i := range req.Handles {
		next <- i
	}
	close(next)
	wg.Wait()
	writeCBOR(w, http.StatusOK, dearpost.SignalResponse{Results: results})
}

// noticeOf returns the notice that a request of o can show, "" for none. Any
// post office may wake its people's apps, but what a person sees comes in
// the name of the app, so only a post office of the directory can ask for
// it. For any other the signal is an ordinary one, and the answer does not
// say so. What a listed one may show is bounded by sender.allowNotice.
func (g *Gateway) noticeOf(o *office, req dearpost.SignalRequest) string {
	if req.Notice == "" || g.cfg.Directory.lists(o.key) {
		return req.Notice
	}
	g.Stats.NoticesUnlisted.Add(int64(len(req.Handles)))
	return ""
}

func (g *Gateway) signalOne(ctx context.Context, o *office, h []byte, notice string) dearpost.SignalResult {
	if ctx.Err() != nil {
		g.Stats.Busy.Add(1)
		return later(laterBusy)
	}
	t, issued, err := g.keys.openHandle(o.domain, h, g.cfg.Now())
	var other otherMasterError
	switch {
	case errors.As(err, &other):
		// Not a dead device: perhaps this instance runs with another
		// handles.key than the one that made the handle.
		g.Stats.OtherMaster.Add(1)
		g.countHandle(o, true)
		g.otherMaster(o, other.id)
		g.otherMasterNew(o)
		return later(laterMisconfigured)
	case err != nil:
		g.Stats.Gone.Add(1)
		return resultGone
	}
	g.countHandle(o, false)
	return g.send.signal(ctx, o.domain, o.dom, o.established, t, issued, notice)
}
