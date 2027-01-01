package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/attest"
	"github.com/DearPost/postoffice/internal/office"
	"github.com/DearPost/postoffice/internal/resolver"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

const openWarning = `
WARNING: REGISTRATION IS OPEN.
Anyone who reaches this post office can create addresses without the app,
a real device or an Apple or Google account. Use open registration only for
tests and private offices; a public office uses -registration attested.
`

// options are the command line flags, each with a DEARPOST_* environment
// variable as its default.
type options struct {
	log *slog.Logger // for the counting resolver's probe; nothing if nil

	domains, api, listen, data, cache string
	otherAPIs                         string
	requireSignedHost                 bool
	cachePath, metricsListen          string
	proxyListen                       string
	registration, reserved            string
	push                              string
	directory, directoryKeys          string
	acme, restored                    bool
	peers                             peerFlag

	senderShare, domainShare, remoteShare float64
	memory                                string
	netRequests, netConns, netRegs        int
	drainTimeout                          time.Duration

	maxPerAccount, deviceLimit int
	addressChanges             int
	ownDomainChanges           int
	deletionDays               int
	deviceWindow               time.Duration
	trustedProxy               string

	appleTeam, appleBundle, appleAudiences  string
	appleMacID                              string
	appAttestEnv, appAttestCats, appAttestV string
	allowUnknownKeyPolicies                 bool
	deviceCheckKey, deviceCheckKeyID        string

	googleClientIDs, playPackage, playCerts, playServiceAccount string
	playRequireLicensed                                         bool

	maxHostedDomains, maxHostedAddresses int
	dnsResolver, dnsBrokenName           string
	dnsLookupResolver                    string
	dnsInsecure                          bool

	ktWitnesses, ktWitnessFor      string
	ktNewGeneration, ktNewPerEpoch uint64

	service      string
	roleMailFrom string
	projects     string

	om oldMailFlags
}

func parseFlags(args []string, getenv func(string) string) (*options, error) {
	o := &options{peers: peerFlag{}}
	fs := flag.NewFlagSet("postoffice", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	env := func(name, def string) string {
		if v := getenv(name); v != "" {
			return v
		}
		return def
	}
	var envErr error
	envInt := func(name string, def int) int {
		v := getenv(name)
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil && envErr == nil {
			envErr = fmt.Errorf("%s: %q is not a number", name, v)
		}
		return n
	}
	envDuration := func(name string, def time.Duration) time.Duration {
		v := getenv(name)
		if v == "" {
			return def
		}
		d, err := time.ParseDuration(v)
		if err != nil && envErr == nil {
			envErr = fmt.Errorf("%s: %q is not a duration", name, v)
		}
		return d
	}
	envFloat := func(name string, def float64) float64 {
		v := getenv(name)
		if v == "" {
			return def
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil && envErr == nil {
			envErr = fmt.Errorf("%s: %q is not a number", name, v)
		}
		return f
	}
	envBool := func(name string) bool { v := getenv(name); return v == "1" || v == "true" }
	envUint := func(name string) uint64 {
		v := getenv(name)
		if v == "" {
			return 0
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil && envErr == nil {
			envErr = fmt.Errorf("%s: %q is not a number", name, v)
		}
		return n
	}

	fs.StringVar(&o.domains, "domains", env("DEARPOST_DOMAINS", ""), "comma-separated domains served by this office; the first is primary")
	fs.StringVar(&o.api, "api", env("DEARPOST_API", ""), "public base URL of the API, e.g. https://post.example.org")
	fs.StringVar(&o.otherAPIs, "api-others", env("DEARPOST_API_OTHERS", ""), "comma-separated further base URLs the API answers at, such as those it had before -api: devices sign requests for the one they know")
	fs.BoolVar(&o.requireSignedHost, "require-signed-host", envBool("DEARPOST_REQUIRE_SIGNED_HOST"), "refuse requests that do not name the post office they are made for, as the test versions of the apps made them")
	fs.StringVar(&o.listen, "listen", env("DEARPOST_LISTEN", ":8080"), "HTTP listen address (behind a reverse proxy)")
	fs.StringVar(&o.proxyListen, "proxy-listen", env("DEARPOST_PROXY_LISTEN", ""), "unix:/path of a socket for the reverse proxy on the same host, besides -listen; whoever can open it (the office's user and group) is trusted as -trusted-proxy is")
	fs.StringVar(&o.data, "data", env("DEARPOST_DATA", "/var/lib/dearpost"), "data directory")
	fs.StringVar(&o.metricsListen, "metrics-listen", env("DEARPOST_METRICS_LISTEN", ""), "private listen address for /metrics, /healthz and /readyz: host:port, e.g. 127.0.0.1:9090, or unix:/path; empty: no metrics")
	fs.StringVar(&o.cache, "cache", env("DEARPOST_CACHE", "5GiB"), "envelope cache size, reserved on disk at start, e.g. 500MiB or 5GiB (at least 64MiB)")
	fs.StringVar(&o.cachePath, "cache-path", env("DEARPOST_CACHE_PATH", ""), "file of the envelope cache; default cache.area in the data directory. Keep it out of backups")
	fs.Float64Var(&o.senderShare, "sender-share", envFloat("DEARPOST_SENDER_SHARE", office.DefaultSenderShare), "most of the cache one sender address may send in any 7 days, as a fraction")
	fs.Float64Var(&o.domainShare, "domain-share", envFloat("DEARPOST_DOMAIN_SHARE", office.DefaultDomainShare), "most of the cache one other post office's registrable domain may send in any 7 days, as a fraction")
	fs.Float64Var(&o.remoteShare, "remote-share", envFloat("DEARPOST_REMOTE_SHARE", office.DefaultRemoteShare), "most of the cache all other post offices together may hold, as a fraction; local senders keep the rest")
	fs.StringVar(&o.memory, "memory", env("DEARPOST_MEMORY", "256MiB"), "most memory for request and answer bodies at once (at least 48MiB)")
	fs.IntVar(&o.netRequests, "network-requests", envInt("DEARPOST_NETWORK_REQUESTS", office.DefaultNetworkRequests), "most requests in flight from one IPv4 address or IPv6 /64 (four times that from a /24 or /48), streams apart")
	fs.IntVar(&o.netRegs, "network-registrations", envInt("DEARPOST_NETWORK_REGISTRATIONS", office.DefaultNetworkRegistrations), "most registrations per hour from one IPv4 address or IPv6 /64 (four times that from a /24 or /48); raise it only for tests or a private office")
	fs.IntVar(&o.netConns, "network-conns", envInt("DEARPOST_NETWORK_CONNS", 1024), "most open connections from one IPv4 address or IPv6 /64; trusted proxies are not limited")
	// No environment variable: left set, it would delete the stock at
	// every start.
	fs.BoolVar(&o.restored, "restored", false, "the database was restored from a backup, snapshot or copy: delete all one-time prekeys and mark the names given out since as taken before serving; give it once, at the first start after the restore")
	fs.DurationVar(&o.drainTimeout, "drain-timeout", envDuration("DEARPOST_DRAIN_TIMEOUT", 25*time.Second), "how long to wait for requests and streams on shutdown")
	fs.StringVar(&o.registration, "registration", env("DEARPOST_REGISTRATION", office.RegistrationAttested),
		"attested (the office's app on a real device, signed in with Apple or Google), closed, or open (tests and private offices only)")
	fs.StringVar(&o.service, "service-address", env("DEARPOST_SERVICE_ADDRESS", ""), "DearPost address of the operator that answers letters to abuse@, privacy@ and the other service addresses of -domains; everyone can see it")
	fs.StringVar(&o.roleMailFrom, "role-mail-from", env("DEARPOST_ROLE_MAIL_FROM", ""), "comma-separated domains of your other post offices whose role mail this office takes for -service-address, one of its own")
	fs.StringVar(&o.projects, "project-names", env("DEARPOST_PROJECT_NAMES", ""), "names of your own service, reserved on -domains with names that contain or imitate them")
	fs.StringVar(&o.reserved, "reserved-file", env("DEARPOST_RESERVED_FILE", ""), "local file with extra reserved names and people's names, read at start (see docs/reserved-names.md)")
	fs.StringVar(&o.push, "push-gateways", env("DEARPOST_PUSH_GATEWAYS", ""), "comma-separated origins of the push gateways this office signals through; default: "+defaultPushGateway+" (not if -api is on http, as in a local test); none: no push signals, so phones learn of a letter only when the app is opened")
	fs.BoolVar(&o.acme, "acme", envBool("DEARPOST_ACME"), "serve HTTPS on :443 with Let's Encrypt certificates for -domains and the hosts of -api and -api-others")
	fs.Var(o.peers, "peer", "domain=url: reach the post office of domain at url (private networks and tests); repeatable")

	fs.IntVar(&o.maxPerAccount, "max-addresses-per-account", envInt("DEARPOST_MAX_ADDRESSES_PER_ACCOUNT", 3), "addresses one Apple or Google account may have in use; the place of a deleted one comes back by steps (docs/limits.md)")
	fs.IntVar(&o.addressChanges, "address-changes", envInt("DEARPOST_ADDRESS_CHANGES", 3), "changes of address to a new name per Apple or Google account at once (each uses one up for good); as many more come back by steps (docs/limits.md); -1 for no limit")
	fs.IntVar(&o.ownDomainChanges, "own-domain-changes", envInt("DEARPOST_OWN_DOMAIN_CHANGES", 10), "changes of address to a new name on a domain the person hosts here, counted apart from -address-changes in the same way; -1 for no limit, only with -address-changes -1")
	fs.IntVar(&o.deletionDays, "deletion-days", envInt("DEARPOST_DELETION_DAYS", 7), "days an address stays in use after its owner asked to delete it, while any of their devices can cancel; 7 to 365")
	fs.IntVar(&o.deviceLimit, "device-limit", envInt("DEARPOST_DEVICE_LIMIT", 0), "registrations per device within -device-window, 1 to 3 (DeviceCheck and Play device recall); 0 for no limit")
	fs.DurationVar(&o.deviceWindow, "device-window", envDuration("DEARPOST_DEVICE_WINDOW", 30*24*time.Hour), "how long a device's registrations count, from the first of the month of the last one, and never less than to the end of that month")
	fs.StringVar(&o.trustedProxy, "trusted-proxy", env("DEARPOST_TRUSTED_PROXY", ""), "address of the reverse proxy in front of the office, e.g. 127.0.0.1; on its connections the client address is the last X-Forwarded-For entry, the one the proxy appended (several proxies: comma-separated addresses)")

	fs.StringVar(&o.appleTeam, "apple-team-id", env("DEARPOST_APPLE_TEAM_ID", ""), "Apple developer team id of the iPhone and Mac app")
	fs.StringVar(&o.appleBundle, "apple-bundle-id", env("DEARPOST_APPLE_BUNDLE_ID", ""), "bundle id of the app, for App Attest")
	fs.StringVar(&o.appleMacID, "apple-mac-signing-id", env("DEARPOST_APPLE_MAC_SIGNING_ID", ""), "signing identifier of the Mac app, for App Attest on macOS; it must differ from -apple-bundle-id")
	fs.StringVar(&o.appleAudiences, "apple-sign-in-audiences", env("DEARPOST_APPLE_SIGN_IN_AUDIENCES", ""), "comma-separated client ids accepted in Sign in with Apple tokens (default: -apple-bundle-id and -apple-mac-signing-id)")
	fs.StringVar(&o.appAttestEnv, "app-attest-env", env("DEARPOST_APP_ATTEST_ENV", "production"), "App Attest environment: production or development")
	fs.StringVar(&o.appAttestCats, "app-attest-categories", env("DEARPOST_APP_ATTEST_CATEGORIES", ""), "comma-separated App Attest validation categories accepted (default: App Store and TestFlight)")
	fs.StringVar(&o.appAttestV, "app-attest-min-version", env("DEARPOST_APP_ATTEST_MIN_VERSION", ""), "oldest app version accepted when App Attest reports it")
	fs.BoolVar(&o.allowUnknownKeyPolicies, "app-attest-allow-unknown-key-policies", envBool("DEARPOST_APP_ATTEST_ALLOW_UNKNOWN_KEY_POLICIES"),
		"accept iPhone app keys whose key policy is neither the iPhone one nor that of a Mac with System Integrity Protection (switches the Mac check of the iPhone app off)")
	fs.StringVar(&o.deviceCheckKey, "devicecheck-key", env("DEARPOST_DEVICECHECK_KEY", ""), "DeviceCheck private key (.p8) for -device-limit on iPhone and Mac")
	fs.StringVar(&o.deviceCheckKeyID, "devicecheck-key-id", env("DEARPOST_DEVICECHECK_KEY_ID", ""), "key id of -devicecheck-key")

	fs.StringVar(&o.googleClientIDs, "google-client-ids", env("DEARPOST_GOOGLE_CLIENT_IDS", ""), "comma-separated OAuth client ids accepted in Sign in with Google tokens")
	fs.StringVar(&o.playPackage, "play-package", env("DEARPOST_PLAY_PACKAGE", ""), "package name of the Android app, for Play Integrity")
	fs.StringVar(&o.playCerts, "play-cert-digests", env("DEARPOST_PLAY_CERT_DIGESTS", ""), "comma-separated SHA-256 digests of the app signing certificates (hex or base64)")
	fs.StringVar(&o.playServiceAccount, "play-service-account", env("DEARPOST_PLAY_SERVICE_ACCOUNT", ""), "Google service account key file (JSON) allowed to decode integrity tokens")
	fs.BoolVar(&o.playRequireLicensed, "play-require-licensed", envBool("DEARPOST_PLAY_REQUIRE_LICENSED"), "refuse Android installs that did not come from Google Play")

	fs.IntVar(&o.maxHostedDomains, "max-hosted-domains", envInt("DEARPOST_MAX_HOSTED_DOMAINS", 3), "domains one address may host here")
	fs.IntVar(&o.maxHostedAddresses, "max-hosted-addresses", envInt("DEARPOST_MAX_HOSTED_ADDRESSES", 1000), "addresses per hosted domain")
	fs.StringVar(&o.dnsResolver, "dns-resolver", env("DEARPOST_DNS_RESOLVER", ""),
		"counting resolver for checks of hosted domains, which must recurse from the root itself (no forwarders, no forward or stub zones, never the host's resolver), validate DNSSEC and keep nothing in its cache: host[:port] on this host, or tls://host[:port]; without it no domain is ever suspended or passes to another owner")
	fs.BoolVar(&o.dnsInsecure, "dns-resolver-insecure", envBool("DEARPOST_DNS_RESOLVER_INSECURE"),
		"allow a -dns-resolver reached in plaintext over the network; anyone on the path can then make a hosted domain pass to another owner")
	fs.StringVar(&o.dnsBrokenName, "dns-resolver-broken-name", env("DEARPOST_DNS_RESOLVER_BROKEN_NAME", resolver.DefaultBrokenName),
		"name with deliberately broken DNSSEC signatures; -dns-resolver counts only if it answers SERVFAIL for it")
	fs.StringVar(&o.dnsLookupResolver, "dns-lookup-resolver", env("DEARPOST_DNS_LOOKUP_RESOLVER", ""),
		"resolver for the lookups a claimant of a hosted domain can cause, which count for nothing: host[:port] or tls://host[:port]; default the system resolver")

	fs.StringVar(&o.ktWitnesses, "kt-witnesses", env("DEARPOST_KT_WITNESSES", ""), "comma-separated domains of the witnesses that cosign this office's key transparency heads")
	fs.StringVar(&o.ktWitnessFor, "kt-witness-for", env("DEARPOST_KT_WITNESS_FOR", ""), "comma-separated logs this office audits and cosigns as a witness")
	fs.Uint64Var(&o.ktNewGeneration, "kt-new-generation", envUint("DEARPOST_KT_NEW_GENERATION"), "start this generation of the key transparency log if it is the next one (docs/key-transparency.md); 0 does nothing")
	fs.Uint64Var(&o.ktNewPerEpoch, "kt-new-per-epoch", envUint("DEARPOST_KT_NEW_PER_EPOCH"), "most new addresses one hourly epoch of the key transparency log admits, at most and by default 8192 (about 196,000 a day)")

	fs.StringVar(&o.directory, "directory", env("DEARPOST_DIRECTORY", ""), "signed directory of post offices, looked at every minute, with -directory-keys; the office takes a new one from here or from another post office that confirms the directory, and never goes back to an older one")
	fs.StringVar(&o.directoryKeys, "directory-keys", env("DEARPOST_DIRECTORY_KEYS", ""), "file with the public keys that sign the directory, directory/keys.txt of the protocol repository. With them the office serves the directory at /v0/directory and, if it is one of those the directory names in confirmed_by, confirms it every week")

	o.om.register(fs, env, envInt)

	if envErr != nil {
		return nil, envErr
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(nil)
			fs.PrintDefaults()
		}
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if o.om.printHeaderChecks {
		return o, nil
	}
	if o.domains == "" || o.api == "" {
		return nil, errors.New("-domains and -api are required")
	}
	if o.ktNewPerEpoch > uint64(office.MaxKTNewPerEpoch) {
		return nil, fmt.Errorf("-kt-new-per-epoch is at most %d", office.MaxKTNewPerEpoch)
	}
	return o, nil
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// defaultPushGateway is the push gateway of the DearPost apps. Only it can
// wake them (PROTOCOL.md, section 11), so a post office uses it unless its
// operator says otherwise: one who overlooked the flag would leave everyone
// here without notice of their letters.
const defaultPushGateway = "https://push.dearpost.app"

// pushGateways reads -push-gateways. A post office on http is a local test,
// which must not call the gateway: no app and no gateway can reach it.
func pushGateways(flag, api string) []string {
	switch strings.TrimSpace(flag) {
	case "none":
		return nil
	case "":
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(api)), "https://") {
			return nil
		}
		return []string{defaultPushGateway}
	}
	return splitList(flag)
}

// readDirectoryKeys reads the keys of -directory-keys. A mistake there is
// logged and the office starts without a directory: people's letters do not
// wait for it.
func (o *options) readDirectoryKeys(log *slog.Logger) []dearpost.HybridPublicKey {
	if o.directoryKeys == "" {
		if o.directory != "" {
			log.Error("-directory is not used: it needs -directory-keys")
		}
		return nil
	}
	keys, err := client.ReadDirectoryKeys(o.directoryKeys)
	if err != nil {
		log.Error("the keys of the post office directory cannot be read; the office runs without a directory", "err", err)
		return nil
	}
	return keys
}

// config turns the options into the office configuration, loading the
// verifier keys they name.
func (o *options) config() (office.Config, error) {
	cacheBytes, err := parseSize(o.cache)
	if err != nil {
		return office.Config{}, fmt.Errorf("-cache: %w", err)
	}
	memBytes, err := parseSize(o.memory)
	if err != nil {
		return office.Config{}, fmt.Errorf("-memory: %w", err)
	}
	gateways := pushGateways(o.push, o.api)
	cfg := office.Config{
		Domains:                splitList(o.domains),
		APIBase:                strings.TrimRight(o.api, "/"),
		OtherAPIs:              splitList(o.otherAPIs),
		RequireSignedHost:      o.requireSignedHost,
		DataDir:                o.data,
		CacheBytes:             cacheBytes,
		CachePath:              o.cachePath,
		SenderShare:            o.senderShare,
		DomainShare:            o.domainShare,
		RemoteShare:            o.remoteShare,
		MemoryBytes:            memBytes,
		NetworkRequests:        o.netRequests,
		NetworkRegistrations:   o.netRegs,
		Registration:           o.registration,
		ReservedFile:           o.reserved,
		ProjectNames:           lowerList(o.projects),
		ServiceAddress:         o.service,
		RoleMailFrom:           splitList(o.roleMailFrom),
		PushGateways:           gateways,
		Peers:                  o.peers,
		MaxAddressesPerAccount: o.maxPerAccount,
		DeviceLimit:            o.deviceLimit,
		MaxAddressChanges:      o.addressChanges,
		MaxOwnDomainChanges:    o.ownDomainChanges,
		DeletionDelay:          time.Duration(o.deletionDays) * 24 * time.Hour,
		DeviceWindow:           o.deviceWindow,
		MaxHostedDomains:       o.maxHostedDomains,
		MaxHostedAddresses:     o.maxHostedAddresses,
		KTWitnesses:            splitList(o.ktWitnesses),
		KTWitnessFor:           splitList(o.ktWitnessFor),
		KTNewGeneration:        o.ktNewGeneration,
		KTNewPerEpoch:          int(o.ktNewPerEpoch),
		DirectoryFile:          o.directory,
	}
	if cfg.OldMail, err = o.om.config(o.domains); err != nil {
		return cfg, err
	}
	if o.maxPerAccount < 1 || o.maxHostedDomains < 1 || o.maxHostedAddresses < 1 || o.deviceWindow <= 0 {
		return cfg, errors.New("-max-addresses-per-account, -max-hosted-domains, -max-hosted-addresses and -device-window must be positive")
	}
	if o.addressChanges == 0 || o.addressChanges < -1 {
		return cfg, errors.New("-address-changes must be positive, or -1 for no limit")
	}
	if o.ownDomainChanges == 0 || o.ownDomainChanges < -1 || o.ownDomainChanges == -1 && o.addressChanges != -1 {
		return cfg, errors.New("-own-domain-changes must be positive, or -1 for no limit together with -address-changes -1")
	}
	if o.deletionDays < 7 || o.deletionDays > 365 {
		return cfg, errors.New("-deletion-days must be between 7 and 365")
	}
	if o.dnsResolver != "" {
		// Its answers count only if the zones' own name servers serve the
		// same, as a walk from the root servers shows.
		r, err := resolver.New(o.dnsResolver, resolver.Options{Insecure: o.dnsInsecure, BrokenName: o.dnsBrokenName, Source: resolver.NewSource(resolver.SourceOptions{}), Log: o.log})
		if err != nil {
			return cfg, fmt.Errorf("-dns-resolver: %w", err)
		}
		cfg.DNS = r
	}
	if o.dnsLookupResolver != "" {
		// Its answers never count, so it may be reached in plaintext.
		r, err := resolver.New(o.dnsLookupResolver, resolver.Options{Insecure: true})
		if err != nil {
			return cfg, fmt.Errorf("-dns-lookup-resolver: %w", err)
		}
		if o.dnsResolver != "" && resolver.SameServer(o.dnsLookupResolver, o.dnsResolver) {
			return cfg, errors.New("-dns-lookup-resolver must be another resolver than -dns-resolver")
		}
		cfg.LookupDNS = r
	}
	// A socket only: on a network address anybody who reaches it could name
	// any client. With a full path, since a name without one is open to
	// every user of the host.
	if o.proxyListen != "" && !strings.HasPrefix(o.proxyListen, "unix:/") {
		return cfg, fmt.Errorf("-proxy-listen: %q is not unix:/path", o.proxyListen)
	}
	// Addresses only, no ranges: a range would trust every host of a
	// shared network, such as a Docker bridge, to name its clients.
	for _, p := range splitList(o.trustedProxy) {
		addr, err := netip.ParseAddr(p)
		if err != nil || addr.Zone() != "" {
			return cfg, fmt.Errorf("-trusted-proxy: %q is not an IP address", p)
		}
		addr = addr.Unmap()
		cfg.TrustedProxies = append(cfg.TrustedProxies, netip.PrefixFrom(addr, addr.BitLen()))
	}

	var development bool
	switch o.appAttestEnv {
	case "production":
	case "development":
		development = true
	default:
		return cfg, fmt.Errorf("-app-attest-env: %q is neither production nor development", o.appAttestEnv)
	}

	var providers []*attest.Provider
	appleAud := splitList(o.appleAudiences)
	if len(appleAud) == 0 {
		for _, id := range []string{o.appleBundle, o.appleMacID} {
			if id != "" {
				appleAud = append(appleAud, id)
			}
		}
	}
	if len(appleAud) > 0 {
		providers = append(providers, attest.AppleProvider(appleAud))
	}
	if ids := splitList(o.googleClientIDs); len(ids) > 0 {
		providers = append(providers, attest.GoogleProvider(ids))
	}
	if len(providers) > 0 {
		cfg.SignIn = attest.NewIDTokens(providers...)
	}

	if o.appleMacID != "" && o.appleBundle == "" {
		return cfg, errors.New("-apple-mac-signing-id needs -apple-team-id and -apple-bundle-id")
	}
	if o.appleBundle != "" {
		if o.appleTeam == "" {
			return cfg, errors.New("-apple-bundle-id needs -apple-team-id")
		}
		aa := &attest.AppAttest{AppID: o.appleTeam + "." + o.appleBundle, Development: development, Roots: attest.AppleAppAttestRoots(),
			MinBundleVersion: o.appAttestV, AllowUnknownKeyPolicies: o.allowUnknownKeyPolicies}
		if o.appleMacID != "" {
			// On macOS the RP ID uses the signing identifier; the Mac app
			// accepts only keys of a Mac with System Integrity Protection.
			if o.appleMacID == o.appleBundle {
				return cfg, errors.New("-apple-mac-signing-id must differ from -apple-bundle-id: give the Mac app its own identifier")
			}
			aa.MacAppID = o.appleTeam + "." + o.appleMacID
		}
		for _, c := range splitList(o.appAttestCats) {
			n, err := strconv.ParseUint(c, 10, 32)
			if err != nil {
				return cfg, fmt.Errorf("-app-attest-categories: %q is not a number", c)
			}
			aa.Categories = append(aa.Categories, uint32(n))
		}
		cfg.AppAttest = aa
	}
	if o.deviceCheckKey != "" {
		if o.appleTeam == "" || o.deviceCheckKeyID == "" {
			return cfg, errors.New("-devicecheck-key needs -apple-team-id and -devicecheck-key-id")
		}
		key, err := attest.LoadDeviceCheckKey(o.deviceCheckKey)
		if err != nil {
			return cfg, fmt.Errorf("-devicecheck-key: %w", err)
		}
		cfg.DeviceCheck = &attest.DeviceCheck{TeamID: o.appleTeam, KeyID: o.deviceCheckKeyID, Key: key, Development: development}
	}

	if o.playPackage != "" {
		if o.playCerts == "" || o.playServiceAccount == "" {
			return cfg, errors.New("-play-package needs -play-cert-digests and -play-service-account")
		}
		p := &attest.PlayIntegrity{Package: o.playPackage, RequireLicensed: o.playRequireLicensed}
		for _, c := range splitList(o.playCerts) {
			d, err := attest.ParseCertDigest(c)
			if err != nil {
				return cfg, fmt.Errorf("-play-cert-digests: %w", err)
			}
			p.CertDigests = append(p.CertDigests, d)
		}
		sa, err := attest.LoadServiceAccount(o.playServiceAccount, attest.PlayIntegrityScope)
		if err != nil {
			return cfg, fmt.Errorf("-play-service-account: %w", err)
		}
		p.Tokens = sa
		cfg.Play = p
	}

	if cfg.Registration == office.RegistrationAttested && (cfg.SignIn == nil || cfg.AppAttest == nil && cfg.Play == nil) {
		return cfg, errors.New("-registration attested (the default) needs Sign in with Apple and App Attest " +
			"(-apple-team-id and -apple-bundle-id) or Sign in with Google and Play Integrity " +
			"(-google-client-ids, -play-package, -play-cert-digests and -play-service-account); " +
			"an office without its own app uses -registration closed, and tests use -registration open")
	}
	return cfg, nil
}

// resolvConfServers returns the name servers that a resolv.conf file
// names, the system resolver's.
func resolvConfServers(conf string) []string {
	var out []string
	for _, line := range strings.Split(conf, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}
