// Command pushgateway runs a DearPost push gateway (PROTOCOL.md, section
// 11): post offices hand it opaque handles, it wakes the devices behind
// them through Apple Push Notification service and Firebase Cloud
// Messaging with empty pushes, and for the post offices of the directory
// shows a person two fixed notices. Only the holder of an app's APNs key and
// FCM service account can run its gateway.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/DearPost/postoffice/internal/office"
	"github.com/DearPost/postoffice/internal/pushgw"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

type peerFlag map[string]string

func (p peerFlag) String() string { return "" }

func (p peerFlag) Set(v string) error {
	d, u, ok := strings.Cut(v, "=")
	if !ok || d == "" || u == "" {
		return errors.New("want domain=url")
	}
	p[strings.ToLower(d)] = strings.TrimRight(u, "/")
	return nil
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return def
}

func envDuration(name string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(name)); err == nil {
		return d
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	peers := peerFlag{}
	var (
		listen       = flag.String("listen", env("DEARPOST_PUSH_LISTEN", ":8080"), "HTTP listen address (behind a reverse proxy)")
		publicURL    = flag.String("url", env("DEARPOST_PUSH_URL", ""), "public origin of the gateway, e.g. https://push.dearpost.app")
		keysDir      = flag.String("keys", env("DEARPOST_PUSH_KEYS", "/var/lib/dearpost-push"), "directory with the gateway's two secret files. Every instance behind one URL needs the same files")
		initKeys     = flag.Bool("init", false, "create the secrets of a new gateway in -keys, print the public key for the apps, and exit")
		apnsKey      = flag.String("apns-key", env("DEARPOST_APNS_KEY", ""), "APNs token signing key (.p8 file)")
		apnsKeyID    = flag.String("apns-key-id", env("DEARPOST_APNS_KEY_ID", ""), "APNs key id")
		apnsTeam     = flag.String("apns-team-id", env("DEARPOST_APNS_TEAM_ID", ""), "Apple developer team id")
		apnsTopics   = flag.String("apns-topics", env("DEARPOST_APNS_TOPICS", ""), "comma-separated bundle ids of the iOS and macOS apps")
		apnsSandbox  = flag.Bool("apns-sandbox", env("DEARPOST_APNS_SANDBOX", "") == "1", "also accept development builds (APNs sandbox)")
		fcmCreds     = flag.String("fcm-credentials", env("DEARPOST_FCM_CREDENTIALS", ""), "Firebase service account key file (JSON)")
		fcmApps      = flag.String("fcm-apps", env("DEARPOST_FCM_APPS", ""), "comma-separated Android package names")
		window       = flag.Duration("window", envDuration("DEARPOST_PUSH_WINDOW", 20*time.Minute), "at most one push to a device per post office in this window")
		concurrency  = flag.Int("send-concurrency", envInt("DEARPOST_PUSH_SEND_CONCURRENCY", 256), "sends running at once to each push service")
		officeRate   = flag.Int("office-signals-per-hour", envInt("DEARPOST_PUSH_OFFICE_SIGNALS", 1_000_000), "handles one post office may signal per hour")
		officeRegs   = flag.Int("office-registrations-per-hour", envInt("DEARPOST_PUSH_OFFICE_REGISTRATIONS", 200_000), "tokens one post office may register per hour")
		clientHeader = flag.String("client-ip-header", env("DEARPOST_PUSH_CLIENT_IP_HEADER", ""), "header in which the reverse proxy passes the client's address, e.g. X-Real-IP or X-Forwarded-For; for rate limits in memory only. Required behind a proxy, with -trusted-proxies")
		proxies      = flag.String("trusted-proxies", env("DEARPOST_PUSH_TRUSTED_PROXIES", ""), "comma-separated addresses or CIDR ranges of the reverse proxies whose -client-ip-header is believed, e.g. 127.0.0.1 or 172.17.0.1; the header from anywhere else is ignored")
		dataDir      = flag.String("data", env("DEARPOST_PUSH_DATA", ""), "directory for the keys of known post offices (offices.db), so a restart needs no lookups; default the -keys directory")
		officeReqs   = flag.Int("office-requests", envInt("DEARPOST_PUSH_OFFICE_REQUESTS", 8), "signal requests of one post office (registrable domain) handled at once")
		officeRegReq = flag.Int("office-register-requests", envInt("DEARPOST_PUSH_OFFICE_REGISTER_REQUESTS", 4), "registrations of one post office handled at once, apart from its signal requests")
		officeChecks = flag.Int("office-requests-per-hour", envInt("DEARPOST_PUSH_OFFICE_REQUESTS_PER_HOUR", 720_000), "requests of one post office (registrable domain) whose signature is checked, per hour, at least 120; burst a thirtieth of it. A request that does not verify gives its unit back")
		maxVerifies  = flag.Int("max-verifies", envInt("DEARPOST_PUSH_MAX_VERIFIES", 0), "request signature checks at once over all post offices; 0: twice the CPUs the process may use")
		nonceQuota   = flag.Int("office-nonce-quota", envInt("DEARPOST_PUSH_OFFICE_NONCE_QUOTA", 0), "request nonces one post office may have in the replay cache; 0 derives it from its rate limits")
		maxOffices   = flag.Int("max-offices", envInt("DEARPOST_PUSH_MAX_OFFICES", 20_000), "post office keys kept; one used in the last 30 days is never evicted for a new one")
		maxPerDomain = flag.Int("max-offices-per-domain", envInt("DEARPOST_PUSH_MAX_OFFICES_PER_DOMAIN", 64), "post office keys kept for the subdomains of one registrable domain")
		direct       = flag.Bool("direct", env("DEARPOST_PUSH_DIRECT", "") == "1", "the gateway is reached without a reverse proxy, so connection addresses are the clients' own")
		dirURL       = flag.String("directory-url", env("DEARPOST_PUSH_DIRECTORY_URL", ""), "where the post office directory is fetched, e.g. "+dearpost.DirectoryURL+", with -directory-keys: only a post office it lists can show a person a notice. Without it none can")
		dirKeys      = flag.String("directory-keys", env("DEARPOST_PUSH_DIRECTORY_KEYS", ""), "file with the public keys that sign the directory, directory/keys.txt of the protocol repository")
		blocked      = flag.String("blocked-offices", env("DEARPOST_PUSH_BLOCKED_OFFICES", ""), "comma-separated domains whose post offices are refused, with their subdomains")
		lookupsNew   = flag.Int("lookups-new", envInt("DEARPOST_PUSH_LOOKUPS_NEW", 24), "first-time post office lookups at once")
		lookupsKnown = flag.Int("lookups-known", envInt("DEARPOST_PUSH_LOOKUPS_KNOWN", 64), "lookups of known post offices at once (refreshes, descriptors that ended), apart from first-time ones")
		lookupsAgain = flag.Int("lookups-refetch", envInt("DEARPOST_PUSH_LOOKUPS_REFETCH", 8), "lookups of known post offices at once after a request did not verify with the key the gateway has")
		officeSecs   = flag.Int("office-lookup-seconds-per-hour", envInt("DEARPOST_PUSH_OFFICE_LOOKUP_SECONDS", 60), "lookup time an hour of the known post offices of one registrable domain; burst half of it")
		lookupsPeer  = flag.Int("lookups-per-address", envInt("DEARPOST_PUSH_LOOKUPS_PER_ADDRESS", 1), "post office lookups at once for the requests of one address (IPv6: /64)")
		newOffices   = flag.Int("new-offices-per-hour", envInt("DEARPOST_PUSH_NEW_OFFICES_PER_HOUR", 3_600), "first-time post office lookups an hour over all addresses")
		newBurst     = flag.Int("new-office-burst", envInt("DEARPOST_PUSH_NEW_OFFICE_BURST", 60), "burst of -new-offices-per-hour")
		failLookups  = flag.Int("failed-lookups-per-hour", envInt("DEARPOST_PUSH_FAILED_LOOKUPS_PER_HOUR", 3_600), "first-time lookups an hour over all addresses that may find no post office before they count against -new-offices-per-hour")
		newPerDomain = flag.Int("new-offices-per-domain", envInt("DEARPOST_PUSH_NEW_OFFICES_PER_DOMAIN", 60), "first-time post office lookups an hour of the subdomains of one registrable domain, at least 24; burst a sixth of it")
		netLookups   = flag.Int("network-lookups-per-hour", envInt("DEARPOST_PUSH_NETWORK_LOOKUPS_PER_HOUR", 60), "post office lookups an hour that the requests from one IPv4 /24 or IPv6 /64 may cause; four times that per IPv6 /48, sixteen times per /32")
		netBurst     = flag.Int("network-lookup-burst", envInt("DEARPOST_PUSH_NETWORK_LOOKUP_BURST", 5), "burst of -network-lookups-per-hour")
		failCost     = flag.Int("failed-lookup-cost", envInt("DEARPOST_PUSH_FAILED_LOOKUP_COST", 4), "a lookup that finds no post office counts as this many in -network-lookups-per-hour")
		lookupWait   = flag.Duration("lookup-timeout", envDuration("DEARPOST_PUSH_LOOKUP_TIMEOUT", 5*time.Second), "longest time one post office lookup may take")
		maxConns     = flag.Int("max-connections", envInt("DEARPOST_PUSH_MAX_CONNECTIONS", 8192), "with -acme or -direct: connections at once; the process needs as many open files")
		maxNetConns  = flag.Int("max-connections-per-network", envInt("DEARPOST_PUSH_MAX_CONNECTIONS_PER_NETWORK", 64), "with -acme or -direct: connections not kept (those of post offices are kept, within bounds) at once from one IPv4 address or IPv6 /64; four times that per IPv6 /48, sixteen times per /32")
		maxHands     = flag.Int("max-handshakes", envInt("DEARPOST_PUSH_MAX_HANDSHAKES", 0), "with -acme: TLS handshakes at once (0: as many as -max-connections, so that stalled handshakes hold no slot another connection needs; their computing takes at most half the CPUs, at least one, fairly per network)")
		maxNetHands  = flag.Int("max-handshakes-per-network", envInt("DEARPOST_PUSH_MAX_HANDSHAKES_PER_NETWORK", 8), "with -acme: TLS handshakes at once from one IPv4 address or IPv6 /64; four times that per IPv6 /48")
		acme         = flag.Bool("acme", env("DEARPOST_PUSH_ACME", "") == "1", "serve HTTPS on :443 with a Let's Encrypt certificate for the -url host")
	)
	flag.Var(peers, "peer", "domain=url: reach the post office of domain at url, which may be a private address (private networks and tests); repeatable")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	fail := func(msg string, args ...any) {
		log.Error(msg, args...)
		os.Exit(1)
	}
	if *initKeys {
		keys, err := pushgw.InitKeys(*keysDir)
		if err != nil {
			fail("init", "err", err)
		}
		pub := keys.Public()
		fmt.Printf("Created the secrets of a new push gateway in %s. Back up both files.\n", *keysDir)
		fmt.Printf("Key fingerprint: %s\n", dearpost.B64(pub.Fingerprint()))
		fmt.Printf("Public key to pin in the apps (base64url of its CBOR encoding):\n%s\n", dearpost.B64(dearpost.MustMarshal(pub)))
		return
	}
	if *publicURL == "" {
		fmt.Fprintln(os.Stderr, "pushgateway: -url is required")
		flag.Usage()
		os.Exit(2)
	}
	trusted, err := parsePrefixes(*proxies)
	if err == nil {
		err = checkExposure(*acme, *direct, *clientHeader, trusted)
	}
	if err == nil {
		err = checkBursts(*officeChecks, *newPerDomain)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pushgateway:", err)
		os.Exit(2)
	}
	keys, err := pushgw.LoadKeys(*keysDir)
	if err != nil {
		fail("keys", "err", err)
	}

	providers := map[string]pushgw.Provider{}
	if *apnsKey != "" {
		pem, err := os.ReadFile(*apnsKey)
		if err != nil {
			fail("APNs key", "err", err)
		}
		p, err := pushgw.NewAPNs(pushgw.APNsConfig{KeyPEM: pem, KeyID: *apnsKeyID, TeamID: *apnsTeam, Topics: splitList(*apnsTopics), AllowSandbox: *apnsSandbox})
		if err != nil {
			fail("APNs", "err", err)
		}
		providers[dearpost.PushPlatformAPNs] = p
	}
	if *fcmCreds != "" {
		creds, err := os.ReadFile(*fcmCreds)
		if err != nil {
			fail("FCM credentials", "err", err)
		}
		p, err := pushgw.NewFCM(pushgw.FCMConfig{CredentialsJSON: creds, Apps: splitList(*fcmApps)})
		if err != nil {
			fail("FCM", "err", err)
		}
		providers[dearpost.PushPlatformFCM] = p
	}
	if len(providers) == 0 {
		fail("configure -apns-key or -fcm-credentials (or both)")
	}

	if *dataDir == "" {
		*dataDir = *keysDir
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		fail("data directory", "err", err)
	}
	var offices pushgw.OfficeStore // nil: in memory only
	officeDB, err := openOfficeStore(filepath.Join(*dataDir, "offices.db"), log)
	switch {
	case errors.Is(err, pushgw.ErrOfficeDBInUse):
		fail("another gateway process uses this -data directory; give each process its own", "err", err)
	case err != nil:
		log.Error("the store of known post offices cannot be opened; check that the -data directory and offices.db are readable and writable by the gateway. Until then the keys are kept in memory only", "err", err)
	default:
		offices = officeDB
		defer officeDB.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	directory, err := openDirectory(ctx, *dirURL, *dirKeys, *dataDir, log)
	if err != nil {
		fail("post office directory", "err", err)
	}

	// The gateway keeps only the keys of post offices (pushgw); the
	// resolver's own cache just absorbs a burst.
	resolver := &office.Resolver{
		Client:     discoveryClient(peers, *lookupWait),
		Overrides:  peers,
		CacheFor:   time.Minute,
		Now:        time.Now,
		MaxEntries: 256,
	}
	gw, err := pushgw.New(pushgw.Config{
		URL:                        *publicURL,
		Keys:                       keys,
		Resolver:                   resolver,
		Providers:                  providers,
		Logger:                     log,
		Window:                     *window,
		SendConcurrency:            *concurrency,
		OfficeSignalsPerHour:       float64(*officeRate),
		OfficeRegistrationsPerHour: float64(*officeRegs),
		MaxOfficeRequests:          *officeReqs,
		OfficeRequestsPerHour:      float64(*officeChecks),
		OfficeRequestBurst:         max(1, *officeChecks/30),
		MaxVerifies:                *maxVerifies,
		MaxOfficeRegistrations:     *officeRegReq,
		NonceQuota:                 *nonceQuota,
		Offices:                    offices,
		MaxOffices:                 *maxOffices,
		MaxOfficesPerDomain:        *maxPerDomain,
		ClientIPHeader:             *clientHeader,
		TrustedProxies:             trusted,
		BlockedOffices:             splitList(*blocked),
		Directory:                  directory,
		NewOfficeLookups:           *lookupsNew,
		KnownOfficeLookups:         *lookupsKnown,
		RefetchLookups:             *lookupsAgain,
		OfficeLookupSeconds:        float64(*officeSecs),
		PeerLookups:                *lookupsPeer,
		NewOfficesPerHour:          float64(*newOffices),
		NewOfficeBurst:             *newBurst,
		FailedLookupsPerHour:       float64(*failLookups),
		NewOfficesPerDomain:        float64(*newPerDomain),
		NetworkLookupsPerHour:      float64(*netLookups),
		NetworkLookupBurst:         *netBurst,
		FailedLookupCost:           *failCost,
		LookupTimeout:              *lookupWait,
	})
	if err != nil {
		fail("start", "err", err)
	}

	ran := make(chan struct{})
	go func() {
		gw.Run(ctx)
		close(ran)
	}()

	// No access log: the gateway does not record IP addresses.
	srv := &http.Server{
		Addr:              *listen,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	errc := make(chan error, 2)
	// Reached directly, the gateway bounds connections and TLS handshakes
	// itself; behind a reverse proxy, the proxy does.
	limits := pushgw.ListenerLimits{MaxConns: *maxConns, MaxNetConns: *maxNetConns, MaxHandshakes: *maxHands, MaxNetHandshakes: *maxNetHands}
	serve := func(s *http.Server, tlsConfig *tls.Config) {
		addr := s.Addr
		if addr == "" {
			addr = ":http"
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			fail("listen", "addr", s.Addr, "err", err)
		}
		if !*acme && !*direct {
			go func() { errc <- s.Serve(ln) }()
			return
		}
		gl := pushgw.NewListener(ln, tlsConfig, limits)
		s.ConnContext = gl.ConnContext
		go func() { errc <- s.Serve(gl) }()
	}
	var challenges *http.Server
	if *acme {
		u, err := url.Parse(*publicURL)
		if err != nil || u.Hostname() == "" {
			fail("-acme needs a -url with a host name")
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(u.Hostname()),
			Cache:      autocert.DirCache(*keysDir + "/acme"),
		}
		srv.Addr = ":443"
		srv.TLSConfig = &tls.Config{GetCertificate: m.GetCertificate, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1", "acme-tls/1"}}
		challenges = &http.Server{
			Addr:              ":80",
			Handler:           m.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       time.Minute,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		}
		serve(challenges, nil)
		serve(srv, srv.TLSConfig)
	} else {
		serve(srv, nil)
	}
	platforms := make([]string, 0, len(providers))
	for p := range providers {
		platforms = append(platforms, p)
	}
	log.Info("push gateway started", "url", *publicURL, "platforms", strings.Join(platforms, ","), "key", dearpost.B64(keys.Public().Fingerprint()))

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("serve", "err", err)
		}
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if challenges != nil {
		challenges.Shutdown(shutdown)
	}
	srv.Shutdown(shutdown)
	<-ran
	if err := gw.SaveOffices(); err != nil {
		log.Error("saving known post offices", "err", err)
	}
}

// openDirectory returns the post office directory, kept as directory.cbor in
// dataDir, or nil if none is set. One flag without the other is a mistake,
// and so is a key file that cannot be read: the gateway does not start,
// rather than drop the notices of every post office unnoticed.
func openDirectory(ctx context.Context, url, keysFile, dataDir string, log *slog.Logger) (*pushgw.Directory, error) {
	switch {
	case url == "" && keysFile == "":
		log.Warn("no post office directory is set (-directory-url and -directory-keys): no post office can show a notice, not even a security warning to an app that is closed; they wake apps as usual")
		return nil, nil
	case url == "" || keysFile == "":
		return nil, errors.New("-directory-url and -directory-keys go together")
	}
	keys, err := client.ReadDirectoryKeys(keysFile)
	if err != nil {
		return nil, err
	}
	return pushgw.OpenDirectory(ctx, pushgw.DirectoryConfig{URL: url, Keys: keys, File: filepath.Join(dataDir, "directory.cbor"), Logger: log})
}

// openOfficeStore opens offices.db. It is a cache of public keys, so a file
// that is damaged is moved aside, for a look later, and a new one started.
// Any other error, such as a missing permission, is returned: the file may
// be fine.
func openOfficeStore(path string, log *slog.Logger) (*pushgw.OfficeDB, error) {
	db, err := pushgw.OpenOfficeDB(path)
	if !errors.Is(err, pushgw.ErrOfficeDBCorrupt) {
		return db, err
	}
	aside := fmt.Sprintf("%s.broken-%d", path, time.Now().Unix())
	log.Error("the store of known post offices is damaged; it is moved aside and a new one started", "err", err, "moved_to", aside)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Rename(path+suffix, aside+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return pushgw.OpenOfficeDB(path)
}

// checkExposure refuses settings under which the limits per connecting
// address cannot work. Behind a reverse proxy every request comes from the
// proxy's address, so without the header all post offices would share one
// limit; the header is believed only from the proxies named, since anyone
// else could set it.
func checkExposure(acme, direct bool, clientHeader string, trusted []netip.Prefix) error {
	switch {
	case (acme || direct) && clientHeader != "":
		return errors.New("-client-ip-header is only for a gateway behind a reverse proxy: without one, any client could set the header")
	case !acme && !direct && clientHeader == "":
		return errors.New("behind a reverse proxy, set -client-ip-header to the header in which it passes the client's address, and -trusted-proxies to its address; if clients connect to this port directly, set -direct")
	case clientHeader != "" && len(trusted) == 0:
		return errors.New("-client-ip-header needs -trusted-proxies: the addresses of the reverse proxies that set it")
	case clientHeader == "" && len(trusted) > 0:
		return errors.New("-trusted-proxies is used only with -client-ip-header")
	}
	return nil
}

// checkBursts refuses limits whose bursts, which the gateway derives from
// them, would be too small for each name under a private suffix to get a
// part of them (pushgw.New checks the bursts themselves).
func checkBursts(officeChecks, newPerDomain int) error {
	switch {
	case officeChecks < 120:
		return errors.New("-office-requests-per-hour must be at least 120: its burst, a thirtieth of it, must be at least 4, so that each name under a private suffix gets a part of it")
	case newPerDomain < 24:
		return errors.New("-new-offices-per-domain must be at least 24: its burst, a sixth of it, must be at least 4, so that each name under a private suffix gets a part of it")
	}
	return nil
}

// parsePrefixes reads a comma-separated list of addresses and CIDR ranges.
func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, v := range splitList(s) {
		if p, err := netip.ParsePrefix(v); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("-trusted-proxies: %q is neither an address nor a CIDR range", v)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// discoveryClient fetches post office descriptors. Anyone can make the
// gateway look up a domain by signing a request with it, so lookups go only
// to public addresses, except to the post offices the operator named with
// -peer, and redirects are not followed.
func discoveryClient(peers map[string]string, timeout time.Duration) *http.Client {
	open := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	guarded := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second, Control: publicOnly}
	named := map[string]bool{}
	for _, u := range peers {
		if hp := hostPort(u); hp != "" {
			named[hp] = true
		}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if named[addr] {
					return open.DialContext(ctx, network, addr)
				}
				return guarded.DialContext(ctx, network, addr)
			},
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: 3 * time.Second,
			MaxIdleConns:          256,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// hostPort returns the host:port a URL is dialled at.
func hostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// publicOnly refuses connections to addresses that are not public.
func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if !publicAddr(ip.Unmap()) {
		return errors.New("pushgateway: post office on a non-public address")
	}
	return nil
}

// notPublic lists the special-purpose ranges of the IANA IPv4 and IPv6
// registries (RFC 6890 and later) that are not plain global unicast, and the
// IPv4 ranges reserved for the future. Post offices are never there; a lookup
// that resolves into one is someone pointing the gateway at internal or
// unusual networks. A few anycast services inside these ranges are reachable
// but host no post offices.
var notPublic = prefixes(
	// IPv4
	"0.0.0.0/8",       // this network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // shared address space (carrier-grade NAT)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link local
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // 6to4 relay anycast (deprecated)
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, and the limited broadcast address
	// IPv6
	"::/128",         // unspecified
	"::1/128",        // loopback
	"::/96",          // IPv4-compatible (deprecated)
	"64:ff9b:1::/48", // local-use IPv4/IPv6 translation
	"100::/64",       // discard only
	"2001::/23",      // IETF protocol assignments: Teredo, benchmarking, ORCHID
	"2001:db8::/32",  // documentation
	"2002::/16",      // 6to4
	"3fff::/20",      // documentation
	"5f00::/16",      // segment routing SIDs
	"fc00::/7",       // unique local
	"fe80::/10",      // link local
	"ff00::/8",       // multicast
)

var (
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
	nat64          = netip.MustParsePrefix("64:ff9b::/96")
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// publicAddr reports whether ip is a public unicast address. IPv4-mapped
// addresses must be unmapped first.
func publicAddr(ip netip.Addr) bool {
	if nat64.Contains(ip) {
		// An IPv4 address behind NAT64: judge the IPv4 address.
		b := ip.As16()
		return publicAddr(netip.AddrFrom4([4]byte(b[12:])))
	}
	if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && !globalUnicast6.Contains(ip) {
		return false // only 2000::/3 is allocated for global unicast
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
