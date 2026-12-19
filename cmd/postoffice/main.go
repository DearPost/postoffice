// Command postoffice runs a DearPost post office.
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
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/DearPost/postoffice/internal/office"
	"github.com/DearPost/postoffice/internal/resolver"
)

type peerFlag map[string]string

func (p peerFlag) String() string { return fmt.Sprint(map[string]string(p)) }
func (p peerFlag) Set(v string) error {
	d, u, ok := strings.Cut(v, "=")
	if !ok {
		return errors.New("want domain=url")
	}
	p[strings.ToLower(d)] = u
	return nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "grant-name" {
		if err := grantName(os.Args[2:], os.Getenv, os.Stdout, time.Now()); err != nil {
			fmt.Fprintln(os.Stderr, "postoffice grant-name:", err)
			os.Exit(2)
		}
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	opts, err := parseFlags(os.Args[1:], os.Getenv)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "postoffice:", err)
		fmt.Fprintln(os.Stderr, "run postoffice -h for the flags")
		os.Exit(2)
	}
	if opts.om.printHeaderChecks {
		rules, err := office.LoadBulkRules(opts.om.bulkRules)
		if err != nil {
			fmt.Fprintln(os.Stderr, "postoffice:", err)
			os.Exit(2)
		}
		fmt.Print(rules.HeaderChecks())
		return
	}
	opts.log = log
	if err := run(opts, log); err != nil {
		fmt.Fprintln(os.Stderr, "postoffice:", err)
		os.Exit(1)
	}
}

func run(opts *options, log *slog.Logger) error {
	if _, deprecated := pushGateways(opts.push, opts.pushOld); deprecated {
		log.Warn("-push-gateway and DEARPOST_PUSH_GATEWAY are deprecated; use -push-gateways or DEARPOST_PUSH_GATEWAYS")
	}
	cfg, err := opts.config()
	if err != nil {
		return err
	}
	cfg.Logger = log
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	if cfg.Registration == office.RegistrationOpen {
		fmt.Fprint(os.Stderr, openWarning)
		log.Warn("registration is OPEN: anyone can create addresses here without an app, a device or an account")
	}
	if opts.dnsInsecure {
		log.Warn("-dns-resolver-insecure: the DNS resolver is reached in plaintext; anyone on the path can make a hosted domain pass to another owner")
	}
	if cfg.DNS == nil {
		log.Warn("no -dns-resolver: hosted domains are never suspended, brought back by the post office's checks or passed to another owner")
	} else {
		if conf, err := os.ReadFile("/etc/resolv.conf"); err == nil {
			for _, ns := range resolvConfServers(string(conf)) {
				if resolver.SameServer(ns, opts.dnsResolver) {
					log.Warn("the counting DNS resolver is also this host's resolver (/etc/resolv.conf): anything on the host, and the lookups a claimant causes unless -dns-lookup-resolver is set, go to it; give the host another resolver")
				}
			}
		}
		probe, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		if !cfg.DNS.Counts(probe) {
			log.Error("the counting DNS resolver is not shown to validate DNSSEC and keep nothing in its cache (no AD bit on the root zone, a root SOA TTL above 0, a name that does not exist answered without the AD bit or with an SOA TTL above 0, no SERVFAIL for -dns-resolver-broken-name, or the root name servers out of reach over TCP); hosted domains are neither suspended, brought back nor passed to another owner until it is")
		}
		cancel()
	}
	o, err := office.New(cfg)
	if err != nil {
		return err
	}
	if opts.restored {
		// Before serving: one-time prekeys handed out after the copy was
		// made would otherwise go out a second time.
		n, err := o.ForgetOneTimePrekeys(context.Background())
		if err != nil {
			o.Close()
			return fmt.Errorf("forget one-time prekeys: %w", err)
		}
		log.Info("restored database: one-time prekeys deleted", "count", n)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(office.SoftMemoryLimit(cfg.MemoryBytes))
	}
	addr := opts.listen
	if opts.acme {
		addr = ":443"
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		o.Close()
		return err
	}
	l = office.LimitListener(l, opts.netConns, cfg.TrustedProxies)
	mail, err := opts.om.start(o, splitList(opts.domains)[0], log)
	if err != nil {
		l.Close()
		o.Close()
		return fmt.Errorf("old email: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	bg, stopBG := context.WithCancel(context.Background())
	bgDone := make(chan struct{})
	go func() {
		defer close(bgDone)
		o.Run(bg)
	}()

	// No access log: the office does not record IP addresses.
	// Bodies are read under deadlines of their own (minimum rates), and
	// streams and large responses would not fit one ReadTimeout or
	// WriteTimeout, so the server bounds only headers and idle time.
	srv := &http.Server{
		Addr:              addr,
		Handler:           o.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		// The server's own error log names client addresses (TLS
		// handshake errors); the office records none.
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	srv.RegisterOnShutdown(o.Drain)
	servers := []*http.Server{srv}
	errc := make(chan error, 4)
	if opts.acme {
		hosts := splitList(opts.domains)
		if h := apiHost(opts.api); h != "" {
			hosts = append(hosts, h)
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(hosts...),
			Cache:      autocert.DirCache(opts.data + "/acme"),
		}
		srv.TLSConfig = &tls.Config{GetCertificate: m.GetCertificate, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1", "acme-tls/1"}}
		redirect := &http.Server{Addr: ":80", Handler: m.HTTPHandler(nil), ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
			ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)}
		servers = append(servers, redirect)
		go func() { errc <- redirect.ListenAndServe() }()
		go func() { errc <- srv.ServeTLS(l, "", "") }()
	} else {
		go func() { errc <- srv.Serve(l) }()
	}
	if opts.metricsListen != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /metrics", o.MetricsHandler())
		mux.Handle("GET /healthz", o.Handler())
		mux.Handle("GET /readyz", o.Handler())
		ms := &http.Server{Addr: opts.metricsListen, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
			ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)}
		servers = append(servers, ms)
		go func() { errc <- ms.ListenAndServe() }()
	}
	log.Info("post office started", "domains", opts.domains, "api", opts.api, "cache_bytes", cfg.CacheBytes, "registration", cfg.Registration)

	var serveErr error
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			serveErr = fmt.Errorf("serve: %w", err)
		}
	case err := <-mail.errc:
		serveErr = fmt.Errorf("old email: %w", err)
	}
	// Graceful stop: report not ready, stop accepting, close streams so
	// devices reconnect later, let requests in flight finish their writes,
	// stop background work, then close the store.
	log.Info("shutting down")
	o.Drain()
	shutdown, cancel := context.WithTimeout(context.Background(), opts.drainTimeout)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(shutdown); err != nil {
			log.Warn("http shutdown", "err", err)
		}
	}
	mail.shutdown(shutdown)
	if err := o.Shutdown(shutdown); err != nil {
		log.Warn("stream shutdown", "err", err)
	}
	stopBG()
	<-bgDone // the database is closed after the background work stopped
	if err := o.Close(); err != nil {
		return errors.Join(serveErr, fmt.Errorf("close: %w", err))
	}
	log.Info("stopped")
	return serveErr
}

// pushGateways merges -push-gateways with the deprecated -push-gateway, so
// an existing deployment keeps its push signals.
func pushGateways(list, deprecated string) ([]string, bool) {
	out := splitList(list)
	old := splitList(deprecated)
	for _, g := range old {
		if !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out, len(old) > 0
}

func apiHost(api string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(api, "https://"), "http://")
	if i := strings.IndexAny(s, ":/"); i >= 0 {
		s = s[:i]
	}
	return s
}

func parseSize(s string) (int64, error) {
	units := []struct {
		suffix string
		mul    int64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"B", 1}}
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			var n int64
			if _, err := fmt.Sscanf(strings.TrimSuffix(s, u.suffix), "%d", &n); err != nil || n <= 0 {
				return 0, fmt.Errorf("bad size %q", s)
			}
			return n * u.mul, nil
		}
	}
	var n int64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n <= 0 {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return n, nil
}
