// Command postoffice runs a DearPost post office.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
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
	opts.log = log
	if _, deprecated := pushGateways(opts.push, opts.pushOld); deprecated {
		log.Warn("-push-gateway and DEARPOST_PUSH_GATEWAY are deprecated; use -push-gateways or DEARPOST_PUSH_GATEWAYS")
	}
	cfg, err := opts.config()
	if err != nil {
		fmt.Fprintln(os.Stderr, "postoffice:", err)
		os.Exit(2)
	}
	cfg.Logger = log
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
		log.Error("start", "err", err)
		os.Exit(1)
	}
	defer o.Close()
	domains, api, acme, data := opts.domains, opts.api, opts.acme, opts.data
	cacheBytes, registration := cfg.CacheBytes, cfg.Registration

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		o.Run(ctx)
	}()

	// No access log: the office does not record IP addresses.
	srv := &http.Server{
		Addr:              opts.listen,
		Handler:           o.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// The server's own error log names client addresses (TLS
		// handshake errors); the office records none.
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	errc := make(chan error, 2)
	if acme {
		hosts := strings.Split(domains, ",")
		if h := apiHost(api); h != "" {
			hosts = append(hosts, h)
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(hosts...),
			Cache:      autocert.DirCache(data + "/acme"),
		}
		srv.Addr = ":443"
		srv.TLSConfig = &tls.Config{GetCertificate: m.GetCertificate, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1", "acme-tls/1"}}
		go func() { errc <- http.ListenAndServe(":80", m.HTTPHandler(nil)) }()
		go func() { errc <- srv.ListenAndServeTLS("", "") }()
	} else {
		go func() { errc <- srv.ListenAndServe() }()
	}
	log.Info("post office started", "domains", domains, "api", api, "cache_bytes", cacheBytes, "registration", registration)

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("serve", "err", err)
		}
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
	<-runDone // the database is closed after the background work stopped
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
