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
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/DearPost/postoffice/internal/office"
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

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func main() {
	peers := peerFlag{}
	var (
		domains      = flag.String("domains", env("DEARPOST_DOMAINS", ""), "comma-separated domains served by this office; the first is primary")
		api          = flag.String("api", env("DEARPOST_API", ""), "public base URL of the API, e.g. https://post.example.org")
		listen       = flag.String("listen", env("DEARPOST_LISTEN", ":8080"), "HTTP listen address (behind a reverse proxy)")
		data         = flag.String("data", env("DEARPOST_DATA", "/var/lib/dearpost"), "data directory")
		cache        = flag.String("cache", env("DEARPOST_CACHE", "5GiB"), "envelope cache size, e.g. 500MiB or 5GiB")
		registration = flag.String("registration", env("DEARPOST_REGISTRATION", office.RegistrationClosed), "closed or open")
		reserved     = flag.String("reserved-file", env("DEARPOST_RESERVED_FILE", ""), "file with extra reserved names, one per line")
		push         = flag.String("push-gateway", env("DEARPOST_PUSH_GATEWAY", ""), "push gateway URL announced to clients")
		acme         = flag.Bool("acme", env("DEARPOST_ACME", "") == "1", "serve HTTPS on :443 with Let's Encrypt certificates for -domains and the -api host")
	)
	flag.Var(peers, "peer", "domain=url: reach the post office of domain at url (private networks and tests); repeatable")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *domains == "" || *api == "" {
		fmt.Fprintln(os.Stderr, "postoffice: -domains and -api are required")
		flag.Usage()
		os.Exit(2)
	}
	cacheBytes, err := parseSize(*cache)
	if err != nil {
		fmt.Fprintln(os.Stderr, "postoffice: -cache:", err)
		os.Exit(2)
	}
	o, err := office.New(office.Config{
		Domains:      strings.Split(*domains, ","),
		APIBase:      strings.TrimRight(*api, "/"),
		DataDir:      *data,
		CacheBytes:   cacheBytes,
		Registration: *registration,
		ReservedFile: *reserved,
		PushGateway:  *push,
		Peers:        peers,
		Logger:       log,
	})
	if err != nil {
		log.Error("start", "err", err)
		os.Exit(1)
	}
	defer o.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go o.Run(ctx)

	// No access log: the office does not record IP addresses.
	srv := &http.Server{
		Addr:              *listen,
		Handler:           o.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          nil,
	}
	errc := make(chan error, 2)
	if *acme {
		hosts := strings.Split(*domains, ",")
		if h := apiHost(*api); h != "" {
			hosts = append(hosts, h)
		}
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(hosts...),
			Cache:      autocert.DirCache(*data + "/acme"),
		}
		srv.Addr = ":443"
		srv.TLSConfig = &tls.Config{GetCertificate: m.GetCertificate, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1", "acme-tls/1"}}
		go func() { errc <- http.ListenAndServe(":80", m.HTTPHandler(nil)) }()
		go func() { errc <- srv.ListenAndServeTLS("", "") }()
	} else {
		go func() { errc <- srv.ListenAndServe() }()
	}
	log.Info("post office started", "domains", *domains, "api", *api, "cache_bytes", cacheBytes, "registration", *registration)

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("serve", "err", err)
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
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
