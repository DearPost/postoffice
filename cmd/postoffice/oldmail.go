package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/office"
	"github.com/DearPost/postoffice/internal/smtpd"
)

// oldMailFlags configure old email (PROTOCOL.md, section 12).
type oldMailFlags struct {
	smtpListen, smtpHostname, smtpCert, smtpKey string
	lmtpListen, policyListen, socketmapListen   string
	milterListen                                string
	trusted                                     string
	domains, ownSenders, postmaster             string
	frontMailboxes                              string
	maxSize, memory                             string
	bulkRules, inviteBase, lmtpNextHop          string
	authServID                                  string
	policyConns, socketmapConns, milterConns    int
	printHeaderChecks                           bool

	// Set by config.
	maxBytes int64
	budget   *smtpd.Budget
}

// register adds the old email flags to fs; env and envInt read their
// DEARPOST_* defaults.
func (f *oldMailFlags) register(fs *flag.FlagSet, env func(name, def string) string, envInt func(name string, def int) int) {
	fs.StringVar(&f.smtpListen, "smtp-listen", env("DEARPOST_SMTP_LISTEN", ""), "built-in SMTP receiver for old email, e.g. :25 (needs -oldmail-postmaster)")
	fs.StringVar(&f.smtpHostname, "smtp-hostname", env("DEARPOST_SMTP_HOSTNAME", ""), "host name in the SMTP greeting and Received fields; default: the primary domain")
	fs.StringVar(&f.smtpCert, "smtp-tls-cert", env("DEARPOST_SMTP_TLS_CERT", ""), "PEM certificate chain for STARTTLS; reloaded when the file changes")
	fs.StringVar(&f.smtpKey, "smtp-tls-key", env("DEARPOST_SMTP_TLS_KEY", ""), "PEM private key for STARTTLS")
	fs.StringVar(&f.lmtpListen, "lmtp-listen", env("DEARPOST_LMTP_LISTEN", ""), "LMTP for a front mail server: host:port or unix:/path")
	fs.StringVar(&f.policyListen, "policy-listen", env("DEARPOST_POLICY_LISTEN", ""), "Postfix policy delegation server: host:port or unix:/path")
	fs.StringVar(&f.socketmapListen, "socketmap-listen", env("DEARPOST_SOCKETMAP_LISTEN", ""), "Postfix socketmap server: host:port or unix:/path")
	fs.StringVar(&f.milterListen, "milter-listen", env("DEARPOST_MILTER_LISTEN", ""), "Postfix milter that refuses at the end of data, before queueing: host:port or unix:/path")
	fs.IntVar(&f.milterConns, "milter-max-conns", envInt("DEARPOST_MILTER_MAX_CONNS", 0), "milter connections at the same time; default 256, the front mail server keeps one per SMTP session")
	fs.StringVar(&f.trusted, "trusted", env("DEARPOST_TRUSTED", "127.0.0.0/8,::1/128"), "networks allowed on the LMTP, policy, milter and socketmap listeners; empty: unix sockets only")
	fs.IntVar(&f.policyConns, "policy-max-conns", envInt("DEARPOST_POLICY_MAX_CONNS", 0), "policy connections at the same time; default 256, the front mail server keeps one per smtpd process")
	fs.IntVar(&f.socketmapConns, "socketmap-max-conns", envInt("DEARPOST_SOCKETMAP_MAX_CONNS", 0), "socketmap connections at the same time; default 256")
	fs.StringVar(&f.domains, "oldmail-domains", env("DEARPOST_OLDMAIL_DOMAINS", ""), "domains whose MX leads here; default: all served domains if -smtp-listen or -lmtp-listen is set, otherwise none; none: no old email")
	fs.StringVar(&f.frontMailboxes, "oldmail-front-mailboxes", env("DEARPOST_OLDMAIL_FRONT_MAILBOXES", ""), "addresses whose ordinary mailbox stays on the front mail server also when they are DearPost addresses")
	fs.StringVar(&f.ownSenders, "oldmail-own-senders", env("DEARPOST_OLDMAIL_OWN_SENDERS", ""), "domains that also send ordinary email from mailboxes of the front mail server")
	fs.StringVar(&f.postmaster, "oldmail-postmaster", env("DEARPOST_OLDMAIL_POSTMASTER", ""), "DearPost address that receives mail for postmaster@, abuse@ and the other role addresses; at another office it must be -service-address, and mail is forwarded there sealed")
	fs.StringVar(&f.maxSize, "oldmail-max-size", env("DEARPOST_OLDMAIL_MAX_SIZE", "25MiB"), "largest old email accepted")
	fs.StringVar(&f.memory, "oldmail-memory", env("DEARPOST_OLDMAIL_MEMORY", "256MiB"), "memory for old email being received and sealed, all connections together; at least five times -oldmail-max-size")
	fs.StringVar(&f.bulkRules, "bulk-rules", env("DEARPOST_BULK_RULES", ""), "file with extra signs of mass mail")
	fs.StringVar(&f.inviteBase, "invite-base", env("DEARPOST_INVITE_BASE", ""), "prefix of invitation links in refusals; default https://dearpost.app/invite")
	fs.StringVar(&f.lmtpNextHop, "lmtp-nexthop", env("DEARPOST_LMTP_NEXTHOP", ""), "Postfix transport for DearPost addresses given by the socketmap, e.g. lmtp:inet:127.0.0.1:2424")
	fs.StringVar(&f.authServID, "oldmail-authserv-id", env("DEARPOST_OLDMAIL_AUTHSERV_ID", ""), "authserv-id of the Authentication-Results field the front mail server adds; with it, old email it could not hand over for 3 days is bounced to senders that field shows genuine; empty: never bounced")
	fs.BoolVar(&f.printHeaderChecks, "print-header-checks", false, "print Postfix header_checks that refuse mass mail, and exit")
}

// lowerList is a comma-separated list of domains in lower case.
func lowerList(s string) []string {
	out := splitList(s)
	for i := range out {
		out[i] = strings.ToLower(out[i])
	}
	return out
}

func (f *oldMailFlags) config(domains string) (office.OldMailConfig, error) {
	rules, err := office.LoadBulkRules(f.bulkRules)
	if err != nil {
		return office.OldMailConfig{}, err
	}
	maxSize, err := parseSize(f.maxSize)
	if err != nil {
		return office.OldMailConfig{}, fmt.Errorf("-oldmail-max-size: %w", err)
	}
	memory, err := parseSize(f.memory)
	if err != nil {
		return office.OldMailConfig{}, fmt.Errorf("-oldmail-memory: %w", err)
	}
	// Receiving and sealing have budgets of their own; together they must
	// hold one message of the largest size being received and sealed.
	receive, seal, err := office.OldMailMemory(memory, maxSize)
	if err != nil {
		return office.OldMailConfig{}, fmt.Errorf("-oldmail-memory: %w", err)
	}
	f.maxBytes, f.budget = maxSize, receive
	c := office.OldMailConfig{
		OwnSenders:      lowerList(f.ownSenders),
		FrontMailboxes:  lowerList(f.frontMailboxes),
		Postmaster:      f.postmaster,
		InviteBase:      f.inviteBase,
		Bulk:            rules,
		LMTPNextHop:     f.lmtpNextHop,
		AuthServID:      strings.ToLower(strings.TrimSpace(f.authServID)),
		MaxMessageBytes: maxSize,
		Memory:          receive,
		SealMemory:      seal,
	}
	switch f.domains {
	case "":
		// Without a receiver no old email arrives, and clients must not be
		// told that it does (section 9.9).
		if f.smtpListen != "" || f.lmtpListen != "" {
			c.Domains = lowerList(domains)
		}
	case "none":
	default:
		c.Domains = lowerList(f.domains)
	}
	if f.smtpListen != "" && f.postmaster == "" {
		return c, errors.New("-smtp-listen needs -oldmail-postmaster: a mail domain must take mail for postmaster (RFC 5321, section 4.5.1)")
	}
	if (f.smtpCert == "") != (f.smtpKey == "") {
		return c, errors.New("-smtp-tls-cert and -smtp-tls-key go together")
	}
	return c, nil
}

// mailServers are the running old email listeners.
type mailServers struct {
	errc  chan error
	stops []func(context.Context) error
}

func (m *mailServers) shutdown(ctx context.Context) {
	var wg sync.WaitGroup
	for _, stop := range m.stops {
		wg.Add(1)
		go func() { defer wg.Done(); stop(ctx) }()
	}
	wg.Wait()
}

func (f *oldMailFlags) start(o *office.Office, primary string, log *slog.Logger) (*mailServers, error) {
	m := &mailServers{errc: make(chan error, 5)}
	trusted, err := parsePrefixes(f.trusted)
	if err != nil {
		return nil, err
	}
	maxSize, budget := f.maxBytes, f.budget
	host := f.smtpHostname
	if host == "" {
		host = primary
	}
	serve := func(name, addr string, srv interface {
		Serve(net.Listener) error
		Shutdown(context.Context) error
	}) error {
		ln, err := listen(addr)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		m.stops = append(m.stops, srv.Shutdown)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, smtpd.ErrServerClosed) {
				m.errc <- fmt.Errorf("%s: %w", name, err)
			}
		}()
		log.Info("listening", "service", name, "addr", addr)
		return nil
	}
	if f.smtpListen != "" {
		var tlsCfg *tls.Config
		if f.smtpCert != "" {
			r, err := newCertReloader(f.smtpCert, f.smtpKey)
			if err != nil {
				return nil, err
			}
			tlsCfg = &tls.Config{GetCertificate: r.get, MinVersion: tls.VersionTLS12}
		}
		srv, err := smtpd.NewServer(smtpd.Config{Mode: smtpd.SMTP, Hostname: host, TLS: tlsCfg, Backend: o.OldMailBackend(), Memory: budget, MaxMessageBytes: maxSize})
		if err != nil {
			return nil, err
		}
		if err := serve("smtp", f.smtpListen, srv); err != nil {
			return nil, err
		}
	}
	if f.lmtpListen != "" {
		srv, err := smtpd.NewServer(smtpd.Config{Mode: smtpd.LMTP, Hostname: host, Backend: o.OldMailBackend(), Memory: budget, MaxMessageBytes: maxSize, Trusted: trusted})
		if err != nil {
			return nil, err
		}
		if err := serve("lmtp", f.lmtpListen, srv); err != nil {
			return nil, err
		}
	}
	if f.policyListen != "" {
		srv, err := smtpd.NewPolicyServer(smtpd.PolicyConfig{Handler: o.PolicyHandler(), Trusted: trusted, MaxConns: f.policyConns})
		if err != nil {
			return nil, err
		}
		if err := serve("policy", f.policyListen, srv); err != nil {
			return nil, err
		}
	}
	if f.milterListen != "" {
		srv, err := smtpd.NewMilterServer(smtpd.MilterConfig{Handler: o.MilterHandler(), Abort: o.MilterAbort(), Trusted: trusted, MaxConns: f.milterConns, Memory: budget})
		if err != nil {
			return nil, err
		}
		if err := serve("milter", f.milterListen, srv); err != nil {
			return nil, err
		}
	}
	if f.socketmapListen != "" {
		srv, err := smtpd.NewSocketmapServer(smtpd.SocketmapConfig{Handler: o.SocketmapHandler(), Trusted: trusted, MaxConns: f.socketmapConns})
		if err != nil {
			return nil, err
		}
		if err := serve("socketmap", f.socketmapListen, srv); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range splitList(s) {
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("-trusted: %w", err)
		}
		out = append(out, pr.Masked())
	}
	return out, nil
}

// listen opens host:port or unix:/path. A unix socket is readable and
// writable by the owner and group only; put the front mail server in the
// group.
func listen(addr string) (net.Listener, error) {
	path, ok := strings.CutPrefix(addr, "unix:")
	if !ok {
		return net.Listen("tcp", addr)
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		os.Remove(path) // left over from a previous run
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// certReloader serves a certificate from PEM files and reloads it when the
// files change, so renewed certificates apply without a restart.
type certReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	modTime           time.Time
	checked           time.Time
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) load() error {
	fi, err := os.Stat(r.certFile)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	r.cert, r.modTime = &cert, fi.ModTime()
	return nil
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.checked) > time.Minute {
		r.checked = time.Now()
		if fi, err := os.Stat(r.certFile); err == nil && !fi.ModTime().Equal(r.modTime) {
			if err := r.load(); err != nil {
				slog.Warn("reload STARTTLS certificate", "err", err) // keep the old one
			}
		}
	}
	return r.cert, nil
}
