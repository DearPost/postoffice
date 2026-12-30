package watch

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/conformance"
	"github.com/DearPost/protocol/go/dearpost"
)

const (
	// MaxPause is the longest pause: one that nobody ends ends by itself.
	MaxPause = 15 * time.Minute
	// requestTime bounds each request of a round.
	requestTime = 10 * time.Second

	stateFile     = "state.json"
	pauseFile     = "pause"
	directoryFile = "directory.cbor"
)

// Watcher looks at the servers and keeps what it found.
type Watcher struct {
	cfg  *Config
	log  *slog.Logger
	http *http.Client
	now  func() time.Time
	// Seams for tests: how the domains are resolved, how full a file
	// system is, and whether slow checks are waited for.
	resolver  *net.Resolver
	srv       conformance.Resolver
	mx        func(ctx context.Context, domain string) ([]*net.MX, error)
	smtpPort  string
	usage     func(path string) (usage, error)
	conformTo time.Duration
	wait      bool

	secret, serveSecret *secret
	keys                []dearpost.HybridPublicKey // of the directory
	letters             *letterbox

	mu   sync.Mutex // guards desk, st, pending, started
	desk *desk
	st   *State

	jobs      []*job
	pending   []Result
	running   sync.WaitGroup
	reviewing bool

	dir    directory
	office metricsWindow
	boxes  containersSeen
	facts  ServerFacts
	near   *http.Client // for nginx on this server
	proc   string       // /proc, or a test's
	kills  killed
	// Open apps, as the office said in this round.
	streams int
	// What the limits refused: those of the office, of the firewall and
	// nginx as the helper counts them, and of nginx itself.
	officeRefused, frontRefused, webRefused refusals
	refusedNow                              map[string]int // in this round, for the week
	certs                                   map[string]int
	mailed                                  mailer
	noPeer                                  string // why the last fetch failed
}

// job is a check that is done less often than every round, beside it.
type job struct {
	name         string
	every, retry time.Duration
	next         time.Time
	busy         bool
	run          func(ctx context.Context, now time.Time) []Result
}

// New makes a watcher from its configuration and the state it left.
func New(cfg *Config, log *slog.Logger) (*Watcher, error) {
	w := &Watcher{
		cfg: cfg, log: log, now: time.Now, usage: diskUsage, mx: net.DefaultResolver.LookupMX, srv: net.DefaultResolver, smtpPort: "25",
		http: watchHTTP(), near: &http.Client{Timeout: requestTime}, proc: "/proc",
	}
	st, err := loadState(filepath.Join(cfg.StateDir, stateFile))
	if err != nil {
		log.Error("the state cannot be read; starting without it", "err", err)
	}
	w.st, w.desk = st, newDesk(cfg, st)
	if cfg.Peer != nil {
		if w.secret, err = readSecret(cfg.Peer.Secret); err != nil {
			return nil, err
		}
	}
	if cfg.Serve != nil {
		if w.serveSecret, err = readSecret(cfg.Serve.Secret); err != nil {
			return nil, err
		}
	}
	if cfg.Mail != nil {
		if w.mailed, err = newMailer(cfg.Mail, cfg.Server); err != nil {
			return nil, err
		}
	}
	if cfg.Directory.URL != "" {
		if w.keys, err = client.ReadDirectoryKeys(cfg.Directory.Keys); err != nil {
			return nil, err
		}
		w.dir.load(filepath.Join(cfg.StateDir, directoryFile), w.keys)
	}
	if cfg.Letters != "" {
		if w.letters, err = openLetterbox(cfg); err != nil {
			return nil, err
		}
		w.use(w.letters)
	}
	w.plan()
	return w, nil
}

// watchHTTP keeps connections only for the requests of one round: the next
// round makes new ones, which show the certificate the server has then.
func watchHTTP() *http.Client {
	c := client.DefaultHTTP()
	t := c.Transport.(*http.Transport)
	t.TLSHandshakeTimeout, t.ResponseHeaderTimeout = requestTime, requestTime
	t.IdleConnTimeout = 15 * time.Second
	t.MaxIdleConnsPerHost = 4
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// plan makes the jobs beside the rounds.
func (w *Watcher) plan() {
	w.jobs = append(w.jobs, &job{name: "clock", every: 10 * time.Minute, retry: 3 * time.Minute, run: w.checkClock})
	if w.cfg.Directory.URL != "" {
		w.jobs = append(w.jobs, &job{name: "directory", every: time.Hour, retry: 5 * time.Minute, run: w.checkDirectory})
	}
	if slices.ContainsFunc(w.cfg.Servers, func(s Server) bool { return len(s.Mail) > 0 }) {
		w.jobs = append(w.jobs, &job{name: "mail", every: 10 * time.Minute, retry: time.Minute, run: w.checkMail})
	}
	if w.cfg.SendLetters {
		w.jobs = append(w.jobs, &job{name: "letters", every: time.Duration(w.cfg.LettersEvery), retry: 3 * time.Minute, run: w.checkLetters})
	}
}

// Run looks around until ctx is done, about every Config.Every, with up to
// a sixth of it more or less, so that the watchers do not ask in step.
func (w *Watcher) Run(ctx context.Context) error {
	if w.cfg.Serve != nil {
		ln, err := net.Listen("tcp", w.cfg.Serve.Listen)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: w.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second,
			MaxHeaderBytes: 8 << 10, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)}
		defer srv.Close()
		go func() {
			if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				w.log.Error("serve", "err", err)
			}
		}()
	}
	w.log.Info("watching", "server", w.cfg.Server, "writes", w.cfg.Mail != nil)
	for {
		w.Round(ctx)
		every := time.Duration(w.cfg.Every)
		next := every - every/6 + rand.N(every/3)
		select {
		case <-ctx.Done():
			w.running.Wait()
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.st.save(w.path(stateFile))
		case <-time.After(next):
		}
	}
}

func (w *Watcher) path(name string) string { return filepath.Join(w.cfg.StateDir, name) }

// Round does one round: it looks, takes what the jobs beside it found,
// fetches the other watcher's report, and writes if there is something to
// say.
func (w *Watcher) Round(ctx context.Context) {
	in := round{Paused: w.paused()}
	if !in.Paused {
		var wg sync.WaitGroup
		wg.Go(func() { in.Fetched = w.fetch(ctx) })
		in.Results = w.look(ctx)
		wg.Wait()
		if ctx.Err() != nil {
			return // what a stopping watcher saw says nothing
		}
		w.start(ctx)
		if w.wait {
			w.running.Wait()
		}
	}
	w.mu.Lock()
	in.Results = append(in.Results, w.pending...)
	w.pending = nil
	if w.cfg.Peer != nil && !in.Paused {
		r := Result{Check: checkWatcher, Server: w.cfg.Peer.Name}
		switch f := in.Fetched; {
		case f == nil:
			r.Outcome = Fail
		case f.Round.IsZero() || f.Now.Sub(f.Round) > maxGap:
			r.Outcome, r.Detail = Fail, seenStandstill
		}
		in.Results = append(in.Results, r)
	}
	if w.cfg.Serve != nil && !in.Paused {
		in.Results = append(in.Results, w.askedLately())
	}
	depend(in.Results, w.cfg.Server)
	w.facts.Full = w.st.Highs.list(w.now())
	in.Refused, w.refusedNow = w.refusedNow, nil
	facts := w.facts
	w.st.Facts = &facts
	if len(w.certs) > 0 {
		w.st.CertDays = w.certs
	}
	w.desk.step(w.now(), in)
	if err := w.st.save(w.path(stateFile)); err != nil {
		w.log.Error("the state cannot be saved", "err", err)
	}
	w.mu.Unlock()
	if !in.Paused {
		w.sendOutbox(ctx)
	}
}

// askedLately tells whether the watcher that writes still comes.
func (w *Watcher) askedLately() Result {
	r := Result{Check: checkWatcher, Server: w.cfg.Serve.Peer}
	switch since := w.now().Sub(w.st.Asked); {
	case w.st.Asked.IsZero():
		r.Outcome = Unknown // it has not begun yet
	case since > maxGap:
		r.Outcome, r.Detail = Fail, seenSilentPeer
	}
	return r
}

// start starts the jobs that are due.
func (w *Watcher) start(ctx context.Context) {
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, j := range w.jobs {
		if j.busy || now.Before(j.next) {
			continue
		}
		j.busy = true
		w.running.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			results := j.run(ctx, now)
			failed := slices.ContainsFunc(results, func(r Result) bool { return r.Outcome != OK })
			w.mu.Lock()
			defer w.mu.Unlock()
			j.busy, j.next = false, now.Add(j.every)
			if failed {
				j.next = now.Add(j.retry)
			}
			if ctx.Err() == nil {
				w.pending = append(w.pending, results...)
			}
		})
	}
	if w.cfg.Review == nil || w.reviewing || now.Sub(w.st.ReviewedAt) < reviewEvery || w.st.Tracks.unsettled(checkNetwork, w.cfg.Server) {
		return
	}
	if len(w.others()) == 0 {
		w.st.Reviewed = nil
		return
	}
	w.reviewing = true
	w.running.Go(func() {
		w.review(ctx)
		w.mu.Lock()
		defer w.mu.Unlock()
		w.reviewing = false
	})
}

// depend takes back what a failure deeper down explains, so that one cause
// is one problem: a server that does not answer has no post office, no
// site and no log either, and a watcher without a network says nothing
// about anybody else.
func depend(results []Result, self string) {
	failed := map[string]bool{}
	for _, r := range results {
		if r.Outcome == Fail {
			failed[key(r.Check, r.Server)] = true
		}
	}
	anyOffice, anyLog := false, false
	for k := range failed {
		anyLog = anyLog || strings.HasPrefix(k, checkLog+"@")
		anyOffice = anyOffice || strings.HasPrefix(k, checkOffice+"@") || strings.HasPrefix(k, checkServer+"@") || strings.HasPrefix(k, checkLookup+"@")
	}
	alone := failed[key(checkNetwork, self)]
	for i := range results {
		r := &results[i]
		has := func(check string) bool { return failed[key(check, r.Server)] }
		unknown := false
		switch r.Check {
		case checkServer, checkWatcher:
			unknown = alone || r.Check == checkWatcher && has(checkServer)
		case checkSite, checkCertificate, checkMail, checkDirectory, checkPush, checkOffice:
			unknown = alone || has(checkServer) || r.Check == checkOffice && has(checkContainer)
		case checkLookup, checkLog:
			unknown = alone || has(checkServer) || has(checkOffice)
		case checkLetters:
			// Clients refuse to write by a log that has stopped.
			unknown = alone || anyOffice || r.Outcome == Fail && anyLog
		case checkMetrics:
			unknown = has(checkOffice) || has(checkContainer)
		case checkRefusals:
			// Whatever it did not take while it stood still came again.
			unknown = r.Outcome == Fail && (has(checkOffice) || has(checkContainer))
		}
		if unknown {
			r.Outcome, r.Detail = Unknown, ""
		}
	}
}

// Pause keeps the watcher of a state directory quiet for d, at most
// MaxPause: for a restart that is meant.
func Pause(stateDir string, now time.Time, d time.Duration) (time.Time, error) {
	until := now.Add(min(d, MaxPause))
	path := filepath.Join(stateDir, pauseFile)
	if err := os.WriteFile(path, []byte(strconv.FormatInt(until.Unix(), 10)+"\n"), 0o644); err != nil {
		return until, err
	}
	return until, os.Chmod(path, 0o644) // the watcher reads it, whoever wrote it
}

// Resume ends a pause.
func Resume(stateDir string) error {
	err := os.Remove(filepath.Join(stateDir, pauseFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// paused reports whether a pause lasts. A file that names a time further
// off than a pause may last is none: its clock was wrong.
func (w *Watcher) paused() bool {
	data, err := os.ReadFile(w.path(pauseFile))
	if err != nil {
		return false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return false
	}
	left := time.Unix(n, 0).Sub(w.now())
	return left > 0 && left <= MaxPause+time.Minute
}

// certDays keeps the days left of the certificate of a server that ends
// first.
func (w *Watcher) noteCert(server string, days int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.certs == nil {
		w.certs = map[string]int{}
	}
	w.certs[server] = days
}

func leafOf(s *tls.ConnectionState) (time.Time, bool) {
	if s == nil || len(s.PeerCertificates) == 0 {
		return time.Time{}, false
	}
	return s.PeerCertificates[0].NotAfter, true
}
