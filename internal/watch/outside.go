package watch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// look does the checks of every round.
func (w *Watcher) look(ctx context.Context) []Result {
	ctx, cancel := context.WithTimeout(ctx, 3*requestTime)
	defer cancel()
	var (
		mu  sync.Mutex
		out []Result
		wg  sync.WaitGroup
	)
	take := func(rs ...Result) { mu.Lock(); defer mu.Unlock(); out = append(out, rs...) }
	for _, s := range w.cfg.Servers {
		wg.Go(func() { take(w.lookAt(ctx, s)...) })
	}
	if w.cfg.Inside != nil {
		wg.Go(func() { take(w.lookInside(ctx)...) })
	}
	wg.Wait()
	// A server that does not answer may be this one's own network.
	if w.st.Tracks.unsettled(checkNetwork, w.cfg.Server) || slices.ContainsFunc(out, func(r Result) bool { return r.Check == checkServer && r.Outcome == Fail }) {
		r, _ := w.lookOutside(ctx)
		out = append(out, r)
	}
	return out
}

// answered reports whether the other side said anything at all.
func answered(err error) bool {
	var (
		verify *tls.CertificateVerificationError
		ue     *url.Error
		dns    *net.DNSError
	)
	return err == nil || errors.As(err, &verify) || !errors.As(err, &ue) && !errors.As(err, &dns)
}

// certificateError reports whether a request failed over the certificate.
func certificateError(err error) bool {
	var verify *tls.CertificateVerificationError
	return errors.As(err, &verify)
}

// lookAt looks at a server from outside.
func (w *Watcher) lookAt(ctx context.Context, s Server) []Result {
	type seen struct {
		check  string
		detail string // empty: fine
		err    error  // of the connection, if there was no answer
	}
	var (
		mu    sync.Mutex
		all   []seen
		ends  = map[string]time.Time{}
		wg    sync.WaitGroup
		known = w.dir.get()
	)
	take := func(check, detail string, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil && certificateError(err) {
			check = checkCertificate
		}
		if answered(err) {
			err = nil
		}
		all = append(all, seen{check, detail, err})
	}
	for _, u := range s.Sites {
		wg.Go(func() {
			host := hostOf(u)
			resp, err := w.request(ctx, http.MethodHead, u, nil)
			if err != nil {
				take(checkSite, seenError(host, err), err)
				return
			}
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
			resp.Body.Close()
			if end, ok := leafOf(resp.TLS); ok {
				mu.Lock()
				ends[host] = end
				mu.Unlock()
			}
			if resp.StatusCode >= 400 {
				take(checkSite, seenStatus(host, resp.StatusCode), nil)
				return
			}
			take(checkSite, "", nil)
		})
	}
	for _, domain := range s.Domains {
		wg.Go(func() {
			c := client.New("", nil)
			c.HTTP, c.Now, c.Resolver = w.http, w.now, w.resolver
			ctx, cancel := context.WithTimeout(ctx, requestTime)
			defer cancel()
			d, err := c.Descriptor(ctx, domain)
			switch {
			case err != nil:
				take(checkOffice, seenError(domain, err), err)
			case !keyListed(known, domain, d.DomainKey):
				take(checkOffice, seenKey(domain), nil)
			case strings.TrimRight(d.API, "/") != s.API:
				take(checkOffice, seenAPI(domain, d.API), nil)
			default:
				take(checkOffice, "", nil)
			}
		})
	}
	if s.Push != "" {
		wg.Go(func() { detail, err := w.lookAtPush(ctx, s); take(checkPush, detail, err) })
	}
	if w.letters != nil {
		if b := w.letters.of(s.Name); b != nil && b.due(w.now(), w.st.Tracks.unsettled(checkLookup, s.Name) || w.st.Tracks.unsettled(checkLog, s.Name)) {
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(ctx, requestTime)
				defer cancel()
				check, detail, err := b.lookup(ctx, w.now(), time.Duration(w.cfg.Limits.HeadAge), s.Log)
				take(check, detail, err)
				if check == checkLog {
					take(checkLookup, "", nil)
				} else if detail == "" {
					take(checkLog, "", nil)
				}
			})
		}
	}
	wg.Wait()

	out := []Result{}
	any, first := false, ""
	for _, r := range all {
		any = any || r.err == nil
		if r.err != nil && (first == "" || r.check == checkSite) {
			first = r.detail
		}
	}
	server := Result{Check: checkServer, Server: s.Name}
	if !any {
		server.Outcome, server.Detail = Fail, first
	}
	out = append(out, server)
	for _, r := range all {
		o := OK
		if r.detail != "" {
			o = Fail
		}
		out = append(out, Result{Check: r.check, Server: s.Name, Outcome: o, Detail: r.detail})
	}
	least := -1
	for host, end := range ends {
		left := end.Sub(w.now())
		days := int(left / (24 * time.Hour))
		if least < 0 || days < least {
			least = max(days, 0)
		}
		r := Result{Check: checkCertificate, Server: s.Name}
		if days < w.cfg.Limits.CertificateDays {
			r.Outcome, r.Detail = Fail, seenCertificate(host, left, w.desk.w.date(end))
		}
		out = append(out, r)
	}
	if least >= 0 {
		w.noteCert(s.Name, least)
	}
	slices.SortStableFunc(out, func(a, b Result) int { return strings.Compare(a.Detail, b.Detail) })
	return merge(out)
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return u
	}
	return p.Host
}

func (w *Watcher) request(ctx context.Context, method, u string, h http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dearpost-watch")
	for k, v := range h {
		req.Header[k] = v
	}
	return w.http.Do(req)
}

// get reads a small answer whole.
func (w *Watcher) get(ctx context.Context, u string, h http.Header, limit int64) (*http.Response, []byte, error) {
	resp, err := w.request(ctx, http.MethodGet, u, h)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("an answer of more than %d bytes", limit)
	}
	return resp, data, err
}

func keyListed(d *dearpost.Directory, domain string, key dearpost.HybridPublicKey) bool {
	if d == nil {
		return true
	}
	o, ok := kt.DirectoryOf(d).Office(domain)
	return !ok || bytes.Equal(o.DomainKeyFingerprint, key.Fingerprint())
}

// lookAtPush checks what the push gateway says about itself: the key that
// the apps pin signed it.
func (w *Watcher) lookAtPush(ctx context.Context, s Server) (string, error) {
	host := hostOf(s.Push)
	resp, data, err := w.get(ctx, strings.TrimRight(s.Push, "/")+"/v0/descriptor", nil, 64<<10)
	if err != nil {
		return seenError(host, err), err
	}
	if resp.StatusCode != http.StatusOK {
		return seenStatus(host, resp.StatusCode), nil
	}
	var d dearpost.PushGatewayDescriptor
	if err := dearpost.Unmarshal(data, &d); err != nil {
		return host + ": " + seenBadAnswer, nil
	}
	if err := d.Verify(w.now()); err != nil {
		return host + ": " + err.Error(), nil
	}
	if s.PushKey != "" && !strings.EqualFold(hex.EncodeToString(d.SignKey.Fingerprint()), s.PushKey) {
		return host + ": " + seenPushKey, nil
	}
	return "", nil
}

// lookOutside asks hosts that have nothing to do with ours, all at once.
// It returns whether this server has a network, and by how much its clock
// is ahead of theirs.
func (w *Watcher) lookOutside(ctx context.Context) (Result, *time.Duration) {
	var (
		mu      sync.Mutex
		offsets []time.Duration
		reached int
		wg      sync.WaitGroup
	)
	for _, u := range w.cfg.Outside {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, requestTime)
			defer cancel()
			sent := w.now()
			// Nothing to them says what asks.
			resp, err := w.request(ctx, http.MethodHead, u, http.Header{"User-Agent": {""}})
			if err != nil {
				if certificateError(err) {
					mu.Lock() // it answered; with a wrong clock no certificate is valid
					defer mu.Unlock()
					reached++
				}
				return
			}
			resp.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			reached++
			if at, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
				mid := sent.Add(w.now().Sub(sent) / 2)
				offsets = append(offsets, mid.Sub(at.Add(500*time.Millisecond)))
			}
		})
	}
	wg.Wait()
	r := Result{Check: checkNetwork, Server: w.cfg.Server}
	if n := len(w.cfg.Outside); 2*reached < n {
		r.Outcome, r.Detail = Fail, seenOutside(n-reached, n)
	}
	if len(offsets) == 0 {
		return r, nil
	}
	slices.Sort(offsets)
	return r, &offsets[len(offsets)/2]
}

// checkClock compares the clock with those of hosts outside.
func (w *Watcher) checkClock(ctx context.Context, _ time.Time) []Result {
	network, offset := w.lookOutside(ctx)
	r := Result{Check: checkClock, Server: w.cfg.Server, Rare: true}
	switch {
	case offset == nil:
		r.Outcome = Unknown
	case offset.Abs() > time.Duration(w.cfg.Limits.ClockOffset):
		r.Outcome, r.Detail = Fail, seenClock(*offset)
	}
	return []Result{network, r}
}

// checkMail asks the MX of the domains whether it takes ordinary email
// over an encrypted connection.
func (w *Watcher) checkMail(ctx context.Context, _ time.Time) []Result {
	var out []Result
	for _, s := range w.cfg.Servers {
		if len(s.Mail) == 0 {
			continue
		}
		r := Result{Check: checkMail, Server: s.Name, Rare: true}
		asked := map[string]string{}
		var details []string
		for _, domain := range s.Mail {
			mxs, err := w.mx(ctx, domain+".")
			if len(mxs) == 0 {
				if err == nil {
					err = &net.DNSError{Err: "no MX", Name: domain, IsNotFound: true}
				}
				details = append(details, seenError(domain, err))
				continue
			}
			host := strings.TrimSuffix(mxs[0].Host, ".")
			detail, done := asked[host]
			if !done {
				detail = w.askMX(ctx, host)
				asked[host] = detail
				if detail != "" {
					details = append(details, detail)
				}
			}
		}
		if len(details) > 0 {
			r.Outcome, r.Detail = Fail, strings.Join(details, "; ")
		}
		out = append(out, r)
	}
	return out
}

func (w *Watcher) askMX(ctx context.Context, host string) string {
	d := net.Dialer{Timeout: requestTime}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, w.smtpPort))
	if err != nil {
		return seenError(host, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * requestTime))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return seenError(host, err)
	}
	self, _ := os.Hostname()
	if self == "" || !strings.Contains(self, ".") {
		self = "[127.0.0.1]"
	}
	if err := c.Hello(self); err != nil {
		return seenError(host, err)
	}
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return host + ": " + seenNoSTARTTLS
	}
	// Mail servers take any certificate of an MX, so its name is not
	// checked, but one that has ended is worth a word.
	if err := c.StartTLS(&tls.Config{ServerName: host, InsecureSkipVerify: true}); err != nil {
		return seenError(host, err)
	}
	if cs, ok := c.TLSConnectionState(); ok {
		if end, ok := leafOf(&cs); ok && end.Before(w.now()) {
			return seenError(host, x509.CertificateInvalidError{Reason: x509.Expired})
		}
	}
	c.Quit()
	return ""
}

// directory is the signed directory of post offices as it was last fetched.
type directory struct {
	mu   sync.Mutex // guards held; the rest is for checkDirectory only
	held *dearpost.Directory
	etag string
	// served is the one that is served: held may be newer, if the server
	// went back to an older one.
	served *dearpost.ConfirmedDirectory
}

// Said so long before the directory no longer counts as the newest, and
// before its validity ends: a new one is signed by hand.
const (
	directoryFreshLeft = 14 * 24 * time.Hour
	directoryValidLeft = 45 * 24 * time.Hour
)

func (d *directory) get() *dearpost.Directory { d.mu.Lock(); defer d.mu.Unlock(); return d.held }

// keep takes a directory that is newer than the one it has.
func (d *directory) keep(got *dearpost.Directory) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held != nil && got.Issued <= d.held.Issued {
		return false
	}
	d.held = got
	return true
}

func (d *directory) load(path string, keys []dearpost.HybridPublicKey) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	// A file of an older version has another form: the first look fetches
	// it again.
	if got, err := dearpost.ParseConfirmedDirectory(data); err == nil && got.VerifySignatures(keys) == nil {
		d.held = got.Directory
	}
}

// checkDirectory fetches the directory if it changed, and looks at how long
// it still counts.
func (w *Watcher) checkDirectory(ctx context.Context, now time.Time) []Result {
	r := Result{Check: checkDirectory, Server: w.cfg.Directory.Server, Rare: true}
	if detail := w.fetchDirectory(ctx, now); detail != "" {
		r.Outcome, r.Detail = Fail, detail
	}
	return []Result{r}
}

func (w *Watcher) fetchDirectory(ctx context.Context, now time.Time) string {
	d, host := &w.dir, hostOf(w.cfg.Directory.URL)
	h := http.Header{}
	if d.etag != "" {
		h.Set("If-None-Match", d.etag)
	}
	resp, data, err := w.get(ctx, w.cfg.Directory.URL, h, dearpost.MaxConfirmedDirectorySize)
	switch {
	case err != nil:
		return seenError(host, err)
	case resp.StatusCode == http.StatusNotModified:
	case resp.StatusCode != http.StatusOK:
		return seenStatus(host, resp.StatusCode)
	default:
		got, err := dearpost.AcceptDirectory(data, w.keys, now, nil)
		if errors.Is(err, dearpost.ErrDirectoryExpired) { // its signatures are good; directoryEnds tells the rest
			got, err = dearpost.ParseConfirmedDirectory(data)
		}
		if err != nil {
			return host + ": " + err.Error()
		}
		if d.keep(got.Directory) {
			if err := saveFile(w.path(directoryFile), data, 0o600); err != nil {
				w.log.Warn("the directory cannot be saved", "err", err)
			}
		}
		d.etag, d.served = resp.Header.Get("ETag"), got
	}
	return w.directoryEnds(d.served, now)
}

// directoryEnds says what is missing for the directory to go on counting:
// confirmations, or new signatures.
func (w *Watcher) directoryEnds(d *dearpost.ConfirmedDirectory, now time.Time) string {
	var out []string
	if left := time.Unix(int64(d.FreshUntil(now)), 0).Sub(now); left < directoryFreshLeft {
		confirmed := map[string]time.Duration{} // how long ago
		for _, c := range dearpost.NewestConfirmations(d.Confirmations, now) {
			if by, ok := d.Confirmer(c.Key); ok {
				confirmed[by.Domain] = now.Sub(time.Unix(int64(c.Time), 0))
			}
		}
		var late []string
		for _, domain := range d.ConfirmedBy {
			if ago, ok := confirmed[domain]; !ok {
				late = append(late, seenNeverConfirmed(domain))
			} else if dearpost.DirectoryFreshFor-ago < directoryFreshLeft {
				late = append(late, seenNotConfirmed(domain, ago))
			}
		}
		if len(late) > 0 { // else its validity ends: below
			out = append(out, seenDirectoryStale(left, late))
		}
	}
	end := time.Unix(int64(d.ValidUntil), 0)
	if left := end.Sub(now); left < directoryValidLeft {
		out = append(out, seenDirectoryEnds(left, w.desk.w.date(end)))
	}
	return strings.Join(out, "; ")
}
