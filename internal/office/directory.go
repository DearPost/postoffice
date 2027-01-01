package office

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// The directory of post offices (PROTOCOL.md, section 15). An office that
// was given the public directory keys holds the newest directory it has
// seen, from its operator's file or from a post office the directory names
// as a confirmer, and answers GET /v0/directory with it. If the directory
// names this office too, it confirms it every 7 days (section 15.6).
//
// Nothing here may cost anyone a letter: a file or a kept copy that does
// not count is logged and left alone, and what other post offices answer is
// bounded, checked by the directory keys and fetched apart from the rest.

// How often the office looks at the file and at its own confirmation, and
// how often it asks the other confirmers: soon after the directory
// changed, so that a majority has confirmed it within the hour. Variables
// for tests.
var (
	directoryLookEvery = time.Minute
	directoryAskEvery  = time.Hour
	directoryAskSoon   = time.Minute
)

// directoryQuiet is how many times in a row a confirmer may fail before
// that is worth a warning: about a day.
const directoryQuiet = 24

// An app asks for the directory once a day, and many people may share one
// address behind a carrier's NAT: if a fifth of the apps ask in the busiest
// hour, this is enough for 30,000 devices behind one address. Past it an
// app goes by the copy it has and asks again later. An answer comes from
// memory and is the same for all, so it costs no more than its bytes.
const (
	directoryPerHour  = 6000
	directoryBurst    = 1000
	directoryNetworks = 100_000
)

const directoryPath = "/v0/directory"

// directory is the directory an office holds.
type directory struct {
	o    *Office
	keys []dearpost.HybridPublicKey // of which two must have signed
	file string                     // the operator's, looked at again and again; may be empty

	held    atomic.Pointer[heldDirectory] // nil: none yet
	changed chan struct{}                 // the file brought a newer one

	mu      sync.Mutex // one change of held at a time
	unsaved bool       // held is not in the database yet
	saveErr string     // the failure to store it that was logged

	// Only for lookAtFile: the file that was read, and why the one there
	// now was refused.
	read    [sha256.Size]byte
	refused string

	quiet map[string]int // only for ask: failures in a row of each confirmer
}

// heldDirectory is a directory with the confirmations that count, and the
// answer to a request for it.
type heldDirectory struct {
	*dearpost.ConfirmedDirectory
	answer []byte
	etag   string
}

// openDirectory reads the directory kept in the database and the
// operator's file. It returns nil for an office without directory keys,
// which holds no directory.
func (o *Office) openDirectory(ctx context.Context) *directory {
	if len(o.cfg.DirectoryKeys) == 0 {
		return nil
	}
	d := &directory{o: o, keys: o.cfg.DirectoryKeys, file: o.cfg.DirectoryFile, changed: make(chan struct{}, 1), quiet: map[string]int{}}
	kept, err := o.store.OpenDirectory(ctx)
	if err == nil && kept != nil {
		// It was checked when it was taken, also against the time. It
		// goes on holding after its validity ended: what comes next must
		// be newer.
		var got *dearpost.ConfirmedDirectory
		if got, err = dearpost.ParseConfirmedDirectory(kept); err == nil {
			err = got.VerifySignatures(d.keys)
		}
		if err == nil {
			d.take(ctx, got)
		}
	}
	if err != nil {
		o.log.Error("the post office directory kept in the database cannot be used; the office goes on with the file and with what the other post offices have", "err", err)
	}
	d.look(ctx)
	return d
}

// run keeps the directory the newest until ctx is done.
func (d *directory) run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { d.askLoop(ctx) })
	t := time.NewTicker(directoryLookEvery)
	defer t.Stop()
	for ctx.Err() == nil {
		d.look(ctx)
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
	wg.Wait()
}

func (d *directory) askLoop(ctx context.Context) {
	wait := directoryAskSoon
	for {
		// An eighth more or less, so that post offices do not ask in step.
		t := time.NewTimer(wait*7/8 + randomWithin(wait/4))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-d.changed:
			t.Stop()
			wait = directoryAskSoon
		case <-t.C:
			if wait = directoryAskEvery; d.ask(ctx) {
				wait = directoryAskSoon
			}
		}
	}
}

// look reads the file if it changed, and confirms the directory held if
// that is due.
func (d *directory) look(ctx context.Context) {
	if d.file != "" && d.lookAtFile(ctx) {
		select {
		case d.changed <- struct{}{}:
		default:
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if held := d.held.Load(); held != nil {
		d.hold(ctx, held.Directory, held.Confirmations)
	}
}

// lookAtFile reads the operator's file if it is not the one read before,
// and reports whether it brought a newer directory. A file that is refused
// is read again every time: it may have been half written, or the clock
// was wrong.
func (d *directory) lookAtFile(ctx context.Context) bool {
	data, err := readUpTo(d.file, dearpost.MaxConfirmedDirectorySize)
	sum := sha256.Sum256(data)
	if err == nil && sum == d.read {
		return false
	}
	var got *dearpost.ConfirmedDirectory
	if err == nil {
		got, err = d.acceptFile(data)
	}
	held := d.held.Load()
	if err == nil && held != nil && got.Issued == held.Issued && !bytes.Equal(got.Digest(), held.Digest()) {
		err = errors.New("it is not the directory the office holds, but was issued in the same second: issue it anew")
	}
	if err != nil {
		if d.refused != err.Error() {
			d.refused = err.Error()
			d.o.log.Error("the directory file is refused; the office goes on with the directory it has, if any", "file", d.file, "err", err)
		}
		return false
	}
	d.read, d.refused = sum, ""
	if held != nil && got.Issued < held.Issued {
		d.o.log.Info("the directory file changes nothing: the office holds a newer directory", "file", d.file, "issued", unixTime(got.Issued), "held", unixTime(held.Issued))
		return false
	}
	return d.take(ctx, got)
}

// readUpTo reads a file of at most limit bytes, and one byte more of a
// larger one.
func readUpTo(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

// acceptFile checks a directory as it was signed or, with confirmations, as
// a post office answers it.
func (d *directory) acceptFile(data []byte) (*dearpost.ConfirmedDirectory, error) {
	signed, err := dearpost.ParseDirectory(data)
	if err != nil {
		if got, aerr := d.accept(data); !errors.Is(aerr, dearpost.ErrDirectoryInvalid) {
			return got, aerr
		}
		return nil, err
	}
	c, err := signed.WithConfirmations()
	if err != nil {
		return nil, err
	}
	return d.accept(c.Answer())
}

// accept checks a directory from outside by the rules of section 15.3, but
// for the one that it must be newer than the one held, which take looks at.
func (d *directory) accept(data []byte) (*dearpost.ConfirmedDirectory, error) {
	return dearpost.AcceptDirectory(data, d.keys, d.o.cfg.Now(), nil)
}

// take offers the office a directory that was checked, and reports whether
// it took its place because it is newer. Of the same directory it takes the
// confirmations that are newer.
func (d *directory) take(ctx context.Context, got *dearpost.ConfirmedDirectory) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	held := d.held.Load()
	if held == nil || got.Issued > held.Issued {
		d.hold(ctx, got.Directory, got.Confirmations)
		d.o.log.Info("post office directory", "issued", unixTime(got.Issued), "valid_until", unixTime(got.ValidUntil), "offices", len(got.Offices))
		return true
	}
	if bytes.Equal(got.Digest(), held.Digest()) {
		d.hold(ctx, held.Directory, slices.Concat(held.Confirmations, got.Confirmations))
	}
	return false
}

// hold makes dir the directory of the office, with the newest confirmation
// of each confirmer that counts now and, if this office is one and it is
// due, a new one of its own. One from the future, signed while a clock was
// wrong, does not count, wherever it was kept. Called with mu held.
func (d *directory) hold(ctx context.Context, dir *dearpost.Directory, cs []dearpost.DirectoryConfirmation) {
	now := d.o.cfg.Now()
	cs = dearpost.NewestConfirmations(dir.Confirmed(cs...), now)
	own := d.o.key.Public().Fingerprint()
	i := slices.IndexFunc(cs, func(c dearpost.DirectoryConfirmation) bool { return bytes.Equal(c.Key, own) })
	if i < 0 || dearpost.DueConfirmation(cs[i].Time, now) {
		c, err := dearpost.ConfirmDirectory(dir, d.o.key, now)
		switch {
		case err == nil && i < 0:
			cs = append(cs, c)
		case err == nil:
			cs[i] = c
		case !errors.Is(err, dearpost.ErrDirectoryConfirmer) && dir.CheckTime(now) == nil:
			d.o.log.Error("the post office directory cannot be confirmed", "err", err)
		}
	}
	next, err := dir.WithConfirmations(cs...)
	if err != nil {
		d.o.log.Error("the post office directory cannot be encoded", "err", err)
		return
	}
	answer := next.Answer()
	if held := d.held.Load(); held == nil || !bytes.Equal(held.answer, answer) {
		d.held.Store(&heldDirectory{next, answer, fmt.Sprintf(`"%x"`, sha256.Sum256(answer))})
		d.unsaved = true
	}
	if !d.unsaved {
		return
	}
	switch err := d.o.store.PutDirectory(ctx, answer); {
	case err == nil:
		d.unsaved, d.saveErr = false, ""
	case ctx.Err() == nil && d.saveErr != err.Error():
		d.saveErr = err.Error()
		d.o.log.Error("the post office directory cannot be stored; it is tried again every minute", "err", err)
	}
}

// ask asks the other confirmers of the directory for theirs, all at once,
// so that one that hangs holds up no other, and reports whether one of them
// had a newer directory.
func (d *directory) ask(ctx context.Context) (newer bool) {
	held := d.held.Load()
	if held == nil {
		return false
	}
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		failed = map[string]error{}
	)
	for _, domain := range held.ConfirmedBy {
		if d.o.isLocal(domain) {
			continue
		}
		wg.Go(func() {
			got, err := d.fetch(ctx, domain)
			took := err == nil && d.take(ctx, got)
			mu.Lock()
			defer mu.Unlock()
			newer = newer || took
			if err != nil {
				failed[domain] = err
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return false
	}
	maps.DeleteFunc(d.quiet, func(domain string, _ int) bool { return failed[domain] == nil })
	for domain, err := range failed {
		d.quiet[domain]++
		if d.quiet[domain] == directoryQuiet {
			d.o.log.Warn("a post office that confirms the directory has shown none that counts for about a day", "domain", domain, "err", err)
		} else {
			d.o.log.Debug("no directory from a post office that confirms it", "domain", domain, "err", err)
		}
	}
	return newer
}

// fetch asks the post office of domain for the directory it holds.
func (d *directory) fetch(ctx context.Context, domain string) (*dearpost.ConfirmedDirectory, error) {
	ctx, cancel := context.WithTimeout(ctx, fedTimeout)
	defer cancel()
	ans, err := d.o.ktFed.call(ctx, domain, outbound{method: http.MethodGet, path: directoryPath, public: true, limit: dearpost.MaxConfirmedDirectorySize})
	if err != nil {
		return nil, err
	}
	defer ans.release()
	if ans.status != http.StatusOK {
		return nil, fmt.Errorf("answer %d", ans.status)
	}
	return d.accept(ans.data)
}

func unixTime(t uint64) string { return time.Unix(int64(t), 0).UTC().Format(time.RFC3339) }

// handleDirectory answers anyone with the directory and its confirmations
// (section 15.3), from memory. Apps ask with the ETag of their copy, so
// most are told that nothing changed.
func (o *Office) handleDirectory(w http.ResponseWriter, r *http.Request) {
	if ok, wait := o.directoryLimit.allow(o.clientAddr(r), o.cfg.Now()); !ok {
		o.metrics.hitLimit("directory")
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	var held *heldDirectory
	if o.directory != nil {
		held = o.directory.held.Load()
	}
	if held == nil {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNotFound, "this post office holds no directory")
		return
	}
	w.Header().Set("ETag", held.etag)
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(int(directoryMaxAge/time.Second)))
	if etagMatches(r.Header.Values("If-None-Match"), held.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeRaw(w, http.StatusOK, held.answer)
}

// directoryMaxAge is how long a cache between the office and an app may
// answer with a directory.
const directoryMaxAge = 5 * time.Minute

// etagMatches compares If-None-Match with an ETag, as weak tags (RFC 9110,
// section 13.1.2): a proxy that compresses makes a strong one weak.
func etagMatches(header []string, etag string) bool {
	for t := range strings.SplitSeq(strings.Join(header, ","), ",") {
		if t = strings.TrimSpace(t); t == "*" || strings.TrimPrefix(t, "W/") == etag {
			return true
		}
	}
	return false
}
