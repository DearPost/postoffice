package pushgw

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// The sender turns one signal for one handle into at most one push
// (PROTOCOL.md, section 11.5). It answers at once with what happened, so the
// post office keeps the signal in its own durable outbox until it is sent
// and the gateway holds nothing that a restart could lose.
//
// In memory it keeps, under keyed hashes and never the tokens themselves:
//
//   - the time of the last push per post office and device, so a device
//     gets at most one push per window from each post office however many
//     letters arrive (the window is per post office so that one office
//     cannot learn from the answers when another office woke the device);
//   - tokens the push service reported as unregistered, so handles for them
//     are refused without asking the push service again;
//   - when each post office last showed each notice on a device
//     (allowNotice).
//
// All are bounded; when one is full, older entries make room. Sends
// to each push service run with bounded concurrency, shared fairly among
// registrable domains (fairSlots): one may hold only a share of the slots,
// and have waiting what its signal requests carry (sender.slot), waiting
// domains get freed slots in turn, however many signals each has waiting,
// and once new domains hold a quarter, freed slots go to established ones
// first, so neither a few busy post offices nor many new domains can hold
// up everyone else. A signal that cannot get a slot in time is answered
// "later". A circuit breaker per app and environment stops calling a push
// service that keeps failing, and answers "later" with a growing delay
// until a probe goes through.

// Stats counts what the gateway did. It holds no identifiers.
type Stats struct {
	Sent, Gone, Later, Failed, Busy atomic.Int64
	// Unserved: signals for an app or platform this gateway is not
	// configured for (now). OtherMaster: handles made with another master
	// secret. BreakerOpen: signals answered "later" without a call because
	// the push service keeps failing.
	Unserved, OtherMaster, BreakerOpen atomic.Int64
	// SigChecks: request signatures checked, one per key tried.
	SigChecks atomic.Int64
	// Pushes to tokens no push service accepted yet: refused within the
	// budget of their registrable domain (UnprovenRefused) or because too
	// many of its last ones were invalid (CutRefused), and found invalid by
	// the push service (UnprovenInvalid).
	UnprovenRefused, CutRefused, UnprovenInvalid atomic.Int64
	// Notices a person could see, sent, and those sent as ordinary signals:
	// above the bound of allowNotice, or asked for by a post office that
	// the directory does not list.
	Notices, NoticesHeld, NoticesUnlisted atomic.Int64
}

type sender struct {
	now       func() time.Time
	providers map[string]Provider
	slots     map[string]*fairSlots // per platform: the sends running at once
	share     int                   // sends at once per platform and registrable domain
	// carried, if set, returns the sends at once that the signal requests
	// of d's registrable domain (for a name, all names of its suffix) and
	// of its name now carry: what each may have waiting for a slot.
	carried  func(d dom) (group, name int)
	slotWait time.Duration
	window   time.Duration
	windows  *genTable
	notices  *genTable
	dead     *genTable
	mac      []byte // random per process
	stats    *Stats
	log      *slog.Logger

	breakersMu sync.Mutex
	breakers   map[breakerKey]*breaker

	warnMu sync.Mutex
	warned map[string]time.Time

	// Tokens that no push service accepted a push to yet are unproven:
	// anyone can make handles of made-up tokens, and pushes to invalid
	// tokens count against the gateway at the push services. proven holds
	// the keyed hashes of the tokens a push service accepted. Per
	// registrable domain, pushes to unproven tokens spend unproven (for a
	// domain that is not established; a unit goes back when the push is
	// accepted or fails for a reason not of the token), and ratios counts
	// how many of them were invalid: above invalidRatio, the domain gets
	// cutPerHour of them (cut) until the ratio is below again. Proven
	// tokens are never held up by either.
	//
	// proven is lost with the process, and it is not written anywhere: it
	// says which devices were woken. A handle made before the process
	// started, or within restartGrace after, may be for a token that was
	// proven, and is held up only once its domain is past graceInvalid
	// invalid pushes. A security notice of a listed post office is not held
	// up by the cut: it warns a person that somebody takes over the
	// address, and that person has no part in the invalid tokens. Only
	// invalid ones spend cutNotices, so that a cut domain cannot send
	// notices to made-up tokens without end.
	proven     *genTable
	unproven   *limiter
	cut        *limiter
	cutNotices *limiter
	ratios     *ratioTable
	held       reservations
	started    time.Time

	// delivered, if set, is told of every push a push service accepted:
	// the post office, its registrable domain, and the keyed hash of the
	// token.
	delivered func(office string, d dom, token [16]byte)
}

// Answers when nothing could be sent.
const (
	// laterBusy: no send slot, or the tables are full.
	laterBusy = 30 * time.Second
	// laterFailed: the push service refused for a reason a quick retry
	// will not fix (configuration, quota).
	laterFailed = 15 * time.Minute
	// laterMin is the shortest "later" ever answered.
	laterMin = 5 * time.Second
	// laterRetry: a temporary failure of the push service that did not say
	// how long to wait.
	laterRetry = 30 * time.Second
	// laterMisconfigured: the gateway is not configured for the handle's
	// app or platform, or the handle was made with another master secret.
	// That is an operator's mistake to fix, not a dead device: the post
	// office keeps the handle and asks again later.
	laterMisconfigured = 15 * time.Minute
	// sendTimeout bounds one call to a push service.
	sendTimeout = 10 * time.Second

	// Pushes to unproven tokens (sender.proven): per hour for a registrable
	// domain that is not established, and for one cut for its invalid
	// tokens; the share of invalid ones within the current and the
	// previous hour that makes a cut, of at least minRatioAttempts.
	unprovenPerHour  = 10
	cutPerHour       = 1
	invalidRatio     = 0.2
	minRatioAttempts = 20
	maxRatioDomains  = 100_000

	// The cut for handles older than the process, and for security
	// notices (sender.proven): invalid pushes within the current and the
	// previous hour, and an hour.
	restartGrace      = 24 * time.Hour
	graceInvalid      = 100
	cutNoticesPerHour = 20

	// noticeWindow is the time in which a post office shows a device at
	// most as many notices of a kind as noticesPer allows.
	noticeWindow = 24 * time.Hour
)

// noticesPer is how many notices of each kind a person sees from one post
// office on one device within noticeWindow. A post office that keeps to the
// protocol stays below: one letters notice per absence, and security
// notices only for what warns of the person's address. A listed one could
// run changed code all the same.
var noticesPer = map[string]int{dearpost.NoticeLetters: 1, dearpost.NoticeSecurity: 3}

func newSender(now func() time.Time, providers map[string]Provider, concurrency, share int, slotWait, window time.Duration, maxWindows, maxDead int, stats *Stats, log *slog.Logger) *sender {
	s := &sender{
		now:       now,
		providers: providers,
		slots:     map[string]*fairSlots{},
		share:     min(max(share, 1), concurrency),
		slotWait:  slotWait,
		window:    window,
		windows:   newGenTable(maxWindows, window),
		notices:   newGenTable(maxWindows, noticeWindow),
		dead:      newGenTable(maxDead, HandleTTL),
		mac:       dearpost.RandomBytes(32),
		stats:     stats,
		log:       log,
		breakers:  map[breakerKey]*breaker{},
		warned:    map[string]time.Time{},
		proven:    newGenTable(maxDead, HandleTTL),
		unproven:  newLimiter(unprovenPerHour, unprovenPerHour, maxRatioDomains),
		cut:       newLimiter(cutPerHour, cutPerHour, maxRatioDomains),
		started:   now(),
		ratios:    newRatioTable(maxRatioDomains),

		cutNotices: newLimiter(cutNoticesPerHour, cutNoticesPerHour, maxRatioDomains),
	}
	for p := range providers {
		s.slots[p] = newFairSlots(concurrency, concurrency/4)
	}
	return s
}

// slot takes a send slot of platform for a post office of d. A
// registrable domain, and a name under a private suffix, may have as many
// sends waiting as its signal requests now carry (carried), and at least
// as many as its share: a domain's own sends are never refused for
// waiting, while one domain cannot fill the queue past what its requests
// carry. All names of a private suffix together carry no more than one
// domain can (Gateway caps it), so their sends are never refused only
// within that.
func (s *sender) slot(ctx context.Context, platform string, d dom, established bool) (func(), bool) {
	groupWait, nameWait := 0, 0
	if s.carried != nil {
		g, n := s.carried(d)
		groupWait, nameWait = max(s.share, g), max(s.share/namePart, n, 1)
	}
	return s.slots[platform].acquireDomWaiting(ctx, "", d, s.share, groupWait, nameWait, !established, s.slotWait)
}

func (s *sender) key(parts ...[]byte) [16]byte {
	m := hmac.New(sha256.New, s.mac)
	for _, p := range parts {
		var n [4]byte
		n[0], n[1], n[2], n[3] = byte(len(p)>>24), byte(len(p)>>16), byte(len(p)>>8), byte(len(p))
		m.Write(n[:])
		m.Write(p)
	}
	var k [16]byte
	copy(k[:], m.Sum(nil))
	return k
}

func (s *sender) tokenKey(t Target) [16]byte {
	sandbox := []byte{0}
	if t.Sandbox {
		sandbox[0] = 1
	}
	return s.key([]byte("token"), []byte(t.Platform), []byte(t.App), sandbox, t.Token)
}

func later(d time.Duration) dearpost.SignalResult {
	d = max(d, laterMin)
	return dearpost.SignalResult{Status: dearpost.SignalLater, RetryAfter: uint64((d + time.Second - 1) / time.Second)}
}

var (
	resultSent = dearpost.SignalResult{Status: dearpost.SignalSent}
	resultGone = dearpost.SignalResult{Status: dearpost.SignalGone}
)

// allowNotice decides whether the push to t shows notice, the one a post
// office of the directory asked for (Gateway.noticeOf). If so it sets
// t.Notice and returns a function that takes the notice back, for a push
// that did not go out. Otherwise the push is an ordinary one: a kind this
// gateway does not know, an Apple app without the texts, letters on Android,
// where the app needs no text, or more notices than noticesPer.
func (s *sender) allowNotice(office string, tk [16]byte, t *Target, notice string, now time.Time) (undo func()) {
	undo = func() {}
	n := noticesPer[notice]
	switch {
	case n == 0:
		return undo
	case t.Platform == dearpost.PushPlatformAPNs && !t.Texts:
		return undo
	case t.Platform == dearpost.PushPlatformFCM && notice != dearpost.NoticeSecurity:
		return undo
	}
	for i := range n {
		k := s.key([]byte("notice"), []byte(notice), []byte(office), tk[:], []byte{byte(i)})
		if prev, wait := s.notices.reserve(k, now, noticeWindow); wait == 0 {
			t.Notice = notice
			return func() { s.notices.release(k, now, prev) }
		}
	}
	s.stats.NoticesHeld.Add(1)
	return undo
}

// signal handles one opened handle for a post office of d, established
// whether it has been known for long (officeKeys.established). notice is
// the one the post office asked for, if any.
func (s *sender) signal(ctx context.Context, office string, d dom, established bool, t Target, issued time.Time, notice string) dearpost.SignalResult {
	p := s.providers[t.Platform]
	if p == nil || !p.Accepts(t.App, t.Sandbox) {
		// Only Apple and Google say a token is dead. A missing provider or
		// app is a configuration mistake that a restart will fix.
		s.stats.Unserved.Add(1)
		s.warn("unserved:"+t.Platform+":"+t.App, "signals for an app this gateway is not configured for; check -apns-topics, -apns-sandbox and -fcm-apps",
			"platform", t.Platform, "app", t.App, "sandbox", t.Sandbox)
		return later(laterMisconfigured)
	}
	tk := s.tokenKey(t)
	now := s.now()
	if death, ok := s.dead.get(tk, now); ok && !issued.After(time.Unix(0, death)) {
		s.stats.Gone.Add(1)
		return resultGone
	}
	_, isProven := s.proven.get(tk, now)
	var paid *prepaid
	if !isProven {
		var wait time.Duration
		if paid, wait = s.allowUnproven(ctx, d, established, issued, notice, now); wait > 0 {
			return later(wait)
		}
	}
	invalid := false
	defer func() {
		if paid != nil {
			s.held.settle(paid, invalid, s.now())
		}
	}()
	br := s.breaker(t)
	probe, wait := br.allow(now)
	if wait > 0 {
		s.stats.BreakerOpen.Add(1)
		return later(wait)
	}
	settle := func(o Outcome) {
		switch {
		case ctx.Err() != nil:
			br.cancel(probe) // the request ended, not the push service
		case o.trips():
			br.failure(s.now(), o.RetryAfter, probe)
		default:
			br.success(probe)
		}
	}
	wk := s.key([]byte("window"), []byte(office), tk[:])
	prev, wait := s.windows.reserve(wk, now, s.window)
	if wait > 0 {
		br.cancel(probe)
		s.stats.Later.Add(1)
		return later(wait)
	}
	release, ok := s.slot(ctx, t.Platform, d, established)
	if !ok {
		s.windows.release(wk, now, prev)
		br.cancel(probe)
		s.stats.Busy.Add(1)
		return later(laterBusy)
	}
	undoNotice := s.allowNotice(office, tk, &t, notice, now)
	sctx, cancel := context.WithTimeout(ctx, sendTimeout)
	o := p.Send(sctx, t)
	cancel()
	release()
	settle(o)
	if o.Result != Delivered {
		undoNotice()
	}

	switch o.Result {
	case Delivered:
		s.stats.Sent.Add(1)
		if t.Notice != "" {
			s.stats.Notices.Add(1)
		}
		s.proven.put(tk, 1, s.now())
		if !isProven {
			s.ratios.add(d.unit(), false, s.now())
		}
		if s.delivered != nil {
			s.delivered(office, d, tk)
		}
		return resultSent
	case Gone:
		if !isProven {
			invalid = true
			s.ratios.add(d.unit(), true, s.now())
			s.stats.UnprovenInvalid.Add(1)
		}
		s.proven.delete(tk)
		since := o.Since
		if since.IsZero() || since.After(s.now()) {
			since = s.now()
		}
		s.dead.put(tk, since.UnixNano(), s.now())
		s.windows.delete(wk)
		s.stats.Gone.Add(1)
		return resultGone
	case Retry:
		s.windows.release(wk, now, prev)
		s.stats.Later.Add(1)
		if o.RetryAfter <= 0 {
			o.RetryAfter = laterRetry
		}
		return later(max(o.RetryAfter, br.openFor(s.now())))
	default:
		s.windows.release(wk, now, prev)
		s.stats.Failed.Add(1)
		if !isProven && !o.Outage {
			// It may depend on the token, which the sender chose.
			invalid = true
			s.ratios.add(d.unit(), true, s.now())
			s.stats.UnprovenInvalid.Add(1)
		}
		// The token is the sender's choice, so this can come with every
		// signal of one post office: logged once a minute per reason.
		s.note(slog.LevelWarn, "refused:"+t.Platform+":"+o.Reason, "push service refused a signal", "platform", t.Platform, "reason", o.Reason)
		return later(max(o.RetryAfter, laterFailed, br.openFor(s.now())))
	}
}

// allowUnproven decides on a push to an unproven token for a post office
// of d (sender.proven). It returns the unit paid, if any, to settle when
// the push ends, or how long to wait. The share of invalid pushes, and the
// cut that follows, are those of its registrable domain, or of its name
// under a private suffix.
func (s *sender) allowUnproven(ctx context.Context, d dom, established bool, issued time.Time, notice string, now time.Time) (*prepaid, time.Duration) {
	least := 0
	if issued.Before(s.started.Add(restartGrace)) {
		least = graceInvalid
	}
	if s.ratios.bad(d.unit(), least, now) {
		if notice == dearpost.NoticeSecurity {
			if paid, _ := s.held.take(ctx, domainBill{s.cutNotices, d, "cut-notices:"}, s.now, s.slotWait); paid != nil {
				return paid, 0
			}
		}
		if ok, wait := s.cut.allow(d.unit(), 1, now); !ok {
			s.stats.CutRefused.Add(1)
			return nil, wait
		}
		return nil, 0
	}
	if established {
		return nil, 0
	}
	// Units go back within a push's time: wait for the pushes under way
	// rather than refuse the tokens of a new post office's first users.
	paid, wait := s.held.take(ctx, domainBill{s.unproven, d, "unproven:"}, s.now, s.slotWait)
	if paid == nil {
		s.stats.UnprovenRefused.Add(1)
		return nil, max(wait, laterMin)
	}
	return paid, 0
}

// cleanup drops expired state.
func (s *sender) cleanup(now time.Time) {
	s.unproven.cleanup(now)
	s.cut.cleanup(now)
	s.cutNotices.cleanup(now)
	s.ratios.cleanup(now)
}

// ratioTable counts, per registrable domain, the pushes to unproven tokens
// with an answer about the token, and how many of them were invalid, in
// the current and the previous hour. It is bounded: when full, the entry
// of a domain that sent none for an hour makes room, or else any one.
type ratioTable struct {
	mu  sync.Mutex
	max int
	m   map[string]*ratioCount
}

type ratioCount struct {
	hour      int64  // hours since 1970 of cur
	cur, prev [2]int // pushes, invalid ones
}

func newRatioTable(max int) *ratioTable {
	return &ratioTable{max: max, m: map[string]*ratioCount{}}
}

func (r *ratioCount) roll(hour int64) {
	switch {
	case hour == r.hour+1:
		r.prev, r.cur = r.cur, [2]int{}
	case hour > r.hour+1:
		r.prev, r.cur = [2]int{}, [2]int{}
	}
	r.hour = max(r.hour, hour)
}

func (t *ratioTable) add(group string, invalid bool, now time.Time) {
	hour := now.Unix() / 3600
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.m[group]
	if r == nil {
		if len(t.m) >= t.max {
			t.evict(hour)
		}
		r = &ratioCount{hour: hour}
		t.m[group] = r
	}
	r.roll(hour)
	r.cur[0]++
	if invalid {
		r.cur[1]++
	}
}

// bad reports whether group's pushes to unproven tokens were invalid too
// often lately, and more than least of them.
func (t *ratioTable) bad(group string, least int, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.m[group]
	if r == nil {
		return false
	}
	r.roll(now.Unix() / 3600)
	n, bad := r.cur[0]+r.prev[0], r.cur[1]+r.prev[1]
	return n >= minRatioAttempts && bad > least && float64(bad) > invalidRatio*float64(n)
}

func (t *ratioTable) evict(hour int64) {
	for g, r := range t.m {
		if r.hour < hour-1 {
			delete(t.m, g)
			return
		}
	}
	for g := range t.m {
		delete(t.m, g)
		return
	}
}

func (t *ratioTable) cleanup(now time.Time) {
	hour := now.Unix() / 3600
	t.mu.Lock()
	defer t.mu.Unlock()
	for g, r := range t.m {
		if r.hour < hour-1 {
			delete(t.m, g)
		}
	}
}

// warn logs a configuration problem as an error, at most once a minute per
// kind.
func (s *sender) warn(kind, msg string, args ...any) { s.note(slog.LevelError, kind, msg, args...) }

// note logs at most once a minute per kind. The kinds are few: platforms,
// configured apps, the reasons push services give, and two for handles of
// another master secret.
func (s *sender) note(level slog.Level, kind, msg string, args ...any) {
	now := s.now()
	s.warnMu.Lock()
	last, seen := s.warned[kind]
	if seen && now.Sub(last) < time.Minute && !now.Before(last) {
		s.warnMu.Unlock()
		return
	}
	if !seen && len(s.warned) >= 1024 {
		clear(s.warned)
	}
	s.warned[kind] = now
	s.warnMu.Unlock()
	s.log.Log(context.Background(), level, msg, args...)
}

type breakerKey struct {
	platform, app string
	sandbox       bool
}

func (s *sender) breaker(t Target) *breaker {
	k := breakerKey{t.Platform, t.App, t.Sandbox}
	s.breakersMu.Lock()
	defer s.breakersMu.Unlock()
	b := s.breakers[k]
	if b == nil {
		// Only configured apps get here, so the map stays tiny.
		b = &breaker{}
		s.breakers[k] = b
	}
	return b
}

// trips reports whether an outcome means the push service, or the
// gateway's access to it, is failing for everyone rather than for one
// device. Errors that may depend on the token never count: whoever sends
// signals chooses the tokens, and must not be able to stop pushes for
// everyone else.
func (o Outcome) trips() bool { return o.Outage }

// A breaker opens after breakerFailures failures in a row. While open, no
// call is made and signals are answered "later" until it closes again; then
// one probe goes through. A failed probe opens it for twice as long, up to
// breakerMax; a success closes it. Each "later" it causes carries its own
// jitter, so the post offices that were told to wait do not all come back
// at the same moment.
const (
	breakerFailures = 10
	breakerMin      = 30 * time.Second
	breakerMax      = 15 * time.Minute
	breakerProbe    = 10 * time.Second // "later" for others while a probe runs
)

type breaker struct {
	mu        sync.Mutex
	failures  int
	openUntil time.Time
	backoff   time.Duration
	probing   bool
}

// allow decides whether a call may go out. probe is true for the one call
// that tests a breaker whose open time has passed; wait > 0 means no call.
func (b *breaker) allow(now time.Time) (probe bool, wait time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.backoff == 0 {
		return false, 0 // closed
	}
	if now.Before(b.openUntil) {
		return false, b.openUntil.Sub(now) + jitter(b.backoff)
	}
	if b.probing {
		return false, breakerProbe + jitter(breakerProbe)
	}
	b.probing = true
	return true, 0
}

func (b *breaker) success(probe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = 0
	if probe || b.backoff == 0 {
		b.backoff, b.probing, b.openUntil = 0, false, time.Time{}
	}
}

func (b *breaker) failure(now time.Time, retryAfter time.Duration, probe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	switch {
	case probe:
		b.probing = false
		b.backoff = min(2*b.backoff, breakerMax)
	case b.backoff == 0 && b.failures >= breakerFailures:
		b.backoff = breakerMin
	default:
		return
	}
	b.openUntil = now.Add(max(b.backoff, retryAfter))
}

// jitter is a random extra wait of up to a tenth of d.
func jitter(d time.Duration) time.Duration { return rand.N(d/10 + 1) }

// cancel gives back a probe that was not used.
func (b *breaker) cancel(probe bool) {
	if !probe {
		return
	}
	b.mu.Lock()
	b.probing = false
	b.mu.Unlock()
}

// openFor returns how long the breaker stays open from now, with jitter, or
// zero.
func (b *breaker) openFor(now time.Time) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Before(b.openUntil) {
		return b.openUntil.Sub(now) + jitter(b.backoff)
	}
	return 0
}

// genTable is a bounded map from keys to Unix-nanosecond values that
// forgets entries older than ttl without scanning: entries live in two
// generations, and every ttl the older generation is dropped whole. An
// entry is therefore kept for at least ttl and at most twice that. The
// total number of entries never exceeds max: when the table is full, an
// entry of the older generation makes room, or else one of the current
// one. Losing an entry only costs an extra push or an extra call to a push
// service, so the table never refuses.
type genTable struct {
	mu      sync.Mutex
	max     int
	ttl     time.Duration
	cur     map[[16]byte]int64
	old     map[[16]byte]int64
	rotated time.Time
}

func newGenTable(max int, ttl time.Duration) *genTable {
	return &genTable{max: max, ttl: ttl, cur: map[[16]byte]int64{}, old: map[[16]byte]int64{}}
}

func (g *genTable) rotate(now time.Time) {
	age := now.Sub(g.rotated)
	switch {
	case g.rotated.IsZero():
		g.rotated = now
	case age >= 2*g.ttl:
		g.old, g.cur, g.rotated = map[[16]byte]int64{}, map[[16]byte]int64{}, now
	case age >= g.ttl:
		g.old, g.cur, g.rotated = g.cur, map[[16]byte]int64{}, now
	}
	// When the clock goes back nothing is dropped; the stored times decide.
}

func (g *genTable) lookup(k [16]byte) (int64, bool) {
	if v, ok := g.cur[k]; ok {
		return v, true
	}
	v, ok := g.old[k]
	return v, ok
}

func (g *genTable) get(k [16]byte, now time.Time) (int64, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rotate(now)
	return g.lookup(k)
}

// put stores a value.
func (g *genTable) put(k [16]byte, v int64, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rotate(now)
	g.set(k, v)
}

func (g *genTable) set(k [16]byte, v int64) {
	if _, ok := g.cur[k]; !ok {
		if _, inOld := g.old[k]; inOld {
			delete(g.old, k) // move it to the current generation
		} else if len(g.cur)+len(g.old) >= g.max {
			g.evict()
		}
	}
	g.cur[k] = v
}

// evict drops one entry, from the older generation if it has any.
func (g *genTable) evict() {
	from := g.old
	if len(from) == 0 {
		from = g.cur
	}
	for k := range from {
		delete(from, k)
		return
	}
}

func (g *genTable) delete(k [16]byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.cur, k)
	delete(g.old, k)
}

// reserve claims the window of k at now. It fails with the time left when
// the last push was less than window ago. On success it returns the
// previous value for release.
func (g *genTable) reserve(k [16]byte, now time.Time, window time.Duration) (prev int64, wait time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.rotate(now)
	if last, found := g.lookup(k); found {
		if next := time.Unix(0, last).Add(window); now.Before(next) {
			return 0, next.Sub(now)
		}
		prev = last
	}
	g.set(k, now.UnixNano())
	return prev, 0
}

// release undoes a reservation made at now that did not lead to a push.
func (g *genTable) release(k [16]byte, now time.Time, prev int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if v, ok := g.lookup(k); !ok || v != now.UnixNano() {
		return // replaced meanwhile
	}
	if prev == 0 {
		delete(g.cur, k)
		delete(g.old, k)
		return
	}
	g.set(k, prev)
}

func (g *genTable) size() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.cur) + len(g.old)
}
