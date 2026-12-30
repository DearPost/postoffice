package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/outgoing"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Push signals (PROTOCOL.md, sections 9.7 and 11).
//
// A device registers its platform push token, sealed to the push gateway of
// its app, through this office; the gateway returns an opaque handle that
// only it can open, and the office keeps the handle. When an item is stored
// for a device, a trigger in the same transaction adds a row to the push
// outbox (store/migrate_push.go). The sender below turns due rows into
// signals to the gateway, batched per gateway and domain, and applies the
// gateway's answer for each handle: sent (row done), gone (handle dropped),
// later (row due again then). Directly passed items are never stored and
// never cause a signal.
//
// A device that holds an open stream is given a short grace period instead
// of a push: the stream delivers the item at once. If the item is still not
// acknowledged after the grace period, the connection is probably dead (a
// phone that went to sleep with its socket half open) and the device is
// woken anyway.
//
// A signal is empty, except for the two notices of section 11.8, for an app
// that is closed and gets no empty ones on iOS: letters that waited a day
// and that no device fetched, and a warning a device has not fetched
// (store/notices.go). raiseNotices queues them on the same outbox; whether
// one is still true is read again right before each attempt to send it.

const (
	pushRound           = 500
	pushMaxRounds       = 20
	noticeRound         = 100 // items per writer transaction of raiseNotices
	pushParallel        = 6   // signal requests at once; the reference gateway takes 8 per office, and registrations apart
	pushStreamGrace     = time.Minute
	pushMaxAge          = 24 * time.Hour
	pushBackoffBase     = 15 * time.Second
	pushBackoffCap      = 30 * time.Minute
	pushLaterCap        = time.Hour
	pushLaterFree       = 3 // "later" answers in a row taken as given
	pushPruneEvery      = 10 * time.Minute
	pushPoll            = 30 * time.Second
	gatewayDescRefresh  = 30 * time.Minute
	gatewayFetchTimeout = 15 * time.Second
	gatewayFirstWait    = 3 * time.Second // how long a device waits for a first descriptor
	gatewayRetryMin     = 5 * time.Second // after a failed fetch, growing
	gatewayRetryMax     = 5 * time.Minute
	gatewayDown         = time.Minute // Retry-After for devices when the gateway is unreachable
	maxGatewayResponse  = 256 << 10

	// Push tokens of a device, and of a person, that the push service may
	// call invalid in a day before the next registration waits. An honest
	// device has one in months, when its app is removed. The gateway slows
	// the new devices of the whole post office once more than a fifth of at
	// least 20 tokens were invalid; one person alone hardly gets there.
	goneTokensPerDevice = 3
	goneTokensPerPerson = 4

	maxPushRegisterBody = 8 << 10
)

type pushState struct {
	gateways []string // normalized origins, in configuration order
	client   *http.Client
	limit    *limiter // registrations per device
	poke     chan struct{}

	// Invalid tokens per device and per person (goneTokensPerDevice), of
	// those that had one, in memory only.
	goneDevice, gonePerson *limiter

	round     sync.Mutex // one sending round at a time
	roundSize int        // rows per round: pushRound
	lastPrune time.Time

	descMu sync.Mutex
	descs  map[string]*gatewayState

	ticketMu sync.Mutex
	tickets  map[gatewayDomain]string // loaded from the store on first use
}

// gatewayDomain names a gateway ticket: the gateway and our domain it was
// given for.
type gatewayDomain struct{ gateway, domain string }

// gatewayState is what the office knows of a gateway's descriptor.
type gatewayState struct {
	d        dearpost.PushGatewayDescriptor
	have     bool
	fetched  time.Time
	failures int           // fetches in a row that failed
	retryAt  time.Time     // no fetch before this after a failure
	fetching chan struct{} // closed when the running fetch ends; nil if none
}

func newPushState(urls []string) (*pushState, error) {
	p := &pushState{
		client:     outgoing.Client(time.Minute),
		limit:      newLimiter(20, 10),
		goneDevice: newLimiter(goneTokensPerDevice/24.0, goneTokensPerDevice),
		gonePerson: newLimiter(goneTokensPerPerson/24.0, goneTokensPerPerson),
		poke:       make(chan struct{}, 1),
		descs:      map[string]*gatewayState{},
		tickets:    map[gatewayDomain]string{},
		roundSize:  pushRound,
	}
	p.client.CheckRedirect = outgoing.NoRedirect // gateways do not redirect
	for _, u := range urls {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		n, err := dearpost.NormalizeGatewayURL(u)
		if err != nil {
			return nil, fmt.Errorf("office: push gateway: %w", err)
		}
		if !p.configured(n) {
			p.gateways = append(p.gateways, n)
		}
	}
	return p, nil
}

func (p *pushState) configured(gw string) bool {
	for _, g := range p.gateways {
		if g == gw {
			return true
		}
	}
	return false
}

// pokePush makes the sender look at the outbox now.
func (o *Office) pokePush() {
	select {
	case o.push.poke <- struct{}{}:
	default:
	}
}

// deviceConnected reports whether a device holds an open stream.
func (h *hub) deviceConnected(address string, deviceID []byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.of(address) {
		if bytes.Equal(c.deviceID, deviceID) {
			return true
		}
	}
	return false
}

// pushLoop sends due signals until ctx is done.
func (o *Office) pushLoop(ctx context.Context) {
	refresh := time.NewTicker(gatewayDescRefresh / 2)
	defer refresh.Stop()
	o.gatewayDescriptors(ctx, 0)
	for {
		if err := o.sendPushes(ctx); err != nil && ctx.Err() == nil {
			o.log.Warn("push signals", "err", err)
		}
		wait := pushPoll
		if next, ok, err := o.store.NextPushDue(ctx); err == nil && ok {
			wait = min(wait, max(next.Sub(o.cfg.Now()), time.Second))
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-o.push.poke:
		case <-timer.C:
		case <-refresh.C:
			o.gatewayDescriptors(ctx, 0)
		}
		timer.Stop()
	}
}

// sendPushes sends every signal that is due. The push loop calls it; tests
// with a fake clock call it directly.
func (o *Office) sendPushes(ctx context.Context) error {
	o.push.round.Lock()
	defer o.push.round.Unlock()
	if now := o.cfg.Now(); now.Sub(o.push.lastPrune) >= pushPruneEvery || now.Before(o.push.lastPrune) {
		if err := o.store.PrunePush(ctx, now, pushMaxAge); err != nil {
			return err
		}
		o.push.limit.cleanup(now)
		o.push.goneDevice.cleanup(now)
		o.push.gonePerson.cleanup(now)
		o.push.lastPrune = now
	}
	// A notice that cannot be raised holds up no ordinary signal.
	return errors.Join(o.raiseNotices(ctx), o.sendDue(ctx))
}

// sendDue sends the signals of the outbox that are due.
func (o *Office) sendDue(ctx context.Context) error {
	for range pushMaxRounds {
		now := o.cfg.Now() // a round can take a while
		rows, err := o.store.DuePushes(ctx, now, lowPrekeys, o.push.roundSize)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		if err := o.store.UpdatePushes(ctx, o.pushRound(ctx, rows, now)); err != nil {
			return err
		}
		if len(rows) < o.push.roundSize {
			return nil
		}
	}
	return nil
}

// raiseNotices queues the notices that are due. One call takes at most
// pushMaxRounds times noticeRound items, in short writer transactions; what
// is left after an outage waits for the next call, within pushPoll.
func (o *Office) raiseNotices(ctx context.Context) error {
	if len(o.push.gateways) == 0 {
		return nil
	}
	for range pushMaxRounds {
		now := o.cfg.Now()
		due, err := o.store.DueNotices(ctx, now, noticeRound)
		if err != nil {
			return err
		}
		for i := range due {
			d := &due[i]
			if d.Sender == "" {
				continue
			}
			// Blocked after the letter was accepted: those that come
			// later are not stored at all.
			if d.Blocked, err = o.blocks(ctx, d.Address, envelopeSender{address: d.Sender}); err != nil {
				return err
			}
		}
		if err := o.store.RaiseNotices(ctx, due, now); err != nil {
			return err
		}
		if len(due) < noticeRound {
			return nil
		}
	}
	return nil
}

func sinceOr(t, now time.Time) time.Time {
	if t.IsZero() {
		return now
	}
	return t
}

func pushBackoff(attempts int) time.Duration {
	d := min(pushBackoffBase<<min(attempts, 16), pushBackoffCap)
	return d/2 + rand.N(d/2+1) // jitter, so many devices do not retry at once
}

// laterDelay is how long to wait after a "later" when the device has had
// attempts unsuccessful attempts in a row before it. The first answers are
// taken as given: the end of the push window, a busy moment. When they keep
// coming, the push service is probably failing, and the wait grows as after
// failures, whatever the gateway says.
func laterDelay(retryAfter time.Duration, attempts int) time.Duration {
	d := min(max(retryAfter, time.Second), pushLaterCap)
	if attempts >= pushLaterFree {
		d = max(d, pushBackoff(attempts))
	}
	return d
}

// pushRound decides what to do with due rows and signals the gateways.
func (o *Office) pushRound(ctx context.Context, rows []store.PushTarget, now time.Time) []store.PushUpdate {
	type batchKey struct{ gateway, domain, notice string }
	var updates []store.PushUpdate
	batches := map[batchKey][]store.PushTarget{}
	var keys []batchKey
	for _, r := range rows {
		switch {
		case !r.Pending && !r.Refill:
			// Picked up meanwhile, or the prekeys were refilled.
			updates = append(updates, store.PushUpdate{DeviceID: r.DeviceID, Gen: r.Gen, Action: store.PushDone})
		case !r.Expires.After(now) || !o.push.configured(r.Gateway):
			updates = append(updates, store.PushUpdate{DeviceID: r.DeviceID, Gen: r.Gen, Action: store.PushGone, Handle: r.Handle})
		case o.hub.deviceConnected(r.Address, r.DeviceID) && (r.Since.IsZero() || now.Sub(r.Since) < pushStreamGrace):
			since := sinceOr(r.Since, now)
			updates = append(updates, store.PushUpdate{DeviceID: r.DeviceID, Gen: r.Gen, Action: store.PushAt, Due: since.Add(pushStreamGrace), Since: since})
		default:
			// The gateway takes signals for a handle only from the domain
			// it was issued to, also after the person changed to an
			// address on another one (sections 6.8 and 11.4).
			k := batchKey{r.Gateway, r.Domain, r.Notice}
			if _, ok := batches[k]; !ok {
				keys = append(keys, k)
			}
			batches[k] = append(batches[k], r)
		}
	}
	type job struct {
		k    batchKey
		rows []store.PushTarget
	}
	var jobs []job
	for _, k := range keys {
		rs := batches[k]
		for len(rs) > 0 {
			n := min(len(rs), dearpost.MaxSignalHandles)
			jobs = append(jobs, job{k, rs[:n]})
			rs = rs[n:]
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	next := make(chan job)
	for range min(pushParallel, len(jobs)) {
		wg.Go(func() {
			for j := range next {
				u := o.signalBatch(ctx, j.k.gateway, j.k.domain, j.k.notice, j.rows, now)
				mu.Lock()
				updates = append(updates, u...)
				mu.Unlock()
			}
		})
	}
	for _, j := range jobs {
		next <- j
	}
	close(next)
	wg.Wait()
	return updates
}

// signalBatch sends one signal request, for devices that get the same
// notice or none, and turns the answer into updates.
func (o *Office) signalBatch(ctx context.Context, gateway, domain, notice string, rows []store.PushTarget, now time.Time) []store.PushUpdate {
	req := dearpost.SignalRequest{Handles: make([][]byte, len(rows)), Notice: notice}
	for i, r := range rows {
		req.Handles[i] = r.Handle
	}
	var resp dearpost.SignalResponse
	status, ra, _, err := o.gatewayCall(ctx, gateway, domain, "/v0/signal", req, &resp)
	updates := make([]store.PushUpdate, 0, len(rows))
	if err != nil || status != http.StatusOK || len(resp.Results) != len(rows) {
		if ctx.Err() == nil {
			o.log.Warn("push gateway did not take signals", "gateway", gateway, "status", status, "err", err)
		}
		for _, r := range rows {
			updates = append(updates, store.PushUpdate{
				DeviceID: r.DeviceID, Gen: r.Gen, Action: store.PushAt,
				Due: now.Add(max(pushBackoff(r.Attempts), ra)), Since: sinceOr(r.Since, now), Attempt: true,
			})
		}
		return updates
	}
	for i, res := range resp.Results {
		r := rows[i]
		switch res.Status {
		case dearpost.SignalSent:
			updates = append(updates, store.PushUpdate{DeviceID: r.DeviceID, Gen: r.Gen, Action: store.PushDone, Rest: r.Rest})
		case dearpost.SignalGone:
			o.push.goneDevice.charge(string(r.DeviceID), now)
			o.push.gonePerson.charge(o.person(ctx, r.Address), now)
			updates = append(updates, store.PushUpdate{DeviceID: r.DeviceID, Gen: r.Gen, Action: store.PushGone, Handle: r.Handle})
		case dearpost.SignalLater:
			wait := laterDelay(time.Duration(min(res.RetryAfter, 1<<31))*time.Second, r.Attempts)
			updates = append(updates, store.PushUpdate{DeviceID: r.DeviceID, Gen: r.Gen, Action: store.PushAt, Due: now.Add(wait), Since: sinceOr(r.Since, now), Attempt: true})
		default:
			updates = append(updates, store.PushUpdate{
				DeviceID: r.DeviceID, Gen: r.Gen, Action: store.PushAt,
				Due: now.Add(pushBackoff(r.Attempts)), Since: sinceOr(r.Since, now), Attempt: true,
			})
		}
	}
	return updates
}

// gatewayCall makes a request to a push gateway signed by the domain key
// on behalf of one of our domains (PROTOCOL.md, section 10.1). It returns
// the status, the Retry-After, and the error body of a non-2xx answer; a
// 2xx answer is decoded into out.
func (o *Office) gatewayCall(ctx context.Context, gateway, domain, path string, in, out any) (int, time.Duration, dearpost.ErrorResponse, error) {
	var e dearpost.ErrorResponse
	body := dearpost.MustMarshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gateway+path, bytes.NewReader(body))
	if err != nil {
		return 0, 0, e, err
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	// SignRequest also names the body's hash (DearPost-Body-SHA256), so
	// the gateway checks the signature before it reads the body.
	if err := dearpost.SignRequest(req, body, dearpost.HeaderOffice, domain, o.key, o.cfg.Now()); err != nil {
		return 0, 0, e, err
	}
	which := gatewayDomain{gateway, domain}
	if t := o.gatewayTicket(ctx, which); t != "" {
		req.Header.Set(dearpost.HeaderTicket, t)
	}
	resp, err := o.push.client.Do(req)
	if err != nil {
		return 0, 0, e, err
	}
	defer resp.Body.Close()
	o.keepGatewayTicket(ctx, which, resp.Header.Get(dearpost.HeaderTicket))
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxGatewayResponse))
	if err != nil {
		return 0, 0, e, err
	}
	var ra time.Duration
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		ra = min(time.Duration(s)*time.Second, pushLaterCap)
	}
	if resp.StatusCode/100 != 2 {
		dearpost.Unmarshal(data, &e)
		return resp.StatusCode, ra, e, nil
	}
	if err := dearpost.Unmarshal(data, out); err != nil {
		return resp.StatusCode, ra, e, fmt.Errorf("push gateway answer: %w", err)
	}
	return resp.StatusCode, ra, e, nil
}

// gatewayTicket returns the latest ticket the gateway gave for the domain,
// or "".
func (o *Office) gatewayTicket(ctx context.Context, which gatewayDomain) string {
	o.push.ticketMu.Lock()
	defer o.push.ticketMu.Unlock()
	t, ok := o.push.tickets[which]
	if !ok {
		var err error
		if t, err = o.store.PushTicket(ctx, which.gateway, which.domain); err != nil {
			// Without a ticket the request still works, within the
			// limits of our network; the next call reads it again.
			o.log.Warn("push gateway ticket not read", "err", err)
			return ""
		}
		o.push.tickets[which] = t
	}
	return t
}

// keepGatewayTicket keeps a ticket the gateway sent with an answer. A
// ticket is opaque, but it must fit a header and be of a bounded size.
func (o *Office) keepGatewayTicket(ctx context.Context, which gatewayDomain, t string) {
	if t == "" || len(t) > dearpost.MaxTicketSize || strings.IndexFunc(t, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return
	}
	o.push.ticketMu.Lock()
	defer o.push.ticketMu.Unlock()
	if o.push.tickets[which] == t {
		return
	}
	if err := o.store.SetPushTicket(ctx, which.gateway, which.domain, t, o.cfg.Now()); err != nil {
		o.log.Warn("push gateway ticket not stored", "err", err)
	}
	// Kept in memory either way: it works until a restart.
	o.push.tickets[which] = t
}

// gatewayDescriptors returns the valid descriptors of the configured
// gateways at once, from memory. A descriptor that is older than
// gatewayDescRefresh, or valid for less than another hour, is fetched again
// in the background, one fetch per gateway at a time; after a failure the
// next fetch waits, growing from gatewayRetryMin to gatewayRetryMax. Only a
// gateway without a valid descriptor makes the caller wait for its fetch,
// at most wait.
func (o *Office) gatewayDescriptors(ctx context.Context, wait time.Duration) []dearpost.PushGatewayDescriptor {
	var out []dearpost.PushGatewayDescriptor
	var timer <-chan time.Time
	for _, gw := range o.push.gateways {
		d, ok, fetching := o.gatewayDescriptor(gw)
		if !ok && fetching != nil && wait > 0 {
			if timer == nil {
				t := time.NewTimer(wait)
				defer t.Stop()
				timer = t.C
			}
			select {
			case <-fetching:
				d, ok, _ = o.gatewayDescriptor(gw)
			case <-timer:
			case <-ctx.Done():
			}
		}
		if ok {
			out = append(out, d)
		}
	}
	return out
}

// gatewayDescriptor returns the valid descriptor of gw if there is one,
// starting a fetch when one is due. fetching is closed when a running
// fetch ends.
func (o *Office) gatewayDescriptor(gw string) (d dearpost.PushGatewayDescriptor, ok bool, fetching chan struct{}) {
	now := o.cfg.Now()
	o.push.descMu.Lock()
	defer o.push.descMu.Unlock()
	st := o.push.descs[gw]
	if st == nil {
		st = &gatewayState{}
		o.push.descs[gw] = st
	}
	ok = st.have && st.d.Verify(now) == nil
	due := !ok || now.Sub(st.fetched) >= gatewayDescRefresh || now.Before(st.fetched) || st.d.Verify(now.Add(time.Hour)) != nil
	if due && st.fetching == nil && !now.Before(st.retryAt) {
		st.fetching = make(chan struct{})
		go o.refreshGateway(gw, st)
	}
	return st.d, ok, st.fetching
}

// refreshGateway fetches the descriptor of gw and records the result.
func (o *Office) refreshGateway(gw string, st *gatewayState) {
	// A fetch outlives the request that started it: others may wait for it.
	ctx, cancel := context.WithTimeout(context.Background(), gatewayFetchTimeout)
	defer cancel()
	d, err := o.fetchGatewayDescriptor(ctx, gw)
	now := o.cfg.Now()
	o.push.descMu.Lock()
	defer o.push.descMu.Unlock()
	if err == nil {
		st.d, st.have, st.fetched = d, true, now
		st.failures, st.retryAt = 0, time.Time{}
	} else {
		st.failures++
		wait := min(gatewayRetryMin<<min(st.failures-1, 16), gatewayRetryMax)
		st.retryAt = now.Add(wait + rand.N(wait/4+1))
		o.log.Warn("push gateway descriptor", "gateway", gw, "err", err, "failures", st.failures)
	}
	close(st.fetching)
	st.fetching = nil
}

func (o *Office) fetchGatewayDescriptor(ctx context.Context, gw string) (dearpost.PushGatewayDescriptor, error) {
	var d dearpost.PushGatewayDescriptor
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gw+"/v0/descriptor", nil)
	if err != nil {
		return d, err
	}
	req.Header.Set("Accept", dearpost.ContentType)
	resp, err := o.push.client.Do(req)
	if err != nil {
		return d, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), dearpost.ContentType) {
		return d, fmt.Errorf("answer %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return d, err
	}
	if err := dearpost.Unmarshal(data, &d); err != nil {
		return d, err
	}
	if err := d.Verify(o.cfg.Now()); err != nil {
		return d, err
	}
	if u, _ := dearpost.NormalizeGatewayURL(d.URL); u != gw {
		return d, errors.New("descriptor names another URL")
	}
	return d, nil
}

// ----- client endpoints (PROTOCOL.md, section 9.7) -----

func (o *Office) handlePushGateways(w http.ResponseWriter, r *http.Request) {
	if a := o.requireDevice(w, r, nil); a == nil {
		return
	}
	ds := o.gatewayDescriptors(r.Context(), gatewayFirstWait)
	if len(ds) == 0 && len(o.push.gateways) > 0 {
		retryAfter(w, gatewayDown)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodePushUnavailable, "")
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.PushGateways{Gateways: ds})
}

func (o *Office) handlePushRegister(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxPushRegisterBody)
	if !ok {
		return
	}
	now := o.cfg.Now()
	if ok, wait := o.push.limit.allow(string(a.deviceID), now); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	_, wait := o.push.goneDevice.peek(string(a.deviceID), now)
	_, waitPerson := o.push.gonePerson.peek(a.person, now)
	if wait = max(wait, waitPerson); wait > 0 {
		o.metrics.hitLimit("push-tokens")
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	var req dearpost.PushRegistration
	if !decode(w, body, &req) {
		return
	}
	gw, err := dearpost.NormalizeGatewayURL(req.Gateway)
	if err != nil || !o.push.configured(gw) {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "this post office does not signal through that gateway")
		return
	}
	_, domain := dearpost.SplitAddress(a.address)
	var out dearpost.GatewayRegisterResponse
	status, ra, e, err := o.gatewayCall(r.Context(), gw, domain, "/v0/register", dearpost.GatewayRegisterRequest{Sealed: req.Sealed}, &out)
	switch {
	case err == nil && status == http.StatusOK:
	case err == nil && (status == http.StatusBadRequest || status == http.StatusForbidden):
		// About the sealed token or the app: the device can act on it.
		// Nothing else a gateway may add is for a device.
		if e.Error == "" {
			e.Error = dearpost.ErrCodeBadRequest
		}
		writeErr(w, status, e.Error, e.Message)
		return
	default:
		if status == http.StatusUnauthorized {
			o.log.Warn("push gateway does not accept this post office's signature; check discovery of the domain", "gateway", gw, "domain", domain)
		}
		retryAfter(w, max(ra, gatewayDown))
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodePushUnavailable, "")
		return
	}
	expires := time.Unix(int64(out.Expires), 0)
	if len(out.Handle) == 0 || len(out.Handle) > dearpost.MaxPushHandleSize ||
		!expires.After(now) || expires.After(now.Add(dearpost.MaxPushHandleTTL+dearpost.MaxClockSkew)) {
		o.log.Warn("push gateway issued an invalid handle", "gateway", gw)
		retryAfter(w, gatewayDown)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodePushUnavailable, "")
		return
	}
	if err := o.store.SetPushHandleOf(r.Context(), a.deviceID, domain, gw, out.Handle, expires); errors.Is(err, store.ErrNotFound) {
		// The device left its address record while the gateway answered.
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return
	} else if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.PushRegistered{Expires: out.Expires})
}

func (o *Office) handlePushRemove(w http.ResponseWriter, r *http.Request) {
	a, _, ok := o.readDevice(w, r, o.pickMem, maxPushRegisterBody)
	if !ok {
		return
	}
	if err := o.store.RemovePushHandle(r.Context(), a.deviceID); err != nil {
		o.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
