package office

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// The bounded envelope cache as the office uses it (PROTOCOL.md, sections
// 8.2, 8.3 and 13.4).

// shareFloor is the least a fair share may be: one envelope of the largest
// size, sealed in the cache, must always fit, or a small cache would refuse
// honest letters.
const shareFloor = dearpost.MaxEnvelopeSize + maxSmallBody

// quota returns the fair shares for an envelope from the given sending
// domain. The shares count what a sender or domain had accepted over its
// letters' 7 days, picked up or not (store/charges.go). The share of
// another post office is keyed by its registrable domain, so subdomains do
// not multiply it; under a private suffix, whose names cost nothing, by
// the suffix, of which the store gives each name a part (store/names.go).
// All other post offices together hold at most RemoteShare of the cache,
// so local senders always keep room.
//
// The quota also says how many repeat tags the envelope's party keeps
// (store/repeats.go), so that a party within its share never loses one:
// a sender of another post office counts by its domain, whose accepted
// envelopes each take at least one block of the domain share for as long
// as their tags last; a sender of this post office has its share's worth
// and, for the envelopes it passes on to other post offices, which no
// share here counts, as many as its sending rate allows while a tag lasts.
func (o *Office) quota(fromDomain string) store.Quota {
	c := o.cfg.CacheBytes
	q := store.Quota{SenderShare: min(c, max(shareFloor, int64(float64(c)*o.cfg.SenderShare)))}
	if fromDomain != "" && !o.isLocal(fromDomain) {
		q.DomainShare = min(c, max(shareFloor, int64(float64(c)*o.cfg.DomainShare)))
		q.SenderDomain = domOf(fromDomain).group
		q.Remote = true
		q.RemoteShare = min(c, max(shareFloor, int64(float64(c)*o.cfg.RemoteShare)))
		q.Tags = q.DomainShare / store.ChargeOf(0)
		return q
	}
	q.Tags = q.SenderShare/store.ChargeOf(0) + sendTags
	return q
}

// The sending rate of an address, and the most envelopes it can send while
// a repeat tag lasts: an envelope's 7 days and the hour its charge ends in.
const (
	sendPerHour = 200
	sendBurst   = 100
	sendTags    = sendBurst + sendPerHour*(7*24+1)
)

// tagsOf is the repeat tag allowance of the party of a sender's envelopes.
func (o *Office) tagsOf(sender string) int64 {
	_, d := dearpost.SplitAddress(sender)
	return o.quota(d).Tags
}

// quotaFor returns the fair shares for an envelope of a sender.
func (o *Office) quotaFor(snd envelopeSender) store.Quota {
	_, d := dearpost.SplitAddress(snd.address)
	return o.quota(d)
}

// Inline items (return notices) are kept apart from the area, in a small
// reservation of the database (PROTOCOL.md, section 8.4).
const (
	// minInlineReserve is the least reservation, whatever the cache size.
	minInlineReserve = 16 << 20
	// returnCharge is about what one stored return notice is charged.
	returnCharge = 320
	// returnsPerPerson is how many notices one other post office may leave
	// one person at once, and again within the 30 days a notice is kept.
	// So many come back to nobody who writes letters: it takes 1000 of
	// theirs to that office, 143 a day, all in the week before it lost its
	// cache.
	returnsPerPerson = 1000
)

// inlineReserve is the reservation for inline items: 1/32 of the cache,
// at least minInlineReserve.
func (o *Office) inlineReserve() int64 {
	return max(minInlineReserve, o.cfg.CacheBytes/32)
}

// returnQuota limits the return notices other post offices may leave:
// together within the reservation, and from one post office its domain
// share of what the reservation holds.
func (o *Office) returnQuota(fromDomain string) store.InlineQuota {
	r, d := o.inlineReserve(), domOf(fromDomain)
	return store.InlineQuota{
		Bytes:       r,
		DomainItems: max(1000, int64(float64(r/returnCharge)*o.cfg.DomainShare)),
		Domain:      d.group,
		Name:        d.name,
	}
}

func activeDeviceIDs(rec dearpost.AddressRecord, now time.Time) [][]byte {
	var devices [][]byte
	for _, d := range rec.ActiveDevices(now) {
		devices = append(devices, d.DeviceID)
	}
	return devices
}

// notify wakes the devices of an address that have new items: open
// streams at once, the others through the push gateway.
func (o *Office) notify(ctx context.Context, address string, devices [][]byte) {
	o.hub.wakeAddress(address)
	// The store queued push signals for the new items in the same
	// transaction; the push sender sends them (push.go).
	o.pokePush()
}

// returnItem is the inline item of a return notice for a local sender.
func returnItem(sender string, rn dearpost.ReturnNotice, now time.Time) store.Item {
	data := dearpost.MustMarshal(rn)
	return store.Item{
		Kind:    store.KindReturn,
		ID:      rn.EnvelopeID,
		Address: sender,
		Size:    int64(len(data)),
		Expires: now.Add(dearpost.ReturnNoticeTTL).Unix(),
		Data:    data,
	}
}

// deliverReturn gives a return notice from another post office to the
// devices of a local sender, within that office's cap. One over the cap of
// this person is taken and dropped: refusing it would stop the queue in
// which the returns for everybody else here wait (section 8.4), and it
// would come again until it is too old. deliverReturn does not wait
// for the wake-up, and handleFedReturn answers on the step, like an
// envelope, so the answer does not show whether the sender is online.
func (o *Office) deliverReturn(ctx context.Context, sender string, rn dearpost.ReturnNotice, fromDomain string) error {
	now := o.cfg.Now()
	rec, err := o.mailboxRecord(ctx, sender)
	switch {
	case noMailbox(err):
		// Nobody has the address: the notice goes the same way, and the
		// store drops it (putInline).
		rec = dearpost.AddressRecord{Address: sender}
	case err != nil:
		return err
	}
	devices := activeDeviceIDs(rec, now)
	pair := domOf(fromDomain).group + " " + rec.Address
	if ok, _ := o.returnLimit.peek(pair, now); !ok {
		o.metrics.hitLimit("returns")
		return nil
	}
	err = o.store.PutInline(ctx, returnItem(rec.Address, rn, now), devices, o.returnQuota(fromDomain))
	var full *store.FullError
	switch {
	case errors.Is(err, store.ErrRepeat):
		return nil // taken before; the answer to it was lost
	case errors.As(err, &full):
		o.metrics.refused(full.Scope)
		return err
	case err != nil:
		return err
	}
	o.returnLimit.charge(pair, now)
	go o.notify(context.WithoutCancel(ctx), rec.Address, devices)
	return nil
}

// writeFull answers 503 cache-full with the expected wait, spread a little
// so that refused senders do not all come back in the same second.
func (o *Office) writeFull(w http.ResponseWriter, wait time.Duration) {
	retryAfter(w, wait+o.spread(wait))
	writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeCacheFull, "")
}

// maxSpread bounds the random part of a Retry-After: a fifth of the
// longest wait of a cache-wide limit (an hour). A share may give a wait of
// days, which needs no more spread than that.
const maxSpread = 12 * time.Minute

// spreadWait is up to a fifth of a wait at random, at most maxSpread.
func spreadWait(wait time.Duration) time.Duration {
	return time.Duration(rand.Int64N(int64(min(wait/5, maxSpread)) + 1))
}

// ----- expiry -----

// expireBatch is the most items one expiry transaction removes.
const expireBatch = 256

// expire removes expired and lost items in bounded batches; the store
// queues their returns in the same transactions. It stops after budget
// (0: run until nothing is due) and reports whether work is left.
func (o *Office) expire(ctx context.Context, budget time.Duration) bool {
	start := time.Now()
	for {
		unpicked, more, err := o.store.ExpireBatch(ctx, o.cfg.Now(), expireBatch)
		if err != nil {
			if ctx.Err() == nil {
				o.log.Error("expire", "err", err)
			}
			return false
		}
		for _, it := range unpicked {
			if it.Reason == store.ReasonLost {
				o.metrics.lost.Add(1)
			} else {
				o.metrics.expired.Add(1)
			}
		}
		if len(unpicked) > 0 {
			o.returnsQueued()
		}
		if !more {
			return false
		}
		if budget > 0 && time.Since(start) >= budget {
			return true
		}
		if ctx.Err() != nil {
			return true
		}
	}
}

// ----- returns -----

// Returns wait in the store's outbox until they are delivered: to a local
// sender's devices, or to the sender's post office. They are written there
// in the transaction that removes their envelopes, so neither a crash nor
// a shutdown loses one (a lost return would read as a delivered letter).
//
// The outbox is one queue per sender domain. Workers take turns on due
// queues, each turn bounded in time, so a slow or silent post office holds
// up only its own queue: a turn on it ends at the first call that times
// out or is asked to wait (429, 503), and the queue is put off as a whole.
// A return is kept for 7 days from when it became due, whatever other
// queues do; one that could not be delivered in that time is counted
// (dearpost_returns_given_up_total) and deleted.

const (
	// returnWorkers bounds the post offices called at once.
	returnWorkers = 16
	// returnBatch is how many returns of one queue are read at a time.
	returnBatch = 32
	// maxReturnBackoff bounds the wait between attempts.
	maxReturnBackoff = 6 * time.Hour
)

// Variables for tests: the time a worker spends on one queue per turn,
// and the bound of one call to another post office.
var (
	returnTurn    = 30 * time.Second
	returnTimeout = 15 * time.Second
)

// returnsQueued tells the return workers that returns are waiting.
func (o *Office) returnsQueued() {
	select {
	case o.returnsDue <- struct{}{}:
	default:
	}
}

// returnBackoff is the wait before the next attempt, with up to a quarter
// at random so that retries spread out.
func returnBackoff(attempts int, retryAfter time.Duration) time.Duration {
	d := min(time.Minute<<min(attempts, 10), maxReturnBackoff)
	d = max(d, min(retryAfter, maxReturnBackoff))
	return d + time.Duration(rand.Int64N(int64(d)/4+1))
}

// drainReturns gives turns to due queues until none is due and no turn
// runs. A queue never has two turns at once.
func (o *Office) drainReturns(ctx context.Context) {
	active := map[string]bool{}
	finished := make(chan string, returnWorkers)
	var wg sync.WaitGroup
	defer wg.Wait()
	for ctx.Err() == nil {
		if free := returnWorkers - len(active); free > 0 {
			domains, err := o.store.ReturnDomains(ctx, o.cfg.Now(), free, active)
			if err != nil && ctx.Err() == nil {
				o.log.Warn("due returns", "err", err)
			}
			for _, d := range domains {
				active[d] = true
				wg.Add(1)
				go func() {
					defer wg.Done()
					o.returnQueueTurn(ctx, d)
					finished <- d
				}()
			}
		}
		if len(active) == 0 {
			return
		}
		select {
		case d := <-finished:
			delete(active, d)
		case <-o.returnsDue:
		case <-ctx.Done():
		}
	}
}

// returnQueueTurn delivers due returns of one sender domain for at most
// returnTurn.
func (o *Office) returnQueueTurn(ctx context.Context, domain string) {
	start := time.Now()
	local := o.isLocal(domain)
	for ctx.Err() == nil && time.Since(start) < returnTurn {
		now := o.cfg.Now()
		rs, err := o.store.DueReturnsFor(ctx, domain, now, returnBatch)
		if err != nil {
			if ctx.Err() == nil {
				o.log.Warn("due returns", "err", err)
			}
			return
		}
		if len(rs) == 0 {
			break
		}
		for _, r := range rs {
			if local {
				o.deliverQueuedReturn(ctx, r, now)
			} else if wait, stop := o.sendQueuedReturn(ctx, domain, r, now); stop {
				if ctx.Err() == nil {
					o.deferQueue(ctx, domain, now, wait)
				}
				return
			}
			if ctx.Err() != nil || time.Since(start) >= returnTurn {
				break
			}
		}
	}
	if ctx.Err() != nil {
		return // the queue stays due
	}
	if err := o.store.SettleDomain(context.WithoutCancel(ctx), domain, o.cfg.Now()); err != nil {
		o.log.Warn("settle return queue", "err", err)
	}
}

// deferQueue puts off a sender domain's queue after its post office did
// not answer or asked to wait.
func (o *Office) deferQueue(ctx context.Context, domain string, now time.Time, retryAfter time.Duration) {
	ctx = context.WithoutCancel(ctx)
	failures, err := o.store.DomainFailures(ctx, domain)
	if err == nil {
		_, err = o.store.DeferDomain(ctx, domain, now.Add(returnBackoff(failures, retryAfter)))
	}
	if err != nil {
		o.log.Warn("defer return queue", "err", err)
	}
}

func (o *Office) returnLater(ctx context.Context, r store.OutboundReturn, next time.Time) {
	if err := o.store.ReturnLater(context.WithoutCancel(ctx), r, next); err != nil {
		o.log.Warn("reschedule return", "err", err)
	}
}

func (o *Office) returnDone(ctx context.Context, r store.OutboundReturn) {
	if err := o.store.ReturnSent(context.WithoutCancel(ctx), r); err != nil {
		o.log.Warn("finish return", "err", err)
	}
}

// deliverQueuedReturn gives a return to the devices of a local sender.
func (o *Office) deliverQueuedReturn(ctx context.Context, r store.OutboundReturn, now time.Time) {
	rec, err := o.mailboxRecord(ctx, r.Sender)
	if noMailbox(err) {
		o.metrics.returnsDropped.Add(1)
		o.returnDone(ctx, r) // the sender's address is gone or closed
		return
	}
	var devices [][]byte
	if err == nil {
		devices = activeDeviceIDs(rec, now)
		rn := dearpost.ReturnNotice{EnvelopeID: r.EnvelopeID, Reason: r.Reason}
		err = o.store.DeliverReturn(ctx, r, returnItem(rec.Address, rn, now), devices)
	}
	if err != nil {
		if ctx.Err() == nil {
			o.log.Warn("local return", "err", err)
			r.Attempts++
			o.returnLater(ctx, r, now.Add(returnBackoff(r.Attempts, 0)))
		}
		return
	}
	if len(devices) == 0 {
		o.metrics.returnsDropped.Add(1)
		return
	}
	o.metrics.returnsLocal.Add(1)
	o.notify(ctx, rec.Address, devices)
}

// sendQueuedReturn delivers a return to the sender's post office. It
// reports stop when that post office did not answer or asked to wait, with
// the wait it asked for: the rest of its queue is put off.
func (o *Office) sendQueuedReturn(ctx context.Context, domain string, r store.OutboundReturn, now time.Time) (time.Duration, bool) {
	body := dearpost.MustMarshal(dearpost.FederatedReturn{
		Return: dearpost.ReturnNotice{EnvelopeID: r.EnvelopeID, Reason: r.Reason},
		To:     r.Sender,
	})
	cctx, cancel := context.WithTimeout(ctx, returnTimeout)
	defer cancel()
	ans, err := o.retFed.call(cctx, domain, outbound{
		method: http.MethodPost, path: "/v0/federation/returns", signer: o.cfg.Domains[0],
		small: body, limit: maxErrorAnswer,
	})
	if ctx.Err() != nil {
		return 0, true // shutting down; the return stays due
	}
	status := 0
	var ra time.Duration
	if err == nil {
		status = ans.status
		ra = ans.retryAfter
		ans.release()
	}
	switch {
	case status/100 == 2:
		o.metrics.returnsRemote.Add(1)
		o.returnDone(ctx, r)
		return 0, false
	case status == http.StatusBadRequest && r.Reason == dearpost.ReturnLost:
		// A post office that does not know "lost" yet: the sender's
		// device moves the letter to Returned instead of sending it
		// again, which is still better than no return.
		r.Reason = dearpost.ReturnExpired
		o.returnLater(ctx, r, now)
		return 0, false
	case status == http.StatusBadRequest, status == http.StatusForbidden, status == http.StatusNotFound,
		status == http.StatusConflict, status == http.StatusGone, status == http.StatusRequestEntityTooLarge:
		// A definite answer that will not change: the address or its
		// post office is gone, or the return is refused.
		o.metrics.returnsDropped.Add(1)
		o.returnDone(ctx, r)
		return 0, false
	case status == 0, status == http.StatusRequestTimeout, status == http.StatusTooManyRequests, status >= 500:
		// No answer (or 408 slow-upload: the notice came too slowly,
		// which is as good as none), or asked to wait: the whole queue
		// waits.
		return ra, true
	}
	// Anything else (401 after a key change, other 4xx): this return
	// tries again later, the others go on.
	r.Attempts++
	o.returnLater(ctx, r, now.Add(returnBackoff(r.Attempts, ra)))
	return 0, false
}

// expireReturns deletes returns that could not be delivered in time and
// updates the outbox gauges.
func (o *Office) expireReturns(ctx context.Context) {
	now := o.cfg.Now()
	for ctx.Err() == nil {
		n, err := o.store.ExpireReturns(ctx, now, 1000)
		if err != nil {
			if ctx.Err() == nil {
				o.log.Warn("expire returns", "err", err)
			}
			break
		}
		if n > 0 {
			o.metrics.returnsGivenUp.Add(n)
			o.log.Warn("returns could not be delivered in time and were deleted", "count", n)
		}
		if n < 1000 {
			break
		}
	}
	if st, err := o.store.OutboxStats(ctx, now); err == nil {
		o.metrics.returnsQueued.Store(st.Queued)
		o.metrics.returnsAge.Store(int64(st.Oldest / time.Second))
	}
}

// ----- periodic work -----

// housekeeping runs the slow periodic work.
func (o *Office) housekeeping(ctx context.Context) {
	now := o.cfg.Now()
	if err := o.store.PruneHistory(ctx, now.Add(-30*24*time.Hour)); err != nil && ctx.Err() == nil {
		o.log.Warn("prune history", "err", err)
	}
	if err := o.store.PruneRegistration(ctx, now, 2*365*24*time.Hour, 30*24*time.Hour, dearpost.MovePointerKept); err != nil && ctx.Err() == nil {
		o.log.Warn("prune registration", "err", err)
	}
	if err := o.store.PruneAbuse(ctx, now); err != nil && ctx.Err() == nil {
		o.log.Warn("prune abuse", "err", err)
	}
	if err := o.store.Vacuum(ctx); err != nil && ctx.Err() == nil {
		o.log.Warn("vacuum", "err", err)
	}
	o.settlePeople(ctx)
	o.expireReturns(ctx)
	o.nonces.cleanup(now)
	o.fedLimit.cleanup(now)
	o.ab.cleanup(now)
	o.om.cleanup(now)
	o.acceptKeys.cleanup(now)
	o.adjustStep(ctx, now)
	for _, l := range []*limiter{o.signerRate, o.sendLimit, o.lookupLimit, o.domainLimit, o.changeLimit, o.partLimit, o.replaceLimit, o.streamOpens, o.ownLookups, o.returnLimit, o.newDomainKeys} {
		l.cleanup(now)
	}
	for _, l := range []*netLimiter{o.registerLimit, o.challengeLimit, o.rebindLimit, o.selfAddLimit, o.identityFailures, o.strangers.failures, o.directoryLimit} {
		l.cleanup(now)
	}
	o.logStats(now)
}

// Sweep runs all periodic work that is due now, one step after another:
// expiry, cache maintenance, returns and housekeeping. Tests call it.
// Rebinds whose hold ended finish first, and addresses whose deletion is
// due go, so that the letters left for their devices go back in the same
// sweep.
func (o *Office) Sweep(ctx context.Context) {
	o.settlePeople(ctx)
	o.expire(ctx, 0)
	if err := o.store.Maintain(ctx); err != nil {
		o.log.Error("cache maintenance", "err", err)
	}
	o.drainReturns(ctx)
	o.housekeeping(ctx)
}

// settlePeople ends what has waited its time: rebinds on hold, then
// deletions (a rebind ends one that waits), then the devices of people who
// moved to another post office.
func (o *Office) settlePeople(ctx context.Context) {
	o.finishRebinds(ctx)
	o.deletePeople(ctx)
	o.forgetAway(ctx)
}

// expireTickBudget bounds the expiry work of one tick, so a backlog after
// downtime is worked off without stalling writers.
const expireTickBudget = 200 * time.Millisecond

// Run does the periodic work until ctx is done, in independent loops, so
// that slow calls to other post offices never hold up expiry: expiry and
// cache maintenance in small bounded steps, returns as soon as they are
// queued (and every SweepEvery for retries), housekeeping every
// SweepEvery, checks of hosted domains, looks at domains whose new keys
// wait, push signals, reports of abuse to
// other post offices, the epochs of the key transparency log, and the
// directory of post offices, if it holds one.
func (o *Office) Run(ctx context.Context) {
	var wg sync.WaitGroup
	if o.directory != nil {
		wg.Go(func() { o.directory.run(ctx) })
	}
	wg.Add(7)
	go func() {
		defer wg.Done()
		o.pushLoop(ctx)
	}()
	go func() {
		// Reports of abuse go to the senders' post offices.
		defer wg.Done()
		o.runReports(ctx)
	}()
	go func() {
		defer wg.Done()
		o.kt.run(ctx)
	}()
	go func() {
		// Looks at domains whose new domain keys wait.
		defer wg.Done()
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		looks := newKeyLooks()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				o.lookAtWaitingKeys(ctx, looks)
			}
		}
	}()
	go func() {
		// Domain checks wait on DNS, so they run apart from the rest.
		defer wg.Done()
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				o.CheckDueDomains(ctx)
			}
		}
	}()
	go func() {
		defer wg.Done()
		t := time.NewTicker(o.cfg.SweepEvery)
		defer t.Stop()
		o.drainReturns(ctx) // returns left from before a restart
		for {
			select {
			case <-ctx.Done():
				return
			case <-o.returnsDue:
			case <-t.C:
			}
			o.drainReturns(ctx)
		}
	}()
	go func() {
		defer wg.Done()
		t := time.NewTicker(o.cfg.SweepEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				o.housekeeping(ctx)
			}
		}
	}()
	expire := time.NewTicker(o.cfg.ExpireEvery)
	defer expire.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-expire.C:
			for o.expire(ctx, expireTickBudget) && ctx.Err() == nil {
				// Backlog: yield to writers between bounded steps.
				time.Sleep(10 * time.Millisecond)
			}
			if err := o.store.Maintain(ctx); err != nil && ctx.Err() == nil {
				o.log.Error("cache maintenance", "err", err)
			}
		}
	}
	wg.Wait()
}
