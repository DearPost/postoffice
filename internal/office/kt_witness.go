package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// The witness role (PROTOCOL.md, section 16.9): audit every epoch of the
// logs this office witnesses and cosign their heads.

const (
	ktWitnessKeepChains   = uint64(kt.HistoryWindow / kt.EpochLength)
	ktWitnessKeepEvidence = int64(90 * 24 * time.Hour / time.Second)
	ktWitnessKeepRestarts = int64(365 * 24 * time.Hour / time.Second)
	ktCatchUpPerRun       = 2000 // epochs audited by one catch-up run
	ktCatchUps            = 4    // catch-ups running at once
	ktBehindRetry         = 30 * time.Second
)

type ktWitness struct {
	o *Office

	mu    sync.Mutex
	locks map[string]*sync.Mutex // per log
	// catching has the logs a catch-up runs for, or waits to. It is set
	// under the log's lock and holds the log like the lock does, but
	// requests see it and are answered at once.
	catching map[string]bool
	sem      chan struct{}
	wg       sync.WaitGroup
	// Cosign requests whose bodies are in memory, per log, per network
	// source and in all. Both maps hold at most ktCosignInflight keys.
	inflight    map[string]int
	inflightSrc map[string]int
	inflightAll int
	// readBase is the time a cosign body may take beyond what its length
	// takes at ktCosignMinRate.
	readBase time.Duration
	// Signed reports per log, made at most once per ktReportFor. One is
	// made at a time, so requests that arrive together share it.
	reportMu sync.Mutex
	reports  map[string]dearpost.KTWitnessReport
}

// Bounds of the witness role: a log's office sends one update per epoch
// and retries after a failure, so two bodies at once per log, and per
// network source, are plenty; ktCosignInflight caps the memory all logs
// can take together, at most ktCosignInflight updates of ktMaxUpdateBody.
// A body must arrive within ktCosignReadBase plus its length at
// ktCosignMinRate, the floor for post offices (PROTOCOL.md 9.2).
const (
	ktCosignPerLog    = 2
	ktCosignPerSource = 2
	ktCosignInflight  = 8
	ktCosignBusy      = 5 * time.Second
	ktCosignReadBase  = 30 * time.Second
	ktCosignMinRate   = 16 << 10 // bytes per second
	ktReportFor       = time.Minute
)

func newKTWitness(o *Office) *ktWitness {
	return &ktWitness{o: o, locks: map[string]*sync.Mutex{}, catching: map[string]bool{}, sem: make(chan struct{}, ktCatchUps),
		inflight: map[string]int{}, inflightSrc: map[string]int{}, reports: map[string]dearpost.KTWitnessReport{},
		readBase: ktCosignReadBase}
}

// admit takes a place for a cosign request of a log, from a network
// source, before its body is read, or reports that the witness is busy.
// release gives it back.
func (w *ktWitness) admit(log, source string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inflight[log] >= ktCosignPerLog || w.inflightSrc[source] >= ktCosignPerSource || w.inflightAll >= ktCosignInflight {
		return false
	}
	w.inflight[log]++
	w.inflightSrc[source]++
	w.inflightAll++
	return true
}

// readUpdate reads the body of an admitted cosign request, whose length
// the request declared, within its deadline: 30 seconds and the time the
// length takes at 16 KiB/s after start, when the headers came. A body that
// does not arrive in time ends the request and its connection, so that a
// slow sender holds its place no longer than that.
func (w *ktWitness) readUpdate(rw http.ResponseWriter, r *http.Request, start time.Time) ([]byte, bool) {
	w.mu.Lock()
	limit := w.readBase + time.Duration(r.ContentLength)*time.Second/ktCosignMinRate
	w.mu.Unlock()
	rc := http.NewResponseController(rw)
	_ = rc.SetReadDeadline(start.Add(limit))
	data, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, r.ContentLength))
	_ = rc.SetReadDeadline(time.Time{})
	if errors.Is(err, os.ErrDeadlineExceeded) {
		w.o.kt.metrics.cosignSlow.Add(1)
		rw.Header().Set("Connection", "close")
		bodyFailed(rw, err)
		return nil, false
	}
	if err != nil {
		writeErr(rw, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "body does not match its length")
		return nil, false
	}
	return data, true
}

func (w *ktWitness) release(log, source string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inflight[log]--; w.inflight[log] <= 0 {
		delete(w.inflight, log)
	}
	if w.inflightSrc[source]--; w.inflightSrc[source] <= 0 {
		delete(w.inflightSrc, source)
	}
	w.inflightAll--
}

func (w *ktWitness) witnesses(log string) bool { return slices.Contains(w.o.cfg.KTWitnessFor, log) }

func (w *ktWitness) lock(log string) *sync.Mutex {
	w.mu.Lock()
	defer w.mu.Unlock()
	l, ok := w.locks[log]
	if !ok {
		l = &sync.Mutex{}
		w.locks[log] = l
	}
	return l
}

// catchesUp reports whether a catch-up holds a log.
func (w *ktWitness) catchesUp(log string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.catching[log]
}

// errors of the witness role, mapped to section 16.12.
var (
	errKTBehind      = errors.New("kt: witness is behind")
	errKTFork        = errors.New("kt: another head of this epoch was accepted")
	errKTUnavailable = errors.New("kt: not known here")
)

// logDescriptor returns the descriptor of the domain that names a log,
// checked to describe it, fetched again if the cached one names a
// generation older than gen.
func (w *ktWitness) logDescriptor(ctx context.Context, log string, vrfKey []byte, gen uint64) (dearpost.OfficeDescriptor, error) {
	d, err := w.o.resolver.Descriptor(ctx, log)
	if err == nil && d.KTGeneration < gen {
		// The log started a generation the descriptor held does not name
		// yet. It is fetched again at most once a minute: until then the
		// log is told to ask again.
		if d, _, err = w.o.resolver.Refresh(ctx, log); err == nil && d.KTGeneration < gen {
			err = ErrOfficeDown
		}
	}
	if err != nil {
		return d, err
	}
	if !d.KT || d.KTLog != log || !bytes.Equal(d.VRFKey, vrfKey) {
		return d, fmt.Errorf("%w: descriptor does not describe this log", kt.ErrRejected)
	}
	return d, nil
}

type witnessState struct {
	head    dearpost.SignedHead // last accepted, unsigned if accepted across a gap
	signed  dearpost.SignedHead // last accepted with the log's signature
	stalled *uint64             // epoch whose update the log withheld
	since   int64               // when the witness found the stall
	// The heads around the stall, CBOR signed heads as the log signed them.
	stallLast, stallAhead []byte
	ok                    bool
}

func (w *ktWitness) state(ctx context.Context, log string) (witnessState, error) {
	data, err := w.o.store.KTWitnessed(ctx, log)
	if errors.Is(err, store.ErrNotFound) {
		return witnessState{}, nil
	}
	if err != nil {
		return witnessState{}, err
	}
	s := witnessState{stalled: data.StalledEpoch, since: data.StalledSince, stallLast: data.StalledLast, stallAhead: data.StalledAhead, ok: true}
	if err := dearpost.Unmarshal(data.Head, &s.head); err != nil {
		return s, err
	}
	if err := dearpost.Unmarshal(data.Signed, &s.signed); err != nil {
		return s, err
	}
	return s, nil
}

// stallOf builds a stall of a report from what the store keeps. The heads
// are given only if they lie around the stall, last before its epoch and
// ahead after it: heads kept from another stall, as a binary from before
// they were kept leaves them after a downgrade, are left out.
func stallOf(epoch uint64, since int64, last, ahead []byte) dearpost.KTStall {
	st := dearpost.KTStall{Epoch: epoch, Since: uint64(since)}
	var l, a dearpost.SignedHead
	if last == nil || ahead == nil || dearpost.Unmarshal(last, &l) != nil || dearpost.Unmarshal(ahead, &a) != nil {
		return st
	}
	if l.Head.Log != a.Head.Log || l.Head.Gen != a.Head.Gen || l.Head.Epoch >= epoch || a.Head.Epoch <= epoch {
		return st
	}
	st.Last, st.Ahead = &l, &a
	return st
}

// report is what the witness keeps about a log, signed, for anyone to
// read. Reports are made at most once per ktReportFor and log.
func (w *ktWitness) report(ctx context.Context, log string) (dearpost.KTWitnessReport, error) {
	w.reportMu.Lock()
	defer w.reportMu.Unlock()
	now := w.o.cfg.Now()
	cached, ok := w.reports[log]
	if ok && now.Sub(time.Unix(int64(cached.Time), 0)) < ktReportFor && !now.Before(time.Unix(int64(cached.Time), 0)) {
		return cached, nil
	}
	rep := dearpost.KTWitnessReport{Witness: w.o.cfg.Domains[0], Log: log, Time: uint64(now.Unix()), Restarts: []dearpost.KTRestart{}, Evidence: []dearpost.KTEvidence{}}
	st, err := w.o.store.KTWitnessed(ctx, log)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return rep, err
	default:
		var h dearpost.SignedHead
		if err := dearpost.Unmarshal(st.Signed, &h); err != nil {
			return rep, err
		}
		rep.Head = &h
		if st.StalledEpoch != nil {
			stall := stallOf(*st.StalledEpoch, st.StalledSince, st.StalledLast, st.StalledAhead)
			rep.Stalled = &stall
		}
	}
	rs, err := w.o.store.KTWitnessRestarts(ctx, log, dearpost.MaxKTWitnessReport)
	if err != nil {
		return rep, err
	}
	for _, r := range rs {
		rep.Restarts = append(rep.Restarts, dearpost.KTRestart{Gen: r.Gen, Stall: stallOf(r.StalledEpoch, r.StalledSince, r.StalledLast, r.StalledAhead), Started: uint64(r.Started)})
	}
	evs, err := w.o.store.KTWitnessEvidenceOf(ctx, log, dearpost.MaxKTWitnessReport)
	if err != nil {
		return rep, err
	}
	for _, data := range evs {
		var ev dearpost.KTEvidence
		if err := dearpost.Unmarshal(data, &ev); err != nil {
			return rep, err
		}
		rep.Evidence = append(rep.Evidence, ev)
	}
	if err := rep.Sign(w.o.key); err != nil {
		return rep, err
	}
	w.reports[log] = rep // one per witnessed log, a configured list
	return rep, nil
}

// accept records a head the witness audited, with the log's signature. With
// anew, it forgets what it kept of the log before.
func (w *ktWitness) accept(ctx context.Context, h dearpost.SignedHead, anew *store.KTWitnessAnew) error {
	head := dearpost.MustMarshal(dearpost.SignedHead{Head: h.Head, Sig: h.Sig, Cosigs: []dearpost.Cosignature{}})
	return w.o.store.KTWitnessAccept(ctx, h.Head.Log, h.Head.Epoch, h.Head.Time, head, head, h.Head.Chain(),
		dearpost.MustMarshal(h.Sig), ktWitnessKeepChains, w.o.cfg.Now().Unix(), anew)
}

// acceptCrossed records a head the witness reached across a gap without
// auditing it; it is never cosigned.
func (w *ktWitness) acceptCrossed(ctx context.Context, h dearpost.TreeHead) error {
	head := dearpost.MustMarshal(dearpost.SignedHead{Head: h, Cosigs: []dearpost.Cosignature{}})
	return w.o.store.KTWitnessAccept(ctx, h.Log, h.Epoch, h.Time, head, nil, h.Chain(), nil, ktWitnessKeepChains, w.o.cfg.Now().Unix(), nil)
}

func (w *ktWitness) cosign(h dearpost.TreeHead) (dearpost.Cosignature, error) {
	return dearpost.Cosign(w.o.key, w.o.cfg.Domains[0], h.Checkpoint())
}

// evidence keeps evidence of misbehaviour that verifies under the log's
// domain key; anything else is not kept (section 16.11), such as a head
// that the key before the last change signed.
func (w *ktWitness) evidence(ctx context.Context, epoch uint64, ev dearpost.KTEvidence) error {
	if err := kt.VerifyEvidence(ev, ev.Descriptor.DomainKey); err != nil {
		w.o.log.Warn("kt: a witnessed log misbehaved, but what it signed does not prove it", "log", ev.Descriptor.KTLog, "kind", ev.Kind, "epoch", epoch, "err", err)
		return nil
	}
	w.o.log.Warn("kt: a witnessed log misbehaved", "log", ev.Descriptor.KTLog, "kind", ev.Kind, "epoch", epoch)
	return w.o.store.KTWitnessEvidence(ctx, ev.Descriptor.KTLog, epoch, dearpost.MustMarshal(ev), w.o.cfg.Now().Unix(), ktWitnessKeepEvidence)
}

// fork keeps evidence that a log showed two histories: a and b signed by
// the log, and for different epochs the heads that link b back to a's
// epoch (section 16.11).
func (w *ktWitness) fork(ctx context.Context, d dearpost.OfficeDescriptor, a, b dearpost.SeenHead, heads []dearpost.TreeHead) error {
	ev := dearpost.KTEvidence{Kind: dearpost.EvidenceSplitView, Descriptor: d, A: &a, B: &b, Heads: heads}
	if err := w.evidence(ctx, a.Epoch, ev); err != nil {
		return err
	}
	return errKTFork
}

// handle audits an update sent by the log's office and returns the
// cosignature of its head.
func (w *ktWitness) handle(ctx context.Context, log string, u dearpost.KTUpdate) (dearpost.Cosignature, error) {
	h := u.Head.Head
	if h.Log != log {
		return dearpost.Cosignature{}, fmt.Errorf("%w: update of another log", kt.ErrRejected)
	}
	if err := h.CheckShape(); err != nil {
		return dearpost.Cosignature{}, fmt.Errorf("%w: %v", kt.ErrRejected, err)
	}
	d, err := w.logDescriptor(ctx, log, h.VRFKey, h.Gen)
	if err != nil {
		return dearpost.Cosignature{}, err
	}
	if err := u.Head.Verify(d.DomainKey); err != nil {
		return dearpost.Cosignature{}, fmt.Errorf("%w: %v", kt.ErrRejected, err)
	}
	l := w.lock(log)
	l.Lock()
	defer l.Unlock()
	if w.catchesUp(log) {
		return dearpost.Cosignature{}, errKTBehind
	}
	st, err := w.state(ctx, log)
	if err != nil {
		return dearpost.Cosignature{}, err
	}
	// Until here the log's post office could take the time it liked: with
	// its descriptor, and with another request of its own (step.go).
	anchorOf(ctx)
	now := w.o.cfg.Now()
	if time.Unix(int64(h.Time), 0).After(now.Add(kt.MaxHeadFuture)) {
		return dearpost.Cosignature{}, fmt.Errorf("%w: head is from the future", kt.ErrRejected)
	}
	var anew *store.KTWitnessAnew
	if st.ok && !st.sameKey(d) {
		// The log's domain has a key that counts, or the request would not
		// have come this far, but the old one did not sign it: to the
		// witness the log is a newer generation, whatever its number
		// (section 16.12).
		anew, st = w.startAnew(st, h, now), witnessState{}
	}
	if st.ok && h.Gen != st.head.Head.Gen {
		if h.Gen < st.head.Head.Gen {
			return dearpost.Cosignature{}, fmt.Errorf("%w: head of an older generation", kt.ErrRejected)
		}
		if err := w.newGeneration(ctx, d, st, h, now); err != nil {
			return dearpost.Cosignature{}, err
		}
		anew, st = w.startAnew(st, h, now), witnessState{}
	}
	switch {
	case !st.ok:
		// First contact, or a new generation: start from the head we are
		// sent.
		if err := w.accept(ctx, u.Head, anew); err != nil {
			return dearpost.Cosignature{}, err
		}
		return w.cosign(h)
	case st.stalled != nil && h.Epoch > *st.stalled:
		// The log withheld an update: no later head is cosigned until the
		// missing epoch is audited (section 16.9).
		w.startCatchUp(log, u.Head)
		return dearpost.Cosignature{}, fmt.Errorf("%w: the update of epoch %d was withheld", kt.ErrRejected, *st.stalled)
	case h.Epoch == st.head.Head.Epoch+1:
		err := kt.CheckUpdate(st.head.Head, d.DomainKey, u, now)
		anchorOf(ctx) // work in proportion to the update
		if err != nil {
			return dearpost.Cosignature{}, err
		}
		if err := w.accept(ctx, u.Head, nil); err != nil {
			return dearpost.Cosignature{}, err
		}
		return w.cosign(h)
	case h.Epoch > st.head.Head.Epoch+1:
		w.startCatchUp(log, u.Head)
		return dearpost.Cosignature{}, errKTBehind
	}
	// An epoch this witness has already passed.
	kept, err := w.o.store.KTWitnessChain(ctx, log, h.Epoch)
	if errors.Is(err, store.ErrNotFound) {
		return dearpost.Cosignature{}, errKTUnavailable
	}
	if err != nil {
		return dearpost.Cosignature{}, err
	}
	if !bytes.Equal(kept.Chain, h.Chain()) {
		mine := dearpost.SeenHead{Log: log, Gen: h.Gen, Epoch: h.Epoch, Time: kept.Time, Chain: kept.Chain}
		if kept.Sig == nil || dearpost.Unmarshal(kept.Sig, &mine.Sig) != nil {
			return dearpost.Cosignature{}, errKTFork
		}
		return dearpost.Cosignature{}, w.fork(ctx, d, mine, u.Head.Seen(), nil)
	}
	if !kept.Audited {
		return dearpost.Cosignature{}, fmt.Errorf("%w: head accepted across a gap, never audited", kt.ErrRejected)
	}
	return w.cosign(h)
}

// newGeneration checks a log's move to a newer generation (section 16.12):
// the descriptor must name it, it must start neither before the last head
// this witness accepted, signed or reached across a gap, nor in the
// future, and the new head must not be older than the start.
func (w *ktWitness) newGeneration(ctx context.Context, d dearpost.OfficeDescriptor, st witnessState, h dearpost.TreeHead, now time.Time) error {
	if d.KTGeneration != h.Gen {
		return fmt.Errorf("%w: the descriptor names generation %d", kt.ErrRejected, d.KTGeneration)
	}
	if time.Unix(int64(d.KTStart), 0).After(now.Add(kt.MaxHeadFuture)) {
		return fmt.Errorf("%w: generation starts in the future", kt.ErrRejected)
	}
	if h.Time < d.KTStart {
		return fmt.Errorf("%w: head of the new generation is older than its start", kt.ErrRejected)
	}
	if d.KTStart < st.signed.Head.Time {
		seen := st.signed.Seen()
		ev := dearpost.KTEvidence{Kind: dearpost.EvidenceBadGeneration, Descriptor: d, A: &seen}
		if err := w.evidence(ctx, st.signed.Head.Epoch, ev); err != nil {
			return err
		}
		return fmt.Errorf("%w: generation starts before a head this witness accepted", kt.ErrRejected)
	}
	if d.KTStart < st.head.Head.Time {
		// A head reached across a gap carries no signature to keep.
		return fmt.Errorf("%w: generation starts before a head this witness accepted", kt.ErrRejected)
	}
	return nil
}

// sameKey reports whether the log the witness knows, whose last signed head
// it keeps, is the one under the descriptor's domain key: signed by it, or
// by the key that signed the change to it.
func (st witnessState) sameKey(d dearpost.OfficeDescriptor) bool {
	if st.signed.Verify(d.DomainKey) == nil {
		return true
	}
	c := d.KeyChange
	return c != nil && c.Verify(d.DomainKey) == nil && st.signed.Verify(c.Previous) == nil
}

// startAnew is what accepting h, the first head of a log that starts anew,
// does with what the witness knows of the log. The two happen at once: a
// witness that had only forgotten would take any head for the first.
func (w *ktWitness) startAnew(st witnessState, h dearpost.TreeHead, now time.Time) *store.KTWitnessAnew {
	w.o.log.Info("kt: a witnessed log started a new generation", "log", h.Log, "generation", h.Gen)
	anew := &store.KTWitnessAnew{KeepFor: ktWitnessKeepRestarts}
	if st.stalled != nil {
		// A new generation ends the stall; the fact that the log escaped
		// one this way stays on record (section 16.9).
		w.o.log.Warn("kt: a witnessed log started a new generation while it withheld an update", "log", h.Log, "generation", h.Gen, "epoch", *st.stalled)
		anew.Restart = &store.KTWitnessRestart{Gen: h.Gen, StalledEpoch: *st.stalled, StalledSince: st.since,
			StalledLast: st.stallLast, StalledAhead: st.stallAhead, Started: now.Unix()}
	}
	return anew
}

// startCatchUp audits the missing epochs of a log before the head it was
// asked to cosign, in the background. The caller holds the log's lock.
func (w *ktWitness) startCatchUp(log string, ahead dearpost.SignedHead) {
	w.mu.Lock()
	if w.catching[log] {
		w.mu.Unlock()
		return
	}
	w.catching[log] = true
	w.mu.Unlock()
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer func() {
			w.mu.Lock()
			delete(w.catching, log)
			w.mu.Unlock()
		}()
		w.sem <- struct{}{}
		defer func() { <-w.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if err := w.catchUp(ctx, log, ahead); err != nil {
			w.o.log.Warn("kt witness catch-up", "log", log, "err", err)
		}
	}()
}

// errKTStalled means a log withheld an update it must still serve.
var errKTStalled = errors.New("kt: the log withheld an update")

// catchUp audits the updates of epochs after the last accepted head up to
// target - 1. Where an update is no longer served, it crosses the gap only
// if every head in it is older than kt.UpdateWindow, which an honest log
// no longer keeps updates for; otherwise the log is stalled.
func (w *ktWitness) catchUp(ctx context.Context, log string, ahead dearpost.SignedHead) error {
	target := ahead.Head.Epoch
	st, err := w.state(ctx, log)
	if err != nil || !st.ok {
		return err
	}
	d, err := w.logDescriptor(ctx, log, st.head.Head.VRFKey, st.head.Head.Gen)
	if err != nil {
		return err
	}
	for n := 0; n < ktCatchUpPerRun && st.head.Head.Epoch+1 < target; n++ {
		next := st.head.Head.Epoch + 1
		var u dearpost.KTUpdate
		status, _, err := w.o.ktFetch(ctx, log, http.MethodGet, "/v0/federation/kt/update/"+strconv.FormatUint(next, 10), w.o.cfg.Domains[0], nil, ktMaxUpdateBody, &u)
		if err != nil {
			return err
		}
		switch status {
		case http.StatusOK:
			if err := kt.CheckUpdate(st.head.Head, d.DomainKey, u, w.o.cfg.Now()); err != nil {
				return err
			}
			if err := w.accept(ctx, u.Head, nil); err != nil {
				return err
			}
			st.head, st.signed, st.stalled = u.Head, u.Head, nil
		case http.StatusNotFound:
			if st.stalled != nil {
				// A withheld update is never crossed, however old it gets:
				// only the log serving it, or a new generation, ends the stall.
				return nil
			}
			h, err := w.crossGap(ctx, d, st, target-1)
			if errors.Is(err, errKTStalled) {
				w.o.log.Warn("kt: a witnessed log withholds an update; no later head is cosigned", "log", log, "epoch", next)
				// The heads around the stall, as the log signed them.
				return w.o.store.KTWitnessStall(ctx, log, next, w.o.cfg.Now().Unix(), dearpost.MustMarshal(st.signed), dearpost.MustMarshal(ahead))
			}
			if err != nil {
				return err
			}
			st.head.Head = h
		default:
			return fmt.Errorf("kt: log answered %d", status)
		}
	}
	return nil
}

// crossGap fetches the heads from the accepted one up to at most to,
// checks that they link and follow the rules, and accepts, unaudited, the
// last of them that is older than kt.UpdateWindow. If the first missing
// epoch is younger, the log withholds an update it must serve.
func (w *ktWitness) crossGap(ctx context.Context, d dearpost.OfficeDescriptor, st witnessState, to uint64) (dearpost.TreeHead, error) {
	from := st.head.Head
	log := from.Log
	a := from.Epoch
	to = min(to, a+dearpost.MaxKTHeads-1)
	q := url.Values{"from": {strconv.FormatUint(a, 10)}, "to": {strconv.FormatUint(to, 10)}}
	var hr dearpost.KTHeadsResponse
	status, _, err := w.o.ktFetch(ctx, log, http.MethodGet, "/v0/federation/kt/log/"+url.PathEscape(log)+"/heads?"+q.Encode(), w.o.cfg.Domains[0], nil, ktMaxUpdateBody, &hr)
	if err != nil {
		return from, err
	}
	if status != http.StatusOK {
		return from, fmt.Errorf("kt: log answered %d for heads", status)
	}
	if len(hr.Heads) < 2 || hr.Heads[0].Epoch != a {
		return from, fmt.Errorf("%w: heads across the gap", kt.ErrRejected)
	}
	for _, h := range hr.Heads {
		if h.Log != log || h.Gen != from.Gen {
			return from, fmt.Errorf("%w: heads of another log or generation", kt.ErrRejected)
		}
	}
	if err := kt.CheckLinks(hr.Heads); err != nil {
		return from, fmt.Errorf("%w: %v", kt.ErrRejected, err)
	}
	if !bytes.Equal(hr.Heads[0].Chain(), from.Chain()) {
		// A different history from the head this witness accepted: evidence
		// if both ends are signed.
		if hr.Last != nil && hr.Last.Verify(d.DomainKey) == nil && bytes.Equal(dearpost.MustMarshal(hr.Last.Head), dearpost.MustMarshal(hr.Heads[len(hr.Heads)-1])) &&
			st.signed.Head.Epoch == a {
			return from, w.fork(ctx, d, st.signed.Seen(), hr.Last.Seen(), hr.Heads)
		}
		return from, errKTFork
	}
	if err := kt.CheckChain(hr.Heads); err != nil {
		return from, fmt.Errorf("%w: %v", kt.ErrRejected, err)
	}
	cutoff := uint64(w.o.cfg.Now().Add(-kt.UpdateWindow).Unix())
	j := 0
	for j+1 < len(hr.Heads) && hr.Heads[j+1].Time <= cutoff {
		j++
	}
	if j == 0 {
		return from, errKTStalled
	}
	if err := w.acceptCrossed(ctx, hr.Heads[j]); err != nil {
		return from, err
	}
	return hr.Heads[j], nil
}

// wait waits for running catch-ups, for tests and shutdown.
func (w *ktWitness) wait() { w.wg.Wait() }
