package office

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
	"github.com/DearPost/protocol/go/vrf"
)

// Key transparency (PROTOCOL.md, section 16): the office runs one log for
// all its domains, named after its primary domain.

const (
	ktKeepVersions  = uint64(kt.HistoryWindow / kt.EpochLength)   // epochs a superseded version is kept
	ktKeepSigs      = uint64(kt.HistoryWindow / kt.EpochLength)   // epochs a head signature is kept
	ktKeepUpdates   = uint64(kt.UpdateRetention / kt.EpochLength) // epochs an update is kept for witnesses
	ktNodeChunk     = 2000                                        // node writes per transaction
	ktPruneBatch    = 5000                                        // superseded versions deleted per transaction
	ktPruneBudget   = 20 * time.Second                            // pruning time per epoch
	ktAdmitBatch    = 256                                         // inbox items read at once
	ktAdmitRounds   = 64                                          // batches per admission run
	ktSeedBatch     = 2048                                        // addresses per transaction when a generation starts
	ktCosignTimeout = 20 * time.Second
	ktMaxWitnesses  = 16
	ktMaxUpdateBody = 24 << 20
	ktUpdateBudget  = 1 << 30 // bytes of updates served to one witness per hour
	// ktHistoryNetworks bounds the networks whose failed history requests
	// are counted at once.
	ktHistoryNetworks = 100_000
	ktStartGrace      = time.Hour // how long the start check waits for witnesses that do not answer
	ktCheckEvery      = time.Minute
	// New addresses take at most half of an epoch, so that changes of
	// existing addresses always find room (section 16.6): 8192 an hour,
	// about 196,000 a day.
	ktNewPerEpoch = MaxKTNewPerEpoch
)

// Calls of key transparency to other post offices (cosign requests,
// audits of witnessed logs) have a gate and a memory budget of their own,
// so they never hold up senders or returns: at most ktOutGlobal in flight,
// ktOutPerDomain to one registrable domain, and answers of at most
// ktOutMemory bytes held at once, two full updates.
const (
	ktOutGlobal    = 32
	ktOutPerDomain = 4
	ktOutMemory    = 2*ktMaxUpdateBody + 8<<20
)

// ktFetch sends a signed request of key transparency with a small body to
// the post office of domain. An answer of status 200, at most limit bytes,
// is decoded into v; otherwise the error code it names, if any, is
// returned with the status. The answer's memory is given back before
// ktFetch returns.
func (o *Office) ktFetch(ctx context.Context, domain, method, path, signer string, body []byte, limit int64, v any) (status int, code string, err error) {
	ans, err := o.ktFed.call(ctx, domain, outbound{method: method, path: path, signer: signer, small: body, limit: limit})
	if err != nil {
		return 0, "", err
	}
	defer ans.release()
	if ans.status != http.StatusOK {
		var e dearpost.ErrorResponse
		dearpost.Unmarshal(ans.data, &e)
		return ans.status, e.Error, nil
	}
	return ans.status, "", dearpost.Unmarshal(ans.data, v)
}

// ktCosignBackoff is how long the office waits before it asks a witness
// that failed again: quickly at first, then once a minute.
var ktCosignBackoff = []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute}

type promiseKey struct {
	idx     kt.Index
	version uint64
}

type ktIndexEntry struct {
	idx   kt.Index
	proof []byte
}

type ktCachedDescriptor struct {
	d     dearpost.OfficeDescriptor
	until time.Time
}

// ktMetrics are counters for the operator (docs/key-transparency.md,
// "Metrics"). They never name an address.
type ktMetrics struct {
	refusedWrites atomic.Int64 // record writes refused because they do not continue the log
	logFull       atomic.Int64 // changes refused because every epoch the log may assign is full
	stuck         atomic.Int64 // record versions that could not enter the log
	behind        atomic.Int64 // 1 while a witness, or the mark file, holds a head this office does not have
	cosignSlow    atomic.Int64 // cosign requests whose body did not arrive in time
}

// ktStartCheck is the comparison with the witnesses when the office
// starts (section 16.12): the office does not publish heads while a
// witness has accepted one it does not have.
type ktStartCheck struct {
	since  time.Time
	last   time.Time
	done   bool
	behind bool
}

// ktEngine maintains the log, answers proofs and runs the witness role.
type ktEngine struct {
	o        *Office
	vrf      *vrf.PrivateKey
	log      string
	gen      uint64
	genStart int64

	admitMu sync.Mutex
	closeMu sync.Mutex
	sweepMu sync.Mutex

	index    *lru[string, ktIndexEntry]
	promises *lru[promiseKey, dearpost.PendingBinding]

	descMu sync.Mutex
	descs  map[string]ktCachedDescriptor

	cosignMu    sync.Mutex
	cosignFails map[string]int
	// pruneBatch and pruneBudget bound one pruning transaction and the
	// pruning of one epoch; tests make them small.
	pruneBatch  int
	pruneBudget time.Duration
	nextTryAt   map[string]time.Time // witness -> next cosign attempt for the latest head

	startMu sync.Mutex
	start   ktStartCheck
	// startMark is the mark file as the office found it at start.
	startMark *dearpost.Checkpoint
	// keyBound tells whether the database is bound to vrf.key (Store.
	// KTBinding); bound is the binding it has, if any. A log under a key
	// the database is not bound to may have published from a database
	// that is gone.
	keyBound bool
	bound    *store.KTBinding
	// restartsPruned is when the witness last dropped old restarts.
	restartsPruned time.Time

	updates *byteBudget
	// History requests: those that fail to authenticate per network, those
	// that do per device. A failure in one network never limits a device
	// that authenticates (section 16.8).
	historyFailures *netLimiter
	historyDevices  *limiter
	// Witness reports per network source, never in all: one network must
	// not make the witness refuse devices on the others.
	reportLimit *netLimiter
	// Cosign requests that fail to authenticate, per network.
	cosignFailures *netLimiter
	metrics        ktMetrics
	witness        *ktWitness
}

func newKTEngine(o *Office) (*ktEngine, error) {
	k, existed, err := loadVRFKey(o.cfg.DataDir)
	if err != nil {
		return nil, err
	}
	e := &ktEngine{
		o:           o,
		vrf:         k,
		log:         o.cfg.Domains[0],
		index:       newLRU[string, ktIndexEntry](1 << 16),
		promises:    newLRU[promiseKey, dearpost.PendingBinding](1 << 12),
		descs:       map[string]ktCachedDescriptor{},
		cosignFails: map[string]int{},
		nextTryAt:   map[string]time.Time{},
		pruneBatch:  ktPruneBatch,
		pruneBudget: ktPruneBudget,
		updates:     newByteBudget(ktUpdateBudget),
		// A device checks its history a few times a day and after each
		// upload; a network of honest devices hardly ever fails.
		historyFailures: newNarrowLimiter(600, 60, ktHistoryNetworks),
		historyDevices:  newLimiter(120, 30),
		// Owners' devices ask a few times a day at most, and only while
		// their own office does not answer them; maintainers a few
		// times. A report is made at most once a minute per log, so
		// serving one is cheap: there is no wider limit per /24 or /48,
		// which another host near a device could use up to keep the
		// device from its report (section 16.8), and none on all.
		reportLimit: newNarrowLimiter(60, 20, ktHistoryNetworks),
		// A log's office signs every cosign request it sends; only a
		// changed domain key makes honest ones fail.
		cosignFailures: newNarrowLimiter(600, 60, ktHistoryNetworks),
	}
	ctx := context.Background()
	mk, mkErr := readKTMark(o.cfg.DataDir)
	e.startMark = mk
	if err := e.bindKey(ctx, k, existed); err != nil {
		return nil, err
	}
	ours, err := e.takeDomainKey(ctx)
	if err != nil {
		return nil, err
	}
	seeded, err := e.startLog(ctx, ours)
	if err != nil {
		return nil, err
	}
	// A generation started now recorded its first head in the mark, after
	// checking it starts after the mark's head.
	if !seeded {
		reason := ""
		if mkErr != nil {
			reason = mkErr.Error()
		} else if reason, err = e.checkMark(ctx, mk); err != nil {
			return nil, err
		}
		if reason != "" {
			e.start.behind = true
			e.metrics.behind.Store(1)
			o.log.Error("kt: this office signed heads that its database does not have; it publishes nothing until a new generation is started (docs/key-transparency.md)", "reason", reason)
		}
	}
	o.store.KTSetAdmission(store.KTAdmission{
		Index:       func(address string) kt.Index { idx, _ := e.indexOf(address); return idx },
		PerEpoch:    dearpost.MaxKTChanges,
		NewPerEpoch: o.cfg.KTNewPerEpoch,
		MaxWaiting:  kt.MaxPendingVersions,
		Ahead:       kt.AssignAhead,
		FormerFor:   kt.HistoryWindow,
	})
	e.start.since = o.cfg.Now()
	e.witness = newKTWitness(o)
	switch n := len(o.cfg.KTWitnesses); {
	case n == 0:
		o.log.Warn("kt: no witnesses: the directory lists only post offices with at least one, and recommends at least 3, each on a server of its own")
	case n < 3:
		o.log.Warn("kt: fewer than 3 witnesses: while one is away, clients that follow the directory accept no new heads of this office; the directory recommends at least 3, each on a server of its own", "witnesses", n)
	}
	return e, nil
}

// takeDomainKey checks whose key signed the latest head of the log and, after
// a change of the domain key that the old key signed, signs the heads the
// office still serves signed again, so that the log goes on under the new
// key (section 16.12). It returns false if the log is under a key that did
// not sign the change: the log must then start a new generation.
func (e *ktEngine) takeDomainKey(ctx context.Context) (ours bool, err error) {
	g, err := e.o.store.KTGenerationState(ctx)
	if err != nil || g.Meta == nil {
		return true, err
	}
	_, latest, err := e.latestHead(ctx)
	if err != nil {
		return false, err
	}
	if latest.Verify(e.o.key.Public()) == nil {
		return true, nil
	}
	if e.o.keyChange == nil || latest.Verify(e.o.keyChange.Previous) != nil {
		return false, nil
	}
	e.o.log.Info("kt: signing the log's heads with the new domain key")
	return true, e.o.store.KTResign(ctx, func(m store.KTMeta, h store.KTHead) ([]byte, error) {
		sh := dearpost.SignedHead{Head: e.treeHead(m, h)}
		if err := sh.Sign(e.o.key); err != nil {
			return nil, err
		}
		return dearpost.Marshal(sh.Sig)
	}, func(data []byte) ([]byte, error) {
		var u dearpost.KTUpdate
		if err := dearpost.Unmarshal(data, &u); err != nil {
			return nil, err
		}
		if err := u.Head.Sign(e.o.key); err != nil {
			return nil, err
		}
		return dearpost.Marshal(u)
	})
}

// startLog opens the log, starting a generation if there is none, if one
// was interrupted, if the operator asked for a new one or if the log is not
// ours, signed by a domain key that did not sign the change to ours. It
// reports whether it started one.
func (e *ktEngine) startLog(ctx context.Context, ours bool) (seeded bool, err error) {
	st := e.o.store
	g, err := st.KTGenerationState(ctx)
	if err != nil {
		return false, err
	}
	switch {
	case g.Meta != nil:
		m := *g.Meta
		if !slices.Contains(e.o.cfg.Domains, m.Log) {
			return false, fmt.Errorf("office: the log is named %s, which is no longer served", m.Log)
		}
		e.log = m.Log
		// A new generation is higher than any this office handed out: a
		// database restored from before a generation started has a lower
		// one than the mark.
		next := m.Generation + 1
		if mk := e.startMark; mk != nil && mk.Log == m.Log && mk.Gen >= next {
			next = mk.Gen + 1
		}
		// The setting starts one generation: once the log is in it, or
		// beyond, it must go, or a later restart would start yet another.
		// A new vrf.key needs a new generation of the log.
		switch want := e.o.cfg.KTNewGeneration; {
		case want == next, want == 0 && !ours:
			if !ours {
				e.o.log.Warn("kt: the log was signed by another domain key, which did not sign the change to this one; a new generation starts", "generation", next)
			}
			if err := e.seed(ctx, next); err != nil {
				return false, err
			}
			seeded = true
		case !bytes.Equal(m.VRFKey, e.vrf.Public()):
			return false, fmt.Errorf("office: vrf.key does not belong to generation %d of the stored log: a new VRF key starts a new generation, -kt-new-generation=%d", m.Generation, next)
		case want == 0:
		case want <= m.Generation:
			return false, fmt.Errorf("office: the log is in generation %d already: remove -kt-new-generation, which starts a generation only once", m.Generation)
		default:
			return false, fmt.Errorf("office: the log is in generation %d; a new generation must be %d", m.Generation, next)
		}
	case g.Seeding != nil:
		if err := e.seed(ctx, *g.Seeding); err != nil {
			return false, err
		}
		seeded = true
	default:
		// No log in the database. If the log published before from a
		// database that is gone, generation 0 again would contradict it:
		// the operator names a generation above the last one.
		want := e.o.cfg.KTNewGeneration
		mk := e.startMark
		switch {
		case mk != nil && mk.Log == e.log:
			if want <= mk.Gen {
				return false, fmt.Errorf("office: the database has no log, but this office published generation %d of %s (%s): start with -kt-new-generation=%d", mk.Gen, e.log, ktMarkFile, mk.Gen+1)
			}
		case want == 0 && !e.keyBound && e.bound != nil:
			return false, fmt.Errorf("office: vrf.key is not the key that key transparency in the database, of %s, was started with, so a log under it may have published from a database that is gone: start with -kt-new-generation=<its last generation + 1> (docs/key-transparency.md), or put back the vrf.key of this database", e.bound.Log)
		case want == 0 && !e.keyBound:
			return false, errors.New("office: vrf.key was made before this database, which has no key transparency of its own yet, so a log under it may have published from a database that is gone: start with -kt-new-generation=<its last generation + 1> (docs/key-transparency.md); an office that never published starts with a new vrf.key instead")
		}
		if err := e.seed(ctx, want); err != nil {
			return false, err
		}
		seeded = true
	}
	m, err := e.meta(ctx)
	if err != nil {
		return false, err
	}
	e.gen, e.genStart = m.Generation, m.GenStart
	return seeded, nil
}

// meta returns the state of the log.
func (e *ktEngine) meta(ctx context.Context) (store.KTMeta, error) {
	var m store.KTMeta
	err := e.o.store.KTRead(ctx, func(r store.KTReader) error {
		var err error
		m, err = r.Meta(ctx)
		return err
	})
	return m, err
}

// seed starts generation gen: every existing address enters the tree of
// epoch 0 with its current version, without promises, and the signed head
// of epoch 0 completes the generation (section 16.12). It runs before the
// office serves anyone; after a crash it starts again from the wipe.
func (e *ktEngine) seed(ctx context.Context, gen uint64) error {
	st := e.o.store
	if err := e.startsAfterMark(e.o.cfg.Now()); err != nil {
		return err // before the old generation is wiped
	}
	if err := st.KTBeginGeneration(ctx, gen, e.binding()); err != nil {
		return err
	}
	e.o.log.Info("kt: starting a generation of the log", "generation", gen)
	workers := max(1, runtime.GOMAXPROCS(0))
	after := ""
	for {
		recs, err := st.KTSeedRecords(ctx, after, ktSeedBatch)
		if err != nil {
			return err
		}
		if len(recs) == 0 {
			break
		}
		vs := make([]store.KTVersion, len(recs))
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := w; i < len(recs); i += workers {
					idx, _ := kt.ProveIndex(e.vrf, recs[i].Address)
					rh := kt.RecordHashBytes(recs[i].Record)
					vs[i] = store.KTVersion{Idx: idx[:], Version: recs[i].Version, RecordHash: rh[:]}
				}
			}()
		}
		wg.Wait()
		if err := st.KTSeedVersions(ctx, vs); err != nil {
			return err
		}
		after = recs[len(recs)-1].Address
	}
	var pending []kt.NodeWrite
	sb := kt.NewSortedBuilder(func(w kt.NodeWrite) error { pending = append(pending, w); return nil })
	var last []byte
	for {
		leaves, err := st.KTSeedLeaves(ctx, last, ktSeedBatch)
		if err != nil {
			return err
		}
		if len(leaves) == 0 {
			break
		}
		for _, v := range leaves {
			idx, err := kt.IndexFrom(v.Idx)
			if err != nil {
				return err
			}
			if err := sb.Add(idx, v.Leaf()); err != nil {
				return err
			}
		}
		last = leaves[len(leaves)-1].Idx
		if err := st.KTSeedNodes(ctx, pending); err != nil {
			return err
		}
		pending = pending[:0]
	}
	root, size, err := sb.Finish()
	if err != nil {
		return err
	}
	if err := st.KTSeedNodes(ctx, pending); err != nil {
		return err
	}
	g := dearpost.SignedHead{Head: kt.Genesis(e.log, gen, e.vrf.Public(), e.o.cfg.Now(), size, root), Cosigs: []dearpost.Cosignature{}}
	if err := e.startsAfterMark(time.Unix(int64(g.Head.Time), 0)); err != nil {
		return err
	}
	if err := g.Sign(e.o.key); err != nil {
		return err
	}
	if err := st.KTStart(ctx, store.KTMeta{Log: e.log, VRFKey: e.vrf.Public(), Generation: gen}, headRow(g)); err != nil {
		return err
	}
	if err := e.mark(g.Head); err != nil {
		return err
	}
	e.o.log.Info("kt: generation started", "generation", gen, "addresses", size)
	return nil
}

// bindKey binds the database to the VRF key k, which existed in vrf.key
// before this start or was just made, and writes a key just made to
// vrf.key. A database is bound to the key its log was started with
// (Store.KTBinding): a generation binds it as it begins (seed). Before
// any, a new key is bound before it is written, so that a crash in
// between leaves a binding without a key, which a database without a log
// gives up for the next new key; a key written first would be one the
// database is not bound to, which the office refuses. Without a log, a
// key that existed must be the bound one, or the office starts no log
// without -kt-new-generation (startLog): a vrf.key older than the
// database may come from an office whose log published from a database
// that is gone. The binding says that exactly, where file times do not.
func (e *ktEngine) bindKey(ctx context.Context, k *vrf.PrivateKey, existed bool) error {
	st := e.o.store
	b, bound, err := st.KTBound(ctx)
	if err != nil {
		return err
	}
	if bound {
		e.bound = &b
	}
	g, err := st.KTGenerationState(ctx)
	if err != nil {
		return err
	}
	fp := sha256.Sum256(k.Public())
	e.keyBound = bound && subtle.ConstantTimeCompare(b.VRFKeySHA256, fp[:]) == 1
	if existed {
		return nil
	}
	if g.Meta == nil && g.Seeding == nil {
		// No log: nothing was published under a key of this database.
		if err := st.KTBind(ctx, store.KTBinding{VRFKeySHA256: fp[:], Log: e.log}); err != nil {
			return err
		}
		e.keyBound, e.bound = true, nil
	}
	return writeDurably(e.o.cfg.DataDir, "vrf.key", k.Seed())
}

// binding is what seed binds the database to: the VRF key of the
// generation it begins.
func (e *ktEngine) binding() store.KTBinding {
	fp := sha256.Sum256(e.vrf.Public())
	return store.KTBinding{VRFKeySHA256: fp[:], Log: e.log}
}

// startsAfterMark checks that a generation starting at t starts no
// earlier than the last head this office signed (section 16.12).
func (e *ktEngine) startsAfterMark(t time.Time) error {
	if mk := e.startMark; mk != nil && mk.Log == e.log && uint64(t.Unix()) < mk.Time {
		return fmt.Errorf("office: the clock is behind the last head this office signed, at %s; set the clock right and start again", time.Unix(int64(mk.Time), 0).UTC().Format(time.RFC3339))
	}
	return nil
}

// ktDomainList normalizes a configured list of domains: valid, distinct
// and none of the office's own.
func ktDomainList(list, own []string) ([]string, error) {
	var out []string
	for _, d := range list {
		d = strings.ToLower(strings.TrimSpace(d))
		if !validLogName(d) {
			return nil, fmt.Errorf("invalid domain %q", d)
		}
		if slices.Contains(own, d) {
			return nil, fmt.Errorf("%s is served by this office", d)
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

// loadVRFKey reads vrf.key in dir, or makes a new key, which the caller
// writes (bindKey); existed tells which.
func loadVRFKey(dir string) (k *vrf.PrivateKey, existed bool, err error) {
	seed, err := os.ReadFile(filepath.Join(dir, "vrf.key"))
	if err == nil {
		k, err = vrf.NewPrivateKey(seed)
		return k, true, err
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	k, err = vrf.NewPrivateKey(dearpost.RandomBytes(vrf.SecretKeySize))
	return k, false, err
}

func headRow(h dearpost.SignedHead) store.KTHead {
	cosigs := h.Cosigs
	if cosigs == nil {
		cosigs = []dearpost.Cosignature{}
	}
	return store.KTHead{
		Epoch: h.Head.Epoch, Time: int64(h.Head.Time), Size: h.Head.Size,
		Root: h.Head.Root, Prev: h.Head.Prev, Chain: h.Head.Chain(),
		Sig: dearpost.MustMarshal(h.Sig), Cosigs: dearpost.MustMarshal(cosigs),
	}
}

func (e *ktEngine) treeHead(m store.KTMeta, h store.KTHead) dearpost.TreeHead {
	return dearpost.TreeHead{V: dearpost.Version, Log: m.Log, Gen: m.Generation, Epoch: h.Epoch, Time: uint64(h.Time), Size: h.Size, Root: h.Root, VRFKey: m.VRFKey, Prev: h.Prev}
}

func (e *ktEngine) signedHead(m store.KTMeta, h store.KTHead) (dearpost.SignedHead, error) {
	sh := dearpost.SignedHead{Head: e.treeHead(m, h), Cosigs: []dearpost.Cosignature{}}
	if h.Sig == nil {
		return sh, store.ErrNotFound
	}
	if err := dearpost.Unmarshal(h.Sig, &sh.Sig); err != nil {
		return sh, err
	}
	if len(h.Cosigs) > 0 {
		if err := dearpost.Unmarshal(h.Cosigs, &sh.Cosigs); err != nil {
			return sh, err
		}
	}
	return sh, nil
}

// indexOf returns the index of an address and its VRF proof.
func (e *ktEngine) indexOf(address string) (kt.Index, []byte) {
	if c, ok := e.index.get(address); ok {
		return c.idx, c.proof
	}
	idx, pi := kt.ProveIndex(e.vrf, address)
	e.index.put(address, ktIndexEntry{idx, pi})
	return idx, pi
}

// descriptor returns the signed descriptor of a domain for a proof,
// re-signed once an hour. Whether the domain is served is for whoever asks
// for the proof to check.
func (e *ktEngine) descriptor(domain string) (dearpost.OfficeDescriptor, error) {
	now := e.o.cfg.Now()
	e.descMu.Lock()
	c, ok := e.descs[domain]
	e.descMu.Unlock()
	if ok && now.Before(c.until) {
		return c.d, nil
	}
	d, err := e.o.signedDescriptor(domain)
	if err != nil {
		return d, err
	}
	e.descMu.Lock()
	e.descs[domain] = ktCachedDescriptor{d, now.Add(time.Hour)}
	e.descMu.Unlock()
	return d, nil
}

// quorum is how many cosignatures a head needs for clients that follow
// the directory: a strict majority of this office's witnesses (16.9).
func (e *ktEngine) quorum() int {
	if n := len(e.o.cfg.KTWitnesses); n > 0 {
		return kt.Majority(n)
	}
	return 0
}

// ----- admission -----

// writeRefused reports a record write the log refused, without naming the
// address, and tells the caller how to answer.
func (e *ktEngine) writeRefused(w http.ResponseWriter, err error) bool {
	ae := e.refusal(err)
	if ae == nil {
		return false
	}
	e.o.writeAPIError(w, ae)
	return true
}

// refusal is the answer to a record write the log refused, or nil if err
// is not such a refusal.
func (e *ktEngine) refusal(err error) *apiError {
	switch {
	case errors.Is(err, store.ErrKTBusy):
		return &apiError{status: http.StatusTooManyRequests, code: dearpost.ErrCodeRateLimited, msg: "too many versions wait for the key transparency log", retry: e.untilClose(context.Background())}
	case errors.Is(err, store.ErrKTFull):
		e.metrics.logFull.Add(1)
		return &apiError{status: http.StatusServiceUnavailable, code: dearpost.ErrCodeOfficeDown, msg: "the key transparency log is full until the next epoch", retry: e.untilClose(context.Background())}
	case errors.Is(err, store.ErrKTHistory):
		e.metrics.refusedWrites.Add(1)
		e.o.log.Error("kt: refused a record write that does not continue the log; see docs/key-transparency.md", "err", err)
		return &apiError{status: http.StatusServiceUnavailable, code: dearpost.ErrCodeOfficeDown, msg: "the key transparency log cannot take this change", retry: time.Hour}
	}
	return nil
}

// admitInbox admits record versions that were stored without admission:
// the safety net for any code path that stores a version without the
// store's admission hook.
func (e *ktEngine) admitInbox(ctx context.Context) error {
	e.admitMu.Lock()
	defer e.admitMu.Unlock()
	for round := 0; round < ktAdmitRounds; round++ {
		items, err := e.o.store.KTInbox(ctx, ktAdmitBatch)
		if err != nil || len(items) == 0 {
			return err
		}
		for _, it := range items {
			if err := e.admitItem(ctx, it); err != nil {
				return err
			}
		}
	}
	return nil
}

// admitAddress admits the versions of one address that wait in the inbox,
// so that a request for it never waits for the background.
func (e *ktEngine) admitAddress(ctx context.Context, address string) error {
	items, err := e.o.store.KTInboxOf(ctx, address, kt.MaxPendingVersions+1)
	if err != nil || len(items) == 0 {
		return err
	}
	e.admitMu.Lock()
	defer e.admitMu.Unlock()
	for _, it := range items {
		if err := e.admitItem(ctx, it); err != nil {
			return err
		}
	}
	return nil
}

func (e *ktEngine) admitItem(ctx context.Context, it store.KTInboxItem) error {
	rec, err := e.o.store.RecordAt(ctx, it.Address, it.Version)
	if err == nil {
		idx, _ := e.indexOf(it.Address)
		rh := kt.RecordHashBytes(rec)
		_, err = e.o.store.KTAdmitItem(ctx, it, idx[:], rh[:])
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrKTHistory):
		// It cannot enter the log, and it must not hold up the others.
		e.metrics.stuck.Add(1)
		e.o.log.Error("kt: a record version cannot enter the log; see docs/key-transparency.md", "err", err)
		return e.o.store.KTStuck(ctx, it, e.o.cfg.Now())
	case errors.Is(err, store.ErrKTBusy), errors.Is(err, store.ErrKTFull):
		return err // stays in the inbox until the next epoch
	default:
		return fmt.Errorf("kt: admission of inbox item %d: %w", it.Seq, err)
	}
}

// promise returns the signed pending binding of a version.
func (e *ktEngine) promise(v store.KTVersion) (dearpost.PendingBinding, error) {
	idx, err := kt.IndexFrom(v.Idx)
	if err != nil {
		return dearpost.PendingBinding{}, err
	}
	k := promiseKey{idx, v.Version}
	if p, ok := e.promises.get(k); ok {
		return p, nil
	}
	h := v.Leaf().History()
	p := dearpost.PendingBinding{Log: e.log, Gen: e.gen, Index: idx[:], Version: v.Version, History: h[:], Epoch: v.Epoch}
	if err := p.Sign(e.o.key); err != nil {
		return p, err
	}
	e.promises.put(k, p)
	return p, nil
}

// ----- proofs -----

// errKTRetry means the record changed while the proof was assembled.
var errKTRetry = errors.New("kt: record changed, retry")

// proof returns the current record of address (nil if it does not exist)
// with its proof for a client that knows version since (section 16.7).
func (e *ktEngine) proof(ctx context.Context, address string, since uint64) (*dearpost.AddressRecord, *dearpost.KTProof, error) {
	for attempt := 0; ; attempt++ {
		rec, p, _, err := e.assemble(ctx, address, since, false)
		if !errors.Is(err, errKTRetry) || attempt == 2 {
			return rec, p, err
		}
	}
}

// history answers GET /v0/kt/history for the owner (section 16.8).
func (e *ktEngine) history(ctx context.Context, address string, since uint64) (dearpost.KTHistoryResponse, error) {
	for attempt := 0; ; attempt++ {
		rec, p, h, err := e.assemble(ctx, address, since, true)
		if errors.Is(err, errKTRetry) && attempt < 2 {
			continue
		}
		if err != nil {
			return h, err
		}
		if rec == nil {
			return h, store.ErrNotFound
		}
		h.Lookup = dearpost.LookupResponse{Record: *rec, KTProof: p}
		return h, nil
	}
}

func (e *ktEngine) assemble(ctx context.Context, address string, since uint64, withHistory bool) (*dearpost.AddressRecord, *dearpost.KTProof, dearpost.KTHistoryResponse, error) {
	var hist dearpost.KTHistoryResponse
	if err := e.admitAddress(ctx, address); err != nil && !errors.Is(err, store.ErrKTBusy) && !errors.Is(err, store.ErrKTFull) {
		return nil, nil, hist, err
	}
	idx, pi := e.indexOf(address)
	var d store.KTProofData
	err := e.o.store.KTRead(ctx, func(r store.KTReader) error {
		var err error
		d, err = r.Proof(ctx, address, idx, since, withHistory, e.quorum())
		return err
	})
	if err != nil {
		return nil, nil, hist, err
	}
	_, domain := dearpost.SplitAddress(address)
	desc, err := e.descriptor(domain)
	if err != nil {
		return nil, nil, hist, err
	}
	head, err := e.signedHead(d.Meta, d.Head)
	if err != nil {
		return nil, nil, hist, err
	}
	p := &dearpost.KTProof{Descriptor: desc, Head: head, VRFProof: pi, Path: d.Path}
	var l uint64
	if d.Leaf != nil {
		p.Leaf = d.Leaf.Wire()
		l = d.Leaf.Version
	}
	if d.Record == nil {
		if d.Leaf != nil {
			return nil, nil, hist, errors.New("kt: a leaf without an address")
		}
		return nil, p, hist, nil
	}
	var rec dearpost.AddressRecord
	if err := dearpost.Unmarshal(d.Record, &rec); err != nil {
		return nil, nil, hist, err
	}
	r := d.Version
	byVersion := map[uint64]int{}
	for i, v := range d.Versions {
		byVersion[v.Version] = i
	}
	if _, ok := byVersion[r]; r > l && !ok {
		return nil, nil, hist, errKTRetry // stored but not admitted yet
	}
	if r < l {
		return nil, nil, hist, errors.New("kt: the tree is ahead of the stored record")
	}
	// Steps back from the client's version to the leaf, signed (16.7), all
	// or nothing.
	if since >= 1 && since+1 < l && l-since-1 <= dearpost.MaxKTSteps {
		var base kt.Hash
		var back []kt.Step
		for v := since; v < l; v++ {
			i, ok := byVersion[v]
			if !ok {
				back = nil
				break
			}
			if v == since {
				base = d.Versions[i].Leaf().History()
				continue
			}
			back = append(back, kt.Step{Epoch: d.Versions[i].Epoch, RecordHash: d.Versions[i].Leaf().RecordHash})
		}
		if back != nil {
			p.Back = &dearpost.KTSteps{Log: e.log, Gen: e.gen, Index: idx[:], Epoch: head.Head.Epoch, Version: since, Base: base[:], Steps: kt.WireSteps(back)}
			if err := p.Back.Sign(e.o.key); err != nil {
				return nil, nil, hist, err
			}
		}
	}
	if r > l {
		var ahead []kt.Step
		for v := l + 1; v < r; v++ {
			i, ok := byVersion[v]
			if !ok {
				return nil, nil, hist, errors.New("kt: a waiting version is missing")
			}
			ahead = append(ahead, kt.Step{Epoch: d.Versions[i].Epoch, RecordHash: d.Versions[i].Leaf().RecordHash})
		}
		p.Ahead = kt.WireSteps(ahead)
		// A promise binds the office to versions that must survive a power
		// loss: they are synced to disk before it is signed.
		if err := e.o.store.KTSync(ctx); err != nil {
			return nil, nil, hist, err
		}
		pb, err := e.promise(d.Versions[byVersion[r]])
		if err != nil {
			return nil, nil, hist, err
		}
		p.Pending = &pb
	}
	if withHistory {
		if hist, err = historyOf(d, since, l, r); err != nil {
			return nil, nil, hist, err
		}
	}
	return &rec, p, hist, nil
}

// historyOf builds the versions part of a history answer: the longest run
// of versions ending at the record whose leaf data and records are kept.
func historyOf(d store.KTProofData, since, l, r uint64) (dearpost.KTHistoryResponse, error) {
	h := dearpost.KTHistoryResponse{Versions: []dearpost.KTVersion{}}
	start := len(d.Versions)
	for i := len(d.Versions) - 1; i >= 0; i-- {
		v := d.Versions[i]
		if v.Version <= since || d.Records[i] == nil || v.Version != r-uint64(len(d.Versions)-1-i) {
			break
		}
		start = i
	}
	run := d.Versions[start:]
	if len(run) == 0 {
		h.From = r
		switch {
		case r == l && d.Leaf != nil:
			base := d.Leaf.History()
			h.Base = base[:]
		case len(d.Versions) > 0 && d.Versions[len(d.Versions)-1].Version == r:
			base := d.Versions[len(d.Versions)-1].Leaf().History()
			h.Base = base[:]
		default:
			return h, errors.New("kt: no history for the current version")
		}
		return h, nil
	}
	h.From = run[0].Version - 1
	h.Base = append([]byte(nil), run[0].Prev...)
	for i, v := range run {
		var rec dearpost.AddressRecord
		if err := dearpost.Unmarshal(d.Records[start+i], &rec); err != nil {
			return h, err
		}
		h.Versions = append(h.Versions, dearpost.KTVersion{Epoch: v.Epoch, Record: rec})
	}
	return h, nil
}

// ----- epochs -----

// latestHead returns the latest published signed head.
func (e *ktEngine) latestHead(ctx context.Context) (store.KTMeta, dearpost.SignedHead, error) {
	var m store.KTMeta
	var sh dearpost.SignedHead
	err := e.o.store.KTRead(ctx, func(r store.KTReader) error {
		var err error
		if m, err = r.Meta(ctx); err != nil {
			return err
		}
		h, err := r.Head(ctx, m.Published)
		if err != nil {
			return err
		}
		sh, err = e.signedHead(m, h)
		return err
	})
	return m, sh, err
}

// errKTHeld means the office does not publish heads for now: a witness
// has accepted a head this office does not have, or the start check has
// not finished.
var errKTHeld = errors.New("kt: publishing is held until the witnesses agree")

// closeEpoch closes the open epoch: it applies the versions assigned to
// it, signs and stores the head, asks the witnesses to cosign, publishes
// and prunes (section 16.5). Every step can be repeated after a crash.
func (e *ktEngine) closeEpoch(ctx context.Context) error {
	e.closeMu.Lock()
	defer e.closeMu.Unlock()
	if !e.startChecked(ctx) {
		return errKTHeld
	}
	if err := e.admitInbox(ctx); err != nil && !errors.Is(err, store.ErrKTBusy) && !errors.Is(err, store.ErrKTFull) {
		e.o.log.Error("kt admission", "err", err)
	}
	st := e.o.store
	m, err := e.meta(ctx)
	if err != nil {
		return err
	}
	E := m.Published + 1
	if m, err = st.KTSeal(ctx, E, e.o.cfg.Now().Unix()); err != nil {
		return err
	}
	var update dearpost.KTUpdate
	var superseded []store.KTVersion
	var row store.KTHead
	var data []byte
	err = st.KTRead(ctx, func(r store.KTReader) error {
		var err error
		if row, err = r.Head(ctx, E); err != nil {
			return err
		}
		data, err = r.Update(ctx, E)
		return err
	})
	switch {
	case err == nil:
		// Built before an interruption: publish what was signed.
		if err := dearpost.Unmarshal(data, &update); err != nil {
			return err
		}
		if update.Head, err = e.signedHead(m, row); err != nil {
			return err
		}
		for _, c := range update.Changes {
			if c.Old != nil {
				superseded = append(superseded, store.KTVersion{Idx: c.Index, Version: c.Old.Version})
			}
		}
	case errors.Is(err, store.ErrNotFound):
		if update, superseded, err = e.build(ctx, m, E); err != nil {
			return err
		}
	default:
		return err
	}
	if err := e.mark(update.Head.Head); err != nil {
		return err
	}
	if cosigs := e.collectCosigs(ctx, update, nil); len(cosigs) > 0 {
		if err := st.KTSetCosigs(ctx, E, dearpost.MustMarshal(cosigs)); err != nil {
			return err
		}
	}
	if err := st.KTPublish(ctx, E, superseded, ktKeepVersions); err != nil {
		return err
	}
	e.prune(ctx, E)
	return nil
}

// prune deletes what the log no longer keeps, in transactions of bounded
// size, until nothing is left or the time budget is spent; what is left
// waits for the next epoch. It runs at least one transaction an epoch, so
// a slow disk delays pruning but never stops it.
func (e *ktEngine) prune(ctx context.Context, published uint64) {
	deadline := time.Now().Add(e.pruneBudget)
	for {
		more, err := e.o.store.KTPrune(ctx, published, ktKeepUpdates, ktKeepSigs, e.pruneBatch, e.o.cfg.Now())
		if err != nil {
			e.o.log.Warn("kt prune", "err", err)
			return
		}
		if !more {
			return
		}
		if !time.Now().Before(deadline) {
			e.o.log.Warn("kt prune: time budget spent, continuing next epoch")
			return
		}
	}
}

func (e *ktEngine) build(ctx context.Context, m store.KTMeta, E uint64) (dearpost.KTUpdate, []store.KTVersion, error) {
	st := e.o.store
	var u dearpost.KTUpdate
	if err := st.KTResetBuild(ctx, E); err != nil {
		return u, nil, err
	}
	var prevRow store.KTHead
	if err := st.KTRead(ctx, func(r store.KTReader) error {
		var err error
		prevRow, err = r.Head(ctx, E-1)
		return err
	}); err != nil {
		return u, nil, err
	}
	vs, err := st.KTChanges(ctx, E)
	if err != nil {
		return u, nil, err
	}
	// The build reads only sealed epochs, which no write changes, so it
	// does not hold a transaction that would stall every other request.
	tree := st.KTSealedTree()
	var changes []kt.Change
	var superseded []store.KTVersion
	var added uint64
	u.Changes = []dearpost.KTChange{}
	for _, v := range vs {
		idx, err := kt.IndexFrom(v.Idx)
		if err != nil {
			return u, nil, err
		}
		n := v.Leaf()
		c := kt.Change{Index: idx, New: n}
		kc := dearpost.KTChange{Index: v.Idx, New: *n.Wire()}
		old, ok, err := tree.Leaf(ctx, idx, E-1)
		if err != nil {
			return u, nil, err
		}
		if ok {
			if n.Version != old.Version+1 || n.Prev != old.History() {
				return u, nil, fmt.Errorf("%w: version does not continue its leaf", kt.ErrInconsistent)
			}
			c.Old = &old
			kc.Old = old.Wire()
			superseded = append(superseded, store.KTVersion{Idx: v.Idx, Version: old.Version})
		} else {
			if !n.Prev.IsZero() || n.Version != 1 {
				return u, nil, fmt.Errorf("%w: a new leaf is not a first version", kt.ErrInconsistent)
			}
			added++
		}
		changes = append(changes, c)
		u.Changes = append(u.Changes, kc)
	}
	var b kt.Built
	if len(changes) > 0 {
		if b, err = kt.Build(ctx, tree, E, changes); err != nil {
			return u, nil, err
		}
	}
	root := prevRow.Root
	u.Path = dearpost.KTPath{Bitmap: []byte{}, Siblings: []byte{}}
	if len(changes) > 0 {
		if !bytes.Equal(b.OldRoot[:], prevRow.Root) {
			return u, nil, fmt.Errorf("%w: the stored tree does not give the previous root", kt.ErrInconsistent)
		}
		if err := st.KTWriteNodes(ctx, E, b.Nodes, ktNodeChunk); err != nil {
			return u, nil, err
		}
		root, u.Path = b.NewRoot[:], b.Path
	}
	u.Head = dearpost.SignedHead{
		Head: dearpost.TreeHead{V: dearpost.Version, Log: m.Log, Gen: m.Generation, Epoch: E, Time: uint64(m.SealedTime),
			Size: prevRow.Size + added, Root: root, VRFKey: m.VRFKey, Prev: prevRow.Chain},
		Cosigs: []dearpost.Cosignature{},
	}
	if err := u.Head.Sign(e.o.key); err != nil {
		return u, nil, err
	}
	if err := st.KTStoreHead(ctx, headRow(u.Head), dearpost.MustMarshal(u)); err != nil {
		return u, nil, err
	}
	return u, superseded, nil
}

// due reports whether the open epoch should be closed.
func (e *ktEngine) due(ctx context.Context) (bool, error) {
	m, sh, err := e.latestHead(ctx)
	if err != nil {
		return false, err
	}
	return m.Sealed > m.Published || !e.o.cfg.Now().Before(time.Unix(int64(sh.Head.Time), 0).Add(kt.EpochLength)), nil
}

// untilClose returns the time until the open epoch closes.
func (e *ktEngine) untilClose(ctx context.Context) time.Duration {
	_, sh, err := e.latestHead(ctx)
	if err != nil {
		return kt.EpochLength
	}
	return max(time.Second, time.Unix(int64(sh.Head.Time), 0).Add(kt.EpochLength).Sub(e.o.cfg.Now())+time.Minute)
}

// sweep admits versions left in the inbox, closes the epoch when it is due
// and asks witnesses that have not cosigned the latest head again.
func (e *ktEngine) sweep(ctx context.Context) {
	if !e.sweepMu.TryLock() {
		return // the previous sweep is still running
	}
	defer e.sweepMu.Unlock()
	e.historyFailures.cleanup(e.o.cfg.Now())
	e.historyDevices.cleanup(e.o.cfg.Now())
	e.reportLimit.cleanup(e.o.cfg.Now())
	e.cosignFailures.cleanup(e.o.cfg.Now())
	if now := e.o.cfg.Now(); now.Sub(e.restartsPruned) >= 24*time.Hour {
		// Restarts of stalled logs are kept a year, also for logs that
		// never restart again.
		if err := e.o.store.KTWitnessPruneRestarts(ctx, now.Unix()-ktWitnessKeepRestarts); err != nil {
			e.o.log.Warn("kt witness restarts", "err", err)
		} else {
			e.restartsPruned = now
		}
	}
	if err := e.admitInbox(ctx); err != nil && !errors.Is(err, store.ErrKTBusy) && !errors.Is(err, store.ErrKTFull) {
		e.o.log.Error("kt admission", "err", err)
	}
	if due, err := e.due(ctx); err != nil {
		e.o.log.Error("kt", "err", err)
	} else if due {
		if err := e.closeEpoch(ctx); err != nil && !errors.Is(err, errKTHeld) {
			e.o.log.Error("kt close epoch", "err", err)
		}
		return
	}
	e.retryCosigs(ctx)
}

// run sweeps the log often enough for the cosignature backoff, until ctx
// is done.
func (e *ktEngine) run(ctx context.Context) {
	t := time.NewTicker(ktCosignBackoff[0])
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.sweep(ctx)
		}
	}
}

// ----- the start check -----

// startChecked reports whether the office may publish heads: once every
// witness has answered without a head this office lacks, or after
// ktStartGrace if some never answered. A witness ahead of the office holds
// publishing until the operator starts a new generation (section 16.12).
func (e *ktEngine) startChecked(ctx context.Context) bool {
	e.startMu.Lock()
	defer e.startMu.Unlock()
	s := &e.start
	if s.behind {
		return false
	}
	if s.done || len(e.o.cfg.KTWitnesses) == 0 {
		s.done = true
		return true
	}
	now := e.o.cfg.Now()
	if !s.last.IsZero() && now.Sub(s.last) < ktCheckEvery && now.Sub(s.since) < ktStartGrace {
		return false
	}
	s.last = now
	ahead, silent := e.checkWitnesses(ctx)
	switch {
	case len(ahead) > 0:
		s.behind = true
		e.metrics.behind.Store(1)
		e.o.log.Error("kt: witnesses have accepted heads of this log that this office does not have; it publishes nothing until a new generation is started (docs/key-transparency.md)", "witnesses", strings.Join(ahead, ","))
		return false
	case len(silent) == 0:
		s.done = true
		return true
	case now.Sub(s.since) >= ktStartGrace:
		e.o.log.Error("kt: witnesses did not answer the start check; publishing without them", "witnesses", strings.Join(silent, ","))
		s.done = true
		return true
	}
	return false
}

// checkWitnesses asks every witness for the last head of this log it has
// accepted and returns the witnesses that are ahead of this office and
// those that did not answer.
func (e *ktEngine) checkWitnesses(ctx context.Context) (ahead, silent []string) {
	ctx, cancel := context.WithTimeout(ctx, ktCosignTimeout)
	defer cancel()
	type answer struct {
		ahead, silent bool
	}
	ws := e.o.cfg.KTWitnesses
	answers := make([]answer, len(ws))
	var wg sync.WaitGroup
	for i, w := range ws {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := e.witnessAhead(ctx, w)
			answers[i] = answer{ahead: a, silent: err != nil}
		}()
	}
	wg.Wait()
	for i, a := range answers {
		switch {
		case a.ahead:
			ahead = append(ahead, ws[i])
		case a.silent:
			silent = append(silent, ws[i])
		}
	}
	return ahead, silent
}

// witnessAhead reports whether a witness has accepted a head signed by
// this office that the office does not have: a later epoch or generation,
// or another chain for an epoch it has. A head the office stored but had
// not published when it stopped (a restart during the cosign round) is
// one it has: closeEpoch publishes that same head.
func (e *ktEngine) witnessAhead(ctx context.Context, w string) (bool, error) {
	var wr dearpost.KTWitnessedResponse
	status, _, err := e.o.ktFetch(ctx, w, http.MethodGet, "/v0/federation/kt/witnessed/"+url.PathEscape(e.log), e.o.cfg.Domains[0], nil, maxLookupAnswer, &wr)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil
	}
	if status != http.StatusOK {
		return false, fmt.Errorf("kt: witness answered %d", status)
	}
	h := wr.Head
	if h.Head.Log != e.log || h.Verify(e.o.key.Public()) != nil && (e.o.keyChange == nil || h.Verify(e.o.keyChange.Previous) != nil) {
		return false, errors.New("kt: witness answered with a head this office did not sign")
	}
	if h.Head.Gen != e.gen {
		return h.Head.Gen > e.gen, nil
	}
	var mine store.KTHead
	have := true
	err = e.o.store.KTRead(ctx, func(r store.KTReader) error {
		var err error
		mine, err = r.Head(ctx, h.Head.Epoch)
		if errors.Is(err, store.ErrNotFound) {
			have, err = false, nil
		}
		return err
	})
	if err != nil {
		return false, err
	}
	return !have || !bytes.Equal(mine.Chain, h.Head.Chain()), nil
}

// ----- cosignatures -----

// collectCosigs asks the configured witnesses to cosign the head of an
// update, those in only if not nil, and returns the valid cosignatures
// together with the ones the head already has.
func (e *ktEngine) collectCosigs(ctx context.Context, u dearpost.KTUpdate, only map[string]bool) []dearpost.Cosignature {
	witnesses := e.o.cfg.KTWitnesses
	have := map[string]bool{}
	out := append([]dearpost.Cosignature{}, u.Head.Cosigs...)
	for _, c := range out {
		have[c.Witness] = true
	}
	body := dearpost.MustMarshal(dearpost.KTUpdate{Head: dearpost.SignedHead{Head: u.Head.Head, Sig: u.Head.Sig, Cosigs: []dearpost.Cosignature{}}, Changes: u.Changes, Path: u.Path})
	ctx, cancel := context.WithTimeout(ctx, ktCosignTimeout)
	defer cancel()
	type answer struct {
		w   string
		c   dearpost.Cosignature
		err error
	}
	var ask []string
	for _, w := range witnesses {
		if !have[w] && (only == nil || only[w]) {
			ask = append(ask, w)
		}
	}
	answers := make([]answer, len(ask))
	var wg sync.WaitGroup
	cp := u.Head.Head.Checkpoint()
	for i, w := range ask {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := e.askWitness(ctx, w, body, cp)
			answers[i] = answer{w, c, err}
		}()
	}
	wg.Wait()
	now := e.o.cfg.Now()
	e.cosignMu.Lock()
	defer e.cosignMu.Unlock()
	for _, a := range answers {
		if a.err != nil {
			n := e.cosignFails[a.w]
			e.nextTryAt[a.w] = now.Add(ktCosignBackoff[min(n, len(ktCosignBackoff)-1)])
			e.cosignFails[a.w] = n + 1
			continue
		}
		delete(e.cosignFails, a.w)
		delete(e.nextTryAt, a.w)
		out = append(out, a.c)
	}
	return out
}

func (e *ktEngine) askWitness(ctx context.Context, w string, body []byte, cp dearpost.Checkpoint) (dearpost.Cosignature, error) {
	var c dearpost.Cosignature
	status, code, err := e.o.ktFetch(ctx, w, http.MethodPost, "/v0/federation/kt/cosign/"+url.PathEscape(w), e.log, body, maxLookupAnswer, &c)
	if err != nil {
		return c, err
	}
	if status != http.StatusOK {
		return c, fmt.Errorf("kt: witness answered %d %s", status, code)
	}
	d, err := e.o.resolver.Descriptor(ctx, w)
	if err != nil {
		return c, err
	}
	if c.Witness != w || c.Verify(d.DomainKey, cp) != nil {
		return c, errors.New("kt: invalid cosignature")
	}
	return c, nil
}

// retryCosigs asks witnesses without a cosignature on the latest head
// again, each after its backoff.
func (e *ktEngine) retryCosigs(ctx context.Context) {
	if len(e.o.cfg.KTWitnesses) == 0 {
		return
	}
	m, sh, err := e.latestHead(ctx)
	// The first head of a generation went out without a round of
	// closeEpoch: this is its first, once the start check allows one.
	if err != nil || m.Published == 0 && !e.startChecked(ctx) {
		return
	}
	now := e.o.cfg.Now()
	have := map[string]bool{}
	for _, c := range sh.Cosigs {
		have[c.Witness] = true
	}
	only := map[string]bool{}
	e.cosignMu.Lock()
	for _, w := range e.o.cfg.KTWitnesses {
		if !have[w] && !now.Before(e.nextTryAt[w]) {
			only[w] = true
		}
	}
	e.cosignMu.Unlock()
	if len(only) == 0 {
		return
	}
	// Epoch 0 has no update: it is sent as one without changes.
	u := dearpost.KTUpdate{Changes: []dearpost.KTChange{}, Path: dearpost.KTPath{Bitmap: []byte{}, Siblings: []byte{}}}
	if m.Published > 0 {
		var data []byte
		if err := e.o.store.KTRead(ctx, func(r store.KTReader) error {
			var err error
			data, err = r.Update(ctx, m.Published)
			return err
		}); err != nil {
			return
		}
		if dearpost.Unmarshal(data, &u) != nil {
			return
		}
	}
	u.Head = sh
	cosigs := e.collectCosigs(ctx, u, only)
	if len(cosigs) > len(sh.Cosigs) {
		if err := e.o.store.KTSetCosigs(ctx, m.Published, dearpost.MustMarshal(cosigs)); err != nil {
			e.o.log.Warn("kt cosigs", "err", err)
		}
	}
}

// ----- log answers -----

func (e *ktEngine) logResponse(ctx context.Context) (dearpost.KTLogResponse, error) {
	_, sh, err := e.latestHead(ctx)
	if err != nil {
		return dearpost.KTLogResponse{}, err
	}
	d, err := e.descriptor(e.log)
	return dearpost.KTLogResponse{Descriptor: d, Head: sh}, err
}

// headsResponse returns heads from to to, with the signed head of the last
// one while its signature is kept (section 16.10).
func (e *ktEngine) headsResponse(ctx context.Context, from, to uint64) (dearpost.KTHeadsResponse, error) {
	var r dearpost.KTHeadsResponse
	err := e.o.store.KTRead(ctx, func(kr store.KTReader) error {
		m, err := kr.Meta(ctx)
		if err != nil {
			return err
		}
		if from > to || to-from >= dearpost.MaxKTHeads || to > m.Published {
			return store.ErrNotFound
		}
		rows, err := kr.Heads(ctx, from, to)
		if err != nil {
			return err
		}
		if uint64(len(rows)) != to-from+1 {
			return store.ErrNotFound
		}
		for _, h := range rows {
			r.Heads = append(r.Heads, e.treeHead(m, h))
		}
		if last := rows[len(rows)-1]; last.Sig != nil {
			sh, err := e.signedHead(m, last)
			if err != nil {
				return err
			}
			r.Last = &sh
		}
		return nil
	})
	if err != nil {
		return r, err
	}
	r.Descriptor, err = e.descriptor(e.log)
	return r, err
}

// snapshot returns the metrics.
func (e *ktEngine) snapshot(ctx context.Context) map[string]int64 {
	out := map[string]int64{
		"refused_writes": e.metrics.refusedWrites.Load(),
		"log_full":       e.metrics.logFull.Load(),
		"behind":         e.metrics.behind.Load(),
		"generation":     int64(e.gen),
		"cosign_slow":    e.metrics.cosignSlow.Load(),
	}
	if n, err := e.o.store.KTStuckCount(ctx); err == nil {
		out["stuck_versions"] = n
	}
	if n, err := e.o.store.KTWitnessStalledCount(ctx); err == nil {
		out["stalled_logs"] = n
	}
	if n, err := e.o.store.KTWitnessRestartCount(ctx); err == nil {
		out["stalled_restarts"] = n
	}
	if m, sh, err := e.latestHead(ctx); err == nil {
		out["published_epoch"] = int64(m.Published)
		out["latest_cosignatures"] = int64(len(sh.Cosigs))
	}
	return out
}

// KTMetrics returns counters of key transparency for monitoring. None of
// them names an address.
func (o *Office) KTMetrics(ctx context.Context) map[string]int64 { return o.kt.snapshot(ctx) }

func parseEpoch(s string) (uint64, bool) {
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

// byteBudget limits the bytes served per key and hour.
type byteBudget struct {
	mu      sync.Mutex
	perHour float64
	buckets map[string]*bucket
}

func newByteBudget(perHour float64) *byteBudget {
	return &byteBudget{perHour: perHour, buckets: map[string]*bucket{}}
}

// take takes n bytes for key, or returns how long to wait for them.
func (b *byteBudget) take(key string, n int, now time.Time) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := b.buckets[key]
	if k == nil {
		k = &bucket{tokens: b.perHour, last: now}
		b.buckets[key] = k
	}
	k.tokens = min(b.perHour, k.tokens+now.Sub(k.last).Hours()*b.perHour)
	k.last = now
	if k.tokens >= float64(n) {
		k.tokens -= float64(n)
		return true, 0
	}
	return false, time.Duration((float64(n) - k.tokens) / b.perHour * float64(time.Hour))
}
