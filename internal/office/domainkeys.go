package office

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/maphash"
	"path/filepath"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// When another domain changes its domain key (PROTOCOL.md, section 5.1): a
// key that the remembered one signed counts at once; any other waits until
// the domain has shown it for 72 hours, or until the operator accepts it
// (postoffice accept-key). Meanwhile its requests get an answer that makes
// the other post office try again, and ours to it wait, so no letter is
// lost or sent back.

// errKeyWaits means the domain's descriptor carries a new key that does not
// count yet.
var errKeyWaits = errors.New("the domain has a new domain key that does not count yet")

// newDomainKeysPerDay is how many domains under one registrable domain are
// remembered for the first time in a day, after as many at once: far more
// than a university has departments, and a bound on the rows that whoever
// makes up names under a domain of theirs can leave here for good. A
// domain past it is asked to come back, and its letters wait there.
const newDomainKeysPerDay = 256

// errNewDomains means that too many domains under one registrable domain
// were seen for the first time; the next one can be after wait.
type errNewDomains struct{ wait time.Duration }

func (e *errNewDomains) Error() string { return "too many new domains under one registrable domain" }

const (
	// keyWaitRetry is when a post office whose key waits is asked to come
	// back. It comes back often rather than at the end of the wait, which
	// depends on what our looks find.
	keyWaitRetry = time.Hour
	// keyLookEvery is how often the office looks at a domain whose key
	// waits, give or take a quarter.
	keyLookEvery = 6 * time.Hour
	// keyLookAgain is how long after a look that failed the next is tried.
	keyLookAgain = 15 * time.Minute
	// keyLookers is how many domains are looked at at once.
	keyLookers = 16
)

// domainKeyCounts applies the rule for changed domain keys to a verified
// descriptor of another domain, which was fetched at the time at. It returns
// nil if the descriptor's key is the remembered one, if there is none, or
// once the key counts, and errKeyWaits while it does not.
func (o *Office) domainKeyCounts(ctx context.Context, domain string, d dearpost.OfficeDescriptor, at time.Time) error {
	_, err := o.rememberedKeyCounts(ctx, domain, d, at)
	return err
}

// rememberedKeyCounts is domainKeyCounts that also returns the fingerprint
// remembered before, nil if there was none.
func (o *Office) rememberedKeyCounts(ctx context.Context, domain string, d dearpost.OfficeDescriptor, at time.Time) (known []byte, err error) {
	known, waits, err := o.store.DomainKey(ctx, domain)
	if err != nil || known == nil {
		return nil, err
	}
	return known, o.keyCounts(ctx, domain, d, at, known, waits)
}

func (o *Office) keyCounts(ctx context.Context, domain string, d dearpost.OfficeDescriptor, at time.Time, known []byte, waits bool) error {
	next := d.DomainKey.Fingerprint()
	if bytes.Equal(known, next) {
		if waits {
			o.log.Info("domain shows its remembered key again; its new key no longer waits", "domain", domain)
			return o.store.EndKeyWait(ctx, domain)
		}
		return nil
	}
	if d.Follows(known) {
		if err := o.store.ReplaceDomainKey(ctx, domain, known, next); err != nil {
			return err
		}
		o.log.Warn("domain key changed, signed by the old key", "domain", domain, "old", hex.EncodeToString(known), "new", hex.EncodeToString(next))
		return nil
	}
	taken, err := o.store.LookDomainKey(ctx, domain, registrable(domain), known, next, at)
	switch {
	case errors.Is(err, store.ErrKeyWaitsFull):
		o.log.Warn("domain key changed, and too many domains wait for a new key to start its 72 hours", "domain", domain)
		return errKeyWaits
	case err != nil:
		return err
	case taken:
		o.log.Warn("domain key changed: the domain has shown the new one for 72 hours", "domain", domain, "old", hex.EncodeToString(known), "new", hex.EncodeToString(next))
		return nil
	case !waits:
		o.log.Warn("domain key changed without a signature of the old key; letters of the domain wait until it has shown the new key for 72 hours, or until you accept it (postoffice accept-key)", "domain", domain, "old", hex.EncodeToString(known), "new", hex.EncodeToString(next))
	}
	return errKeyWaits
}

// keyLooks looks at the domains whose new keys wait, whether or not anyone
// writes: the 72 hours count only looks that found the same key.
type keyLooks struct {
	seed  maphash.Seed
	tried map[string]time.Time // when a look was last tried; only run uses it
}

func newKeyLooks() *keyLooks {
	return &keyLooks{seed: maphash.MakeSeed(), tried: map[string]time.Time{}}
}

// every returns how long after the look at seen the next one at a domain
// falls, which nobody outside can tell.
func (k *keyLooks) every(domain string, seen uint64) time.Duration {
	var h maphash.Hash
	h.SetSeed(k.seed)
	h.WriteString(domain)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seen)
	h.Write(b[:])
	return keyLookEvery*3/4 + time.Duration(h.Sum64()%uint64(keyLookEvery/2))
}

// lookAtWaitingKeys makes the looks that are due.
func (o *Office) lookAtWaitingKeys(ctx context.Context, k *keyLooks) {
	now := o.cfg.Now()
	if err := o.store.PruneKeyWaits(ctx, now); err != nil {
		o.log.Error("waiting domain keys", "err", err)
		return
	}
	waits, err := o.store.KeyWaits(ctx)
	if err != nil {
		o.log.Error("waiting domain keys", "err", err)
		return
	}
	waiting := map[string]bool{}
	slots := make(chan struct{}, keyLookers)
	var wg sync.WaitGroup
	for _, w := range waits {
		waiting[w.Domain] = true
		if within(now, time.Unix(int64(w.Seen), 0), k.every(w.Domain, w.Seen)) || within(now, k.tried[w.Domain], keyLookAgain) {
			continue
		}
		k.tried[w.Domain] = now
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			d, fresh, err := o.resolver.Refresh(ctx, w.Domain)
			if err != nil || !fresh {
				return // no look: the domain was not asked, or said nothing
			}
			if err := o.domainKeyCounts(ctx, w.Domain, d, o.cfg.Now()); err != nil && !errors.Is(err, errKeyWaits) && ctx.Err() == nil {
				o.log.Error("waiting domain key", "domain", w.Domain, "err", err)
			}
		}()
	}
	wg.Wait()
	for domain := range k.tried {
		if !waiting[domain] {
			delete(k.tried, domain)
		}
	}
}

// DomainKeys is what the post office in a data directory knows of the key
// of another domain.
type DomainKeys struct {
	Known []byte // fingerprint of the remembered key
	// Waiting is the fingerprint of a new key that waits, or nil; Since
	// and Until are when its 72 hours began, and end if every look goes on
	// finding it.
	Waiting      []byte
	Since, Until time.Time
}

// OtherDomainKey tells what the post office whose data is in dataDir, and
// which may be running, knows of the key of a domain. With accept, that key
// becomes the remembered one first.
func OtherDomainKey(ctx context.Context, dataDir, domain string, accept []byte) (DomainKeys, error) {
	st, err := store.DomainKeyAt(ctx, filepath.Join(dataDir, databaseFile), domain, accept)
	if errors.Is(err, store.ErrNoDomainKey) {
		return DomainKeys{}, fmt.Errorf("the post office has no key of %s: the next one it meets counts at once", domain)
	}
	if err != nil {
		return DomainKeys{}, err
	}
	k := DomainKeys{Known: st.Known}
	if st.Waits != nil {
		k.Waiting = st.Waits.Fingerprint
		k.Since = time.Unix(int64(st.Waits.Since), 0)
		k.Until = k.Since.Add(dearpost.KeyChangeWait)
	}
	return k, nil
}
