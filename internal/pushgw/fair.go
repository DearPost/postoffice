package pushgw

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// fairSlots hands out a fixed number of slots fairly among keys, the
// registrable domains of post offices.
//
//   - A key holds at most its share of the slots at once.
//   - When no slot is free, callers wait in a queue of their key, and a
//     freed slot goes to the next key in turn (round robin over the keys
//     that wait), whatever the number of callers each key has waiting. A
//     busy post office therefore gets no more turns than a quiet one, and
//     no fewer.
//   - Keys of post offices that are new, known for less than a week, take
//     a slot beyond newCap together only when no established key waits.
//     While new keys hold newCap or more, freed slots go to the waiting
//     established keys first; under it, established and new keys are
//     served in turn. So many new domains made for the purpose delay an
//     established post office by at most one freed slot, and no slot stays
//     idle while anyone waits: when all post offices are new, as on a new
//     gateway, they share all the slots. A key's status follows the latest
//     caller, also while it holds or waits for slots.
//   - The waiting room is bounded (limitWaiting) and max-min fair: when it
//     is full, a caller takes the place of the newest waiter of the key
//     with the most waiters, if that key has at least two more than the
//     caller's; an established caller takes the place of a new key's
//     waiter if that key has more waiters than the caller's. Only a key at
//     its own bound, or one among keys of as few waiters, is refused.
//
// Everything is O(1) per call, amortized. Keys and waiters exist only
// while a caller holds or waits for a slot, so the memory is bounded by the
// callers.
type fairSlots struct {
	mu      sync.Mutex
	n       int // slots
	newCap  int // slots that new keys may hold together
	held    int
	newHeld int
	keys    map[string]*fairKey
	// ready lists the keys that wait and may take a slot (below their
	// share): [0] established, [1] new. A key is in ready iff it has
	// waiters and holds less than its share.
	ready [2]list.List
	turn  int // the list that gets the next freed slot

	// Bounds of the waiting callers, if not 0: per key, in all, and of new
	// keys in all.
	maxKeyWaiting, maxWaiting, maxNewWaiting int
	waiting, newWaiting                      int
	// byWaiters: the keys that wait, by ring and number of waiters.
	byWaiters countIndex
	// suffixes: per private suffix and per name under it, the callers that
	// hold or wait for a slot (acquireDom).
	suffixes map[string]int

	// testHookGranted, if set (tests only), is called with the key of
	// each waiting caller granted a slot, in order, under mu.
	testHookGranted func(key string)
}

// countIndex keeps items in two rings by a count of each, to find one with
// the largest count in O(1), amortized. Counts are bounded by the caller.
type countIndex struct {
	by  [2][]*list.List // by[r][c]: the items of ring r with count c ≥ 1
	top [2]int          // at least the largest count in by[r] with an item
}

// add puts v with count c in ring r; for c ≤ 0 it does nothing and returns
// nil.
func (x *countIndex) add(r, c int, v any) *list.Element {
	if c <= 0 {
		return nil
	}
	for len(x.by[r]) <= c {
		x.by[r] = append(x.by[r], list.New())
	}
	x.top[r] = max(x.top[r], c)
	return x.by[r][c].PushBack(v)
}

// remove takes out e, added with ring r and count c; e may be nil.
func (x *countIndex) remove(r, c int, e *list.Element) {
	if e != nil {
		x.by[r][c].Remove(e)
	}
}

// max returns the item of ring r with the largest count that came to it
// last, and its count, or nil.
func (x *countIndex) max(r int) (any, int) {
	for ; x.top[r] > 0; x.top[r]-- {
		if l := x.by[r][x.top[r]]; l.Len() > 0 {
			return l.Back().Value, x.top[r]
		}
	}
	return nil, 0
}

// first returns the item of ring r with the largest count that came to it
// first, and its count, or nil.
func (x *countIndex) first(r int) (any, int) {
	for ; x.top[r] > 0; x.top[r]-- {
		if l := x.by[r][x.top[r]]; l.Len() > 0 {
			return l.Front().Value, x.top[r]
		}
	}
	return nil, 0
}

// empty reports whether no item is left.
func (x *countIndex) empty() bool {
	for r := range x.by {
		for _, l := range x.by[r] {
			if l.Len() > 0 {
				return false
			}
		}
	}
	return true
}

type fairKey struct {
	name    string
	share   int
	waitCap int // its callers that may wait, from the latest; 0: maxKeyWaiting
	isNew   bool
	held    int
	waiters list.List     // of *fairWaiter, oldest first
	elem    *list.Element // in fairSlots.ready, or nil
	byElem  *list.Element // in fairSlots.byWaiters, or nil
}

type fairWaiter struct {
	ready   chan struct{} // closed when granted, or when displaced
	granted bool
	gone    bool // displaced by a caller of a key with fewer waiters
}

func newFairSlots(n, newCap int) *fairSlots {
	n = max(n, 1)
	return &fairSlots{n: n, newCap: min(max(newCap, 1), n), keys: map[string]*fairKey{}, suffixes: map[string]int{}}
}

// acquireDom is acquire for a post office of d, its key prefix plus its
// registrable domain. Under a private suffix the key is its name, with a
// namePart-th of share, and the callers that hold or wait for a slot are
// bounded per suffix by what one key may hold and have waiting (twice
// share if waiting is not bounded per key), and per name by a namePart-th
// of that: one name cannot take the turns of the others, and many names
// together no more than one registrable domain. A caller past those
// bounds is refused at once.
func (f *fairSlots) acquireDom(ctx context.Context, prefix string, d dom, share int, isNew bool, wait time.Duration) (func(), bool) {
	return f.acquireDomWaiting(ctx, prefix, d, share, 0, 0, isNew, wait)
}

// acquireDomWaiting is acquireDom with the callers that may wait given per
// call: groupWait for the registrable domain (for a name, all names of its
// suffix together, with the suffix's share) and nameWait for a name under a
// private suffix; 0 takes the bounds of limitWaiting.
func (f *fairSlots) acquireDomWaiting(ctx context.Context, prefix string, d dom, share, groupWait, nameWait int, isNew bool, wait time.Duration) (func(), bool) {
	if d.name == "" {
		return f.acquireWaiting(ctx, prefix+d.group, share, groupWait, isNew, wait)
	}
	nameShare := max(1, share/namePart)
	outer := 2 * share
	if f.maxKeyWaiting > 0 {
		outer = share + f.maxKeyWaiting
	}
	nameOuter := max(1, outer/namePart)
	if groupWait > 0 {
		outer, nameOuter = share+groupWait, nameShare+nameWait
	}
	gk, nk := prefix+d.group, prefix+d.nameKey()
	f.mu.Lock()
	if f.suffixes[gk] >= outer || f.suffixes[nk] >= nameOuter {
		f.mu.Unlock()
		return nil, false
	}
	f.suffixes[gk]++
	f.suffixes[nk]++
	f.mu.Unlock()
	done := func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, k := range [...]string{gk, nk} {
			if f.suffixes[k]--; f.suffixes[k] <= 0 {
				delete(f.suffixes, k)
			}
		}
	}
	release, ok := f.acquireWaiting(ctx, nk, nameShare, nameWait, isNew, wait)
	if !ok {
		done()
		return nil, false
	}
	return sync.OnceFunc(func() {
		release()
		done()
	}), true
}

// limitWaiting bounds the callers that may wait: per key, in all, and of
// new keys in all. 0 leaves a bound out.
func (f *fairSlots) limitWaiting(perKey, all, allNew int) *fairSlots {
	f.maxKeyWaiting, f.maxWaiting, f.maxNewWaiting = perKey, all, allNew
	return f
}

func (k *fairKey) ring() int {
	if k.isNew {
		return 1
	}
	return 0
}

// acquire takes a slot for key, waiting at most wait or until ctx ends.
// share is the most slots the key may hold at once; isNew marks a key of a
// new post office. When ok, release gives the slot back.
func (f *fairSlots) acquire(ctx context.Context, key string, share int, isNew bool, wait time.Duration) (release func(), ok bool) {
	return f.acquireWaiting(ctx, key, share, 0, isNew, wait)
}

// acquireWaiting is acquire with the callers of key that may wait set by
// this call, as by limitWaiting for every key; 0 takes limitWaiting's.
func (f *fairSlots) acquireWaiting(ctx context.Context, key string, share, waitCap int, isNew bool, wait time.Duration) (release func(), ok bool) {
	f.mu.Lock()
	k := f.keys[key]
	if k == nil {
		k = &fairKey{name: key}
		f.keys[key] = k
	}
	k.waitCap = waitCap
	f.restatus(k, isNew, max(share, 1))
	if f.ready[0].Len()+f.ready[1].Len() == 0 && f.mayTake(k) {
		f.take(k)
		f.mu.Unlock()
		return f.releaser(k), true
	}
	if wait <= 0 || !f.mayWait(k) && !f.displace(k) {
		f.forget(k)
		f.mu.Unlock()
		return nil, false
	}
	w := &fairWaiter{ready: make(chan struct{})}
	f.unindex(k)
	e := k.waiters.PushBack(w)
	f.index(k)
	f.waiting++
	if k.isNew {
		f.newWaiting++
	}
	f.enqueue(k)
	// A slot may be free that only waiting callers held up.
	f.dispatch()
	f.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-w.ready:
		if w.granted {
			return f.releaser(k), true
		}
		return nil, false
	case <-timer.C:
	case <-ctx.Done():
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if w.granted {
		return f.releaser(k), true
	}
	if !w.gone {
		f.dropWaiter(k, e)
	}
	return nil, false
}

// dropWaiter removes the waiter e of k.
func (f *fairSlots) dropWaiter(k *fairKey, e *list.Element) {
	f.unindex(k)
	k.waiters.Remove(e)
	f.index(k)
	f.unwait(k)
	if k.waiters.Len() == 0 && k.elem != nil {
		f.ready[k.ring()].Remove(k.elem)
		k.elem = nil
	}
	f.forget(k)
}

// restatus sets the status and the share of k. For a key that holds or
// waits for slots, its counts move along with it.
func (f *fairSlots) restatus(k *fairKey, isNew bool, share int) {
	k.share = share
	if k.isNew != isNew {
		f.unindex(k)
		if k.elem != nil {
			f.ready[k.ring()].Remove(k.elem)
			k.elem = nil
		}
		d := 1
		if !isNew {
			d = -1
		}
		f.newHeld += d * k.held
		f.newWaiting += d * k.waiters.Len()
		k.isNew = isNew
		f.index(k)
	}
	if k.elem != nil && k.held >= k.share {
		f.ready[k.ring()].Remove(k.elem)
		k.elem = nil
	}
	f.enqueue(k)
	f.dispatch()
}

// displace makes room for a waiter of k in a full waiting room, in place of
// the newest waiter of the key with the most waiters (see fairSlots). It
// reports whether it did.
func (f *fairSlots) displace(k *fairKey) bool {
	n := k.waiters.Len()
	if c := f.keyWaiting(k); c != 0 && n >= c {
		return false
	}
	var v *fairKey
	if x, c := f.byWaiters.max(1); !k.isNew && x != nil && c > n {
		v = x.(*fairKey)
	} else if x, c := f.byWaiters.max(k.ring()); x != nil && c > n+1 {
		v = x.(*fairKey)
	}
	if v == nil || v == k {
		return false
	}
	e := v.waiters.Back()
	w := e.Value.(*fairWaiter)
	f.dropWaiter(v, e)
	w.gone = true
	close(w.ready)
	return true
}

// unindex takes k out of byWaiters, before its waiters or ring change.
func (f *fairSlots) unindex(k *fairKey) {
	f.byWaiters.remove(k.ring(), k.waiters.Len(), k.byElem)
	k.byElem = nil
}

// index puts k into byWaiters, after its waiters or ring changed.
func (f *fairSlots) index(k *fairKey) {
	k.byElem = f.byWaiters.add(k.ring(), k.waiters.Len(), k)
}

// mayTake reports whether k may take a free slot. Nobody waits for one: a
// free slot goes to a waiting key at once.
func (f *fairSlots) mayTake(k *fairKey) bool {
	return f.held < f.n && k.held < k.share
}

func (f *fairSlots) mayWait(k *fairKey) bool {
	return (f.keyWaiting(k) == 0 || k.waiters.Len() < f.keyWaiting(k)) &&
		(f.maxWaiting == 0 || f.waiting < f.maxWaiting) &&
		(f.maxNewWaiting == 0 || !k.isNew || f.newWaiting < f.maxNewWaiting)
}

// keyWaiting returns the callers of k that may wait; 0: any number.
func (f *fairSlots) keyWaiting(k *fairKey) int {
	if k.waitCap > 0 {
		return k.waitCap
	}
	return f.maxKeyWaiting
}

func (f *fairSlots) take(k *fairKey) {
	k.held++
	f.held++
	if k.isNew {
		f.newHeld++
	}
}

func (f *fairSlots) unwait(k *fairKey) {
	f.waiting--
	if k.isNew {
		f.newWaiting--
	}
}

// enqueue puts k at the end of its ready list if it waits and may take a
// slot.
func (f *fairSlots) enqueue(k *fairKey) {
	if k.elem == nil && k.waiters.Len() > 0 && k.held < k.share {
		k.elem = f.ready[k.ring()].PushBack(k)
	}
}

// dispatch hands free slots to waiting keys in turn: to established keys
// first while new ones hold newCap or more.
func (f *fairSlots) dispatch() {
	for f.held < f.n {
		var r int
		switch old, young := f.ready[0].Len() > 0, f.ready[1].Len() > 0; {
		case !old && !young:
			return
		case !young:
			r = 0
		case !old:
			r = 1
		case f.newHeld >= f.newCap:
			r = 0
		default:
			r = f.turn
			f.turn ^= 1
		}
		e := f.ready[r].Front()
		k := e.Value.(*fairKey)
		f.ready[r].Remove(e)
		k.elem = nil
		f.unindex(k)
		w := k.waiters.Remove(k.waiters.Front()).(*fairWaiter)
		f.index(k)
		f.unwait(k)
		f.take(k)
		w.granted = true
		close(w.ready)
		if f.testHookGranted != nil {
			f.testHookGranted(k.name)
		}
		f.enqueue(k)
	}
}

// forget drops k if nobody holds or waits for a slot of it.
func (f *fairSlots) forget(k *fairKey) {
	if k.held == 0 && k.waiters.Len() == 0 {
		delete(f.keys, k.name)
	}
}

func (f *fairSlots) releaser(k *fairKey) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			k.held--
			f.held--
			if k.isNew {
				f.newHeld--
			}
			f.enqueue(k)
			f.dispatch()
			f.forget(k)
		})
	}
}

// inUse returns the slots held, and those of new keys.
func (f *fairSlots) inUse() (held, newHeld int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.held, f.newHeld
}

// size returns the keys that hold or wait for a slot, and the suffixes
// and names counted.
func (f *fairSlots) size() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.keys) + len(f.suffixes)
}
