package pushgw

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// cpuGate hands out the places to compute of TLS handshakes
// (ListenerLimits.MaxHandshakeCPU) among networks (siteKey: an IPv4
// address or an IPv6 /48). When no place is free, a handshake waits, and
// each freed place goes to the first of:
//
//  1. a handshake resuming after GetCertificate gave up its place, first
//     come, first served, so that one under way signs before others start
//     (each started through the classes below, and resumes once);
//  2. a network holding kept connections of established post offices,
//     while they hold less than half the places;
//  3. a handshake alone of its network, first come, first served: when it
//     began, no other handshake of its network was under way but at most
//     one already granted a place, still finishing;
//  4. the networks with kept connections and the other networks, in
//     turn; within each, the networks in turn, however many handshakes
//     each has waiting.
//
// So a post office opening a connection waits for the handshakes resuming
// and for those alone of their networks, not for a round of every network
// that keeps several handshakes going, however many such networks there
// are. Its other reads wait in its class like its first, so a client
// reading its hello a byte at a time waits once per read like anyone.
// Behind handshakes one at a time from each of many networks it waits its
// turn like any other.
//
// Everything is O(1) per call. A network is in the gate only while one of
// its handshakes is under way, so the memory is bounded by the handshakes.
type cpuGate struct {
	mu       sync.Mutex
	n        int // places
	held     int
	keptHeld int // held by handshakes of kept networks
	keys     map[string]*gateKey
	// What waits, oldest first: the networks with kept connections, the
	// handshakes alone of their network, the other networks, and the
	// handshakes resuming.
	queues [4]list.List
	turn   int // gateKept or gateOther: whose turn is next

	grants int // places granted so far
	// testHookWaited, if set (tests only), is called under mu for each
	// handshake granted a place after waiting, with the places granted to
	// others meanwhile and how long it waited.
	testHookWaited func(h *gateHandshake, others int, waited time.Duration)
}

const (
	gateKept  = iota // of *gateKey
	gateAlone        // of *gateWaiter
	gateOther        // of *gateKey
	gateMore         // of *gateWaiter: handshakes resuming
)

// gateKey is a network with handshakes under way.
type gateKey struct {
	name     string
	kept     bool          // holds kept connections, as its latest handshake said
	underway int           // handshakes begun and not ended
	unserved int           // of them, granted no place yet
	waiters  list.List     // of *gateWaiter waiting by network, oldest first
	elem     *list.Element // in queues[queue] while they wait
	queue    int           // gateKept or gateOther
}

// gateHandshake is a handshake under way in the gate.
type gateHandshake struct {
	k      *gateKey
	alone  bool // see begin
	served bool // granted a place before
	resume bool // its next take resumes after GetCertificate (gateMore)
}

// gateWaiter is a handshake waiting for a place.
type gateWaiter struct {
	h *gateHandshake
	// gateAlone or gateMore: it waits in that queue; gateOther: in
	// h.k.waiters, by network.
	queue   int
	elem    *list.Element // in its queue
	ready   chan struct{} // closed when granted
	release func()        // set when granted
	since   int           // grants when it began to wait
	began   time.Time     // when it began to wait, for testHookWaited
}

func newCPUGate(n int) *cpuGate {
	return &cpuGate{n: max(n, 1), keys: map[string]*gateKey{}}
}

// begin starts a handshake of network site; kept: the network holds kept
// connections of established post offices. end must follow. The handshake
// is alone of its network if no other of it is under way but at most one
// already granted a place: one still finishing, as when a post office
// opens connections one after another.
func (q *cpuGate) begin(site string, kept bool) *gateHandshake {
	q.mu.Lock()
	defer q.mu.Unlock()
	k := q.keys[site]
	if k == nil {
		k = &gateKey{name: site}
		q.keys[site] = k
	}
	if k.kept != kept {
		q.dequeue(k)
		k.kept = kept
		q.enqueue(k)
	}
	h := &gateHandshake{k: k, alone: k.underway <= 1 && k.unserved == 0}
	k.underway++
	k.unserved++
	return h
}

// end ends the handshake h, which holds and waits for no place.
func (q *cpuGate) end(h *gateHandshake) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !h.served {
		h.k.unserved--
	}
	if h.k.underway--; h.k.underway == 0 {
		delete(q.keys, h.k.name)
	}
}

// take waits for a place for the handshake h until ctx ends. It returns
// the function that gives the place back, or ok false when ctx ended
// first.
func (q *cpuGate) take(ctx context.Context, h *gateHandshake) (release func(), ok bool) {
	q.mu.Lock()
	if q.held < q.n && !q.waiting() {
		release = q.grant(h)
		q.mu.Unlock()
		return release, true
	}
	w := &gateWaiter{h: h, queue: gateOther, ready: make(chan struct{}), since: q.grants}
	if q.testHookWaited != nil {
		w.began = time.Now()
	}
	switch {
	case h.served && h.resume:
		w.queue = gateMore
	case h.alone && !h.k.kept:
		w.queue = gateAlone
	}
	if w.queue != gateOther {
		w.elem = q.queues[w.queue].PushBack(w)
	} else {
		w.elem = h.k.waiters.PushBack(w)
		q.enqueue(h.k)
	}
	q.dispatch()
	q.mu.Unlock()

	select {
	case <-w.ready:
		return w.release, true
	case <-ctx.Done():
	}
	q.mu.Lock()
	if w.release != nil {
		q.mu.Unlock()
		w.release()
		return nil, false
	}
	if w.queue != gateOther {
		q.queues[w.queue].Remove(w.elem)
	} else {
		h.k.waiters.Remove(w.elem)
		if h.k.waiters.Len() == 0 {
			q.dequeue(h.k)
		}
	}
	q.mu.Unlock()
	return nil, false
}

// grant gives h a place and returns the function that gives it back.
func (q *cpuGate) grant(h *gateHandshake) func() {
	k, kept := h.k, h.k.kept
	if !h.served {
		h.served = true
		k.unserved--
	}
	q.held++
	q.grants++
	if kept {
		q.keptHeld++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			q.mu.Lock()
			defer q.mu.Unlock()
			q.held--
			if kept {
				q.keptHeld--
			}
			q.dispatch()
		})
	}
}

// dispatch hands the free places to what waits, in the order of next.
func (q *cpuGate) dispatch() {
	for q.held < q.n {
		i := q.next()
		if i < 0 {
			return
		}
		var w *gateWaiter
		var k *gateKey
		if i == gateAlone || i == gateMore {
			w = q.queues[i].Remove(q.queues[i].Front()).(*gateWaiter)
			k = w.h.k
		} else {
			k = q.queues[i].Remove(q.queues[i].Front()).(*gateKey)
			k.elem = nil
			w = k.waiters.Remove(k.waiters.Front()).(*gateWaiter)
		}
		w.release = q.grant(w.h)
		close(w.ready)
		if q.testHookWaited != nil {
			q.testHookWaited(w.h, q.grants-w.since-1, time.Since(w.began))
		}
		q.enqueue(k)
	}
}

// next returns the queue whose turn it is (see cpuGate), or -1.
func (q *cpuGate) next() int {
	switch {
	case q.queues[gateMore].Len() > 0:
		return gateMore
	case q.queues[gateKept].Len() > 0 && q.keptHeld < max(1, q.n/2):
		return gateKept
	case q.queues[gateAlone].Len() > 0:
		return gateAlone
	}
	for range 2 {
		i := q.turn
		q.turn = gateKept + gateOther - q.turn
		if q.queues[i].Len() > 0 {
			return i
		}
	}
	return -1
}

// enqueue puts k at the end of its queue if handshakes of it wait by
// network.
func (q *cpuGate) enqueue(k *gateKey) {
	if k.elem != nil || k.waiters.Len() == 0 {
		return
	}
	k.queue = gateOther
	if k.kept {
		k.queue = gateKept
	}
	k.elem = q.queues[k.queue].PushBack(k)
}

// dequeue takes k out of its queue.
func (q *cpuGate) dequeue(k *gateKey) {
	if k.elem != nil {
		q.queues[k.queue].Remove(k.elem)
		k.elem = nil
	}
}

func (q *cpuGate) waiting() bool {
	return q.queues[0].Len()+q.queues[1].Len()+q.queues[2].Len()+q.queues[3].Len() > 0
}

// inUse returns the places held and the networks with handshakes under
// way.
func (q *cpuGate) inUse() (held, networks int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.held, len(q.keys)
}
