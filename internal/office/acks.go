package office

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Acknowledgements are written in batches (PROTOCOL.md, section 8.2).
//
// A device that is online acknowledges each letter as it arrives. Each
// acknowledgement written on its own would take the database writer once
// per letter, and the senders' requests wait for the writer. So one
// goroutine writes them: it takes what is waiting, waits up to ackLinger
// for more, and writes up to maxAckBatch of them in one transaction. A
// burst of acknowledgements takes the writer once.
//
// The devices take turns: a transaction takes ackShare of each request
// before it takes more of any, and those it did not reach come first in the
// next. A device has at most acksPerDevice requests waiting, besides those
// of its stream. So however much one device sends, the others wait for one
// or two transactions, not for all of it.

const (
	ackLinger   = 10 * time.Millisecond // how long a batch waits for more
	maxAckBatch = 256                   // acknowledgements in one transaction
	ackQueue    = 1024                  // requests waiting for the writer goroutine
	ackShare    = 16                    // acknowledgements of one request before the next one's turn
	// acksPerDevice is how many requests of a device wait at once. An app
	// sends one after another; a second one waits if the first one's answer
	// was lost on the way.
	acksPerDevice = 2
	// maxRequestAcks bounds one request, so that the devices whose
	// acknowledgements wait behind it wait for a few transactions. An app
	// acknowledges what one page of the inbox brought, 100 items at most.
	maxRequestAcks = 1000
	// streamAcks bounds the acknowledgements of one stream waiting to be
	// written; past it the stream reads no more until they are.
	streamAcks = 64
)

var errAcksClosed = errors.New("office: closing")

// ackReq is acknowledgements of one request, or one of a stream.
type ackReq struct {
	acks []store.AckRef
	done func(error) // called once with the result; must not wait
}

// ackWriter writes acknowledgements in batches.
type ackWriter struct {
	st  *store.Store
	in  chan *ackReq
	mu  sync.RWMutex // held to send, so none is sent once closed
	off bool
	wg  sync.WaitGroup
	// linger is ackLinger, or less in tests.
	linger  time.Duration
	batches atomic.Int64 // transactions written
}

func newAckWriter(st *store.Store) *ackWriter {
	a := &ackWriter{st: st, in: make(chan *ackReq, ackQueue), linger: ackLinger}
	a.wg.Add(1)
	go a.run()
	return a
}

// submit queues acknowledgements; the request's done gets the result,
// unless submit returns an error.
func (a *ackWriter) submit(ctx context.Context, req *ackReq) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.off {
		return errAcksClosed
	}
	select {
	case a.in <- req:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// write writes acknowledgements and waits until they are written, also if
// the client left meanwhile: its request holds their memory and its place in
// the queue until then.
func (a *ackWriter) write(ctx context.Context, acks []store.AckRef) error {
	if len(acks) == 0 {
		return nil
	}
	done := make(chan error, 1)
	if err := a.submit(ctx, &ackReq{acks: acks, done: func(err error) { done <- err }}); err != nil {
		return err
	}
	return <-done
}

// close writes what is queued and stops.
func (a *ackWriter) close() {
	a.mu.Lock()
	if !a.off {
		a.off = true
		close(a.in)
	}
	a.mu.Unlock()
	a.wg.Wait()
}

func (a *ackWriter) run() {
	defer a.wg.Done()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	var waiting []*ackReq
	for {
		idle := len(waiting) == 0
		if idle {
			first, ok := <-a.in
			if !ok {
				return
			}
			waiting = append(waiting, first)
			timer.Reset(a.linger)
		}
	gather:
		for len(waiting) < maxAckBatch {
			var r *ackReq
			ok := true
			select {
			case r, ok = <-a.in:
			default:
				if !idle || ackCount(waiting) >= maxAckBatch {
					break gather
				}
				select {
				case r, ok = <-a.in:
				case <-timer.C:
					break gather
				}
			}
			if !ok {
				break gather // closed; what waits is written first
			}
			waiting = append(waiting, r)
		}
		timer.Stop()
		waiting = a.flush(waiting)
	}
}

func ackCount(reqs []*ackReq) (n int) {
	for _, r := range reqs {
		n += len(r.acks)
	}
	return n
}

// flush writes one transaction of at most maxAckBatch acknowledgements,
// ackShare of each request in turn, and gives the requests that are done
// their result. It returns the others: first those it did not reach.
func (a *ackWriter) flush(reqs []*ackReq) []*ackReq {
	var refs []store.AckRef
	taken := make([]int, len(reqs))
	for more := true; more && len(refs) < maxAckBatch; {
		more = false
		for i, r := range reqs {
			k := min(len(r.acks)-taken[i], ackShare, maxAckBatch-len(refs))
			refs = append(refs, r.acks[taken[i]:taken[i]+k]...)
			taken[i] += k
			more = more || taken[i] < len(r.acks)
		}
	}
	var err error
	if len(refs) > 0 {
		err = a.st.AckMany(context.Background(), refs)
		a.batches.Add(1)
	}
	var rest, begun []*ackReq
	for i, r := range reqs {
		switch {
		case taken[i] == len(r.acks):
			r.done(err)
		case taken[i] == 0:
			rest = append(rest, r)
		case err != nil:
			r.done(err)
		default:
			r.acks = r.acks[taken[i]:]
			begun = append(begun, r)
		}
	}
	return append(rest, begun...)
}

// ackRefs turns a device's acknowledgements into the store's, without those
// that can name no item: of a kind there is none of, or with an id of
// another length than every item has.
func ackRefs(deviceID []byte, acks []dearpost.Ack) []store.AckRef {
	var refs []store.AckRef
	for _, k := range acks {
		if len(k.ID) == dearpost.EnvelopeIDSize && slices.Contains(itemKinds, k.Kind) {
			refs = append(refs, store.AckRef{Kind: k.Kind, ID: k.ID, Device: deviceID})
		}
	}
	return refs
}

// itemKinds are the kinds of items an inbox holds (PROTOCOL.md, section
// 9.6).
var itemKinds = []string{store.KindEnvelope, store.KindReturn, store.KindRebind, store.KindDevice, store.KindDomain, store.KindAddress}
