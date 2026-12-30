package office

import (
	"context"
	"errors"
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

const (
	ackLinger   = 10 * time.Millisecond // how long a batch waits for more
	maxAckBatch = 256                   // acknowledgements in one transaction
	ackQueue    = 1024                  // requests waiting for the writer goroutine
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
	done chan error // buffered; receives the result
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

// submit queues acknowledgements; the result arrives on the request's
// done.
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

// write writes acknowledgements and waits until they are written.
func (a *ackWriter) write(ctx context.Context, acks []store.AckRef) error {
	req := &ackReq{acks: acks, done: make(chan error, 1)}
	if err := a.submit(ctx, req); err != nil {
		return err
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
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
	for {
		first, ok := <-a.in
		if !ok {
			return
		}
		batch, n := []*ackReq{first}, len(first.acks)
		timer.Reset(a.linger)
	gather:
		for n < maxAckBatch {
			select {
			case r, ok := <-a.in:
				if !ok {
					break gather
				}
				batch = append(batch, r)
				n += len(r.acks)
			case <-timer.C:
				break gather
			}
		}
		timer.Stop()
		a.flush(batch)
	}
}

// flush writes a batch, in transactions of at most maxAckBatch, and gives
// every request its result.
func (a *ackWriter) flush(batch []*ackReq) {
	ctx := context.Background()
	errs := make([]error, len(batch))
	var refs []store.AckRef
	var in []int // the requests with acknowledgements in refs
	commit := func() {
		if len(refs) == 0 {
			return
		}
		err := a.st.AckMany(ctx, refs)
		a.batches.Add(1)
		for _, i := range in {
			errs[i] = errors.Join(errs[i], err)
		}
		refs, in = refs[:0], in[:0]
	}
	for i, r := range batch {
		for acks := r.acks; len(acks) > 0; {
			k := min(len(acks), maxAckBatch-len(refs))
			refs = append(refs, acks[:k]...)
			acks = acks[k:]
			if len(in) == 0 || in[len(in)-1] != i {
				in = append(in, i)
			}
			if len(refs) == maxAckBatch {
				commit()
			}
		}
	}
	commit()
	for i, r := range batch {
		r.done <- errs[i]
	}
}

// ackRefs turns a device's acknowledgements into the store's.
func ackRefs(a *deviceAuth, acks []dearpost.Ack) []store.AckRef {
	refs := make([]store.AckRef, len(acks))
	for i, k := range acks {
		refs[i] = store.AckRef{Kind: k.Kind, ID: k.ID, Device: a.deviceID}
	}
	return refs
}
