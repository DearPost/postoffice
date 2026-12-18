package office

import (
	"context"
	"sync"
	"time"
)

// twins makes identical envelopes in flight at once (the same sender and
// the same envelope hash) wait for each other, so only one of them is
// stored and the others are answered as its retries (section 8.2): every
// one of them gets the answer the first one got, whether the recipient
// blocks the sender or not. Without it, copies racing for the sender's
// share are refused or not depending on how fast the first is stored.
type twins struct {
	mu    sync.Mutex
	inFly map[string]chan struct{} // closed when the first one ends
}

// twinWait is how long a copy waits for the one in flight before it is
// told to retry later: a small envelope is stored in moments, and a large
// one still arriving is better resent than waited for. A variable for
// tests.
var twinWait = 30 * time.Second

// enter waits until no identical envelope is in flight, then marks this
// one in flight until done is called; waited says whether it waited. ok
// is false if the wait ended first.
//
// The office calls done once the answer is out, at its step (afterAnswer),
// and answers a copy that waited and is a retry without waiting for a
// step of its own (answerNow): it is answered when the copy it waited for
// was, so its answer shows no more than that one's.
func (t *twins) enter(ctx context.Context, sender string, sum []byte) (done func(), waited, ok bool) {
	key := sender + "\x00" + string(sum)
	timer := time.NewTimer(twinWait)
	defer timer.Stop()
	for {
		t.mu.Lock()
		if t.inFly == nil {
			t.inFly = map[string]chan struct{}{}
		}
		ch, busy := t.inFly[key]
		if !busy {
			ch = make(chan struct{})
			t.inFly[key] = ch
			t.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					t.mu.Lock()
					delete(t.inFly, key)
					t.mu.Unlock()
					close(ch)
				})
			}, waited, true
		}
		t.mu.Unlock()
		waited = true
		select {
		case <-ch:
		case <-timer.C:
			return nil, true, false
		case <-ctx.Done():
			return nil, true, false
		}
	}
}
