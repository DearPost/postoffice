package office

import (
	"context"
	"testing"
	"time"
)

// Waiting requests are served in order: a large one is not passed over
// by a stream of small ones that would each fit.
func TestBudgetServesInOrder(t *testing.T) {
	ctx := context.Background()
	b := newBudget(100)
	first, err := b.hold(ctx, 60, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	large := make(chan error, 1)
	go func() { large <- b.acquire(ctx, 80, 5*time.Second) }()
	waitQueued(t, b, 1)
	// 40 bytes are free, but the large request came first.
	if b.tryAcquire(10) {
		t.Fatal("a small request jumped the queue")
	}
	small := make(chan error, 1)
	go func() { small <- b.acquire(ctx, 10, 5*time.Second) }()
	waitQueued(t, b, 2)
	first.release()
	if err := <-large; err != nil {
		t.Fatal(err)
	}
	if err := <-small; err != nil {
		t.Fatal(err)
	}
	if b.inUse() != 90 {
		t.Fatalf("%d in use", b.inUse())
	}
}

// A request that times out leaves the queue, and the ones behind it move
// up.
func TestBudgetTimeoutLeavesQueue(t *testing.T) {
	ctx := context.Background()
	b := newBudget(100)
	h, _ := b.hold(ctx, 50, time.Second)
	if err := b.acquire(ctx, 90, 50*time.Millisecond); err != errBusy {
		t.Fatalf("got %v", err)
	}
	if !b.tryAcquire(50) {
		t.Fatal("the queue still holds the request that gave up")
	}
	h.release()
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := b.acquire(cctx, 60, time.Second); err == nil {
		t.Fatal("a cancelled request got memory")
	}
	if b.inUse() != 50 {
		t.Fatalf("%d in use", b.inUse())
	}
}

// A request larger than the budget is cut to it and runs alone; a hold
// gives back in parts.
func TestBudgetClampAndShrink(t *testing.T) {
	ctx := context.Background()
	b := newBudget(70)
	h, err := b.hold(ctx, 500, time.Second)
	if err != nil || h.n != 70 {
		t.Fatalf("oversized request: %v, %d", err, h.n)
	}
	h.shrink(10)
	if b.inUse() != 10 {
		t.Fatalf("after shrinking %d in use", b.inUse())
	}
	h.release()
	h.release()
	if b.inUse() != 0 {
		t.Fatalf("after release %d in use", b.inUse())
	}
}

// Senders and pickups never share memory: a full pickup budget, with
// requests waiting, leaves every byte of the senders' budget free, and the
// other way round.
func TestBudgetsApart(t *testing.T) {
	ctx := context.Background()
	send, pick, _, _ := newMemory(DefaultMemoryBytes)
	h, err := pick.hold(ctx, pick.total, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waiting := make(chan error, 1)
	go func() { waiting <- pick.acquire(ctx, 1, 5*time.Second) }()
	waitQueued(t, pick, 1)
	if !send.tryAcquire(send.total) {
		t.Fatal("pickups took the senders' memory")
	}
	if pick.tryAcquire(1) {
		t.Fatal("senders' memory went to a pickup")
	}
	h.release()
	if err := <-waiting; err != nil {
		t.Fatal(err)
	}
}

// The plan leaves room, down to the minimum budget, for a registration
// from each of a few networks, a hundred uploads and inbox pages of the
// largest size.
func TestMemoryPlan(t *testing.T) {
	for _, total := range []int64{minMemoryBytes, DefaultMemoryBytes, 4 << 30} {
		send, pick, ret, unauth := memoryPlan(total)
		if send+pick+ret+unauth+strangerMem != total || unauth < 8*maxSmallBody || pick < 2*memFor(inboxPageBytes) || send < 100*uploadMem || ret != returnMem {
			t.Fatalf("total %d: senders %d, pickups %d, returns %d, unauthenticated %d", total, send, pick, ret, unauth)
		}
	}
}

func waitQueued(t *testing.T, b *budget, n int) {
	t.Helper()
	eventually(t, "request queued", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.queue) == n
	})
}
