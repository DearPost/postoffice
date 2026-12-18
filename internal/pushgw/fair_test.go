package pushgw

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// grab acquires without waiting and fails the test if it cannot.
func grab(t *testing.T, f *fairSlots, key string, share int, isNew bool) func() {
	t.Helper()
	release, ok := f.acquire(context.Background(), key, share, isNew, 0)
	if !ok {
		t.Fatalf("%s: no slot", key)
	}
	return release
}

// waiter starts an acquire that waits up to a minute and reports on got
// when it has its slot, then holds it until hold is closed, or not at all
// if hold is nil.
func waiter(f *fairSlots, key string, share int, isNew bool, got chan<- string, hold <-chan struct{}) {
	go func() {
		release, ok := f.acquire(context.Background(), key, share, isNew, time.Minute)
		if !ok {
			got <- "timeout:" + key
			return
		}
		got <- key
		if hold != nil {
			<-hold
		}
		release()
	}()
}

// queued waits until n callers wait.
func queued(t *testing.T, f *fairSlots, n int) {
	t.Helper()
	for range 1000 {
		f.mu.Lock()
		w := f.waiting
		f.mu.Unlock()
		if w == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("not %d waiting", n)
}

func TestFairSlotsShare(t *testing.T) {
	f := newFairSlots(10, 10)
	r1 := grab(t, f, "a", 2, false)
	grab(t, f, "a", 2, false)
	if _, ok := f.acquire(context.Background(), "a", 2, false, 0); ok {
		t.Fatal("a third slot beyond the share")
	}
	start := time.Now()
	if _, ok := f.acquire(context.Background(), "a", 2, false, 20*time.Millisecond); ok || time.Since(start) < 20*time.Millisecond {
		t.Fatal("waiting beyond the share")
	}
	grab(t, f, "b", 2, false)
	r1()
	r1() // twice is once
	grab(t, f, "a", 2, false)
	if held, _ := f.inUse(); held != 3 {
		t.Fatalf("held %d", held)
	}
}

// A key with many waiters gets one turn per round, like a key with one.
func TestFairSlotsRoundRobin(t *testing.T) {
	f := newFairSlots(1, 1)
	release := grab(t, f, "x", 1, false)
	got := make(chan string, 100)
	for range 10 {
		waiter(f, "busy", 10, false, got, nil)
	}
	queued(t, f, 10)
	waiter(f, "quiet", 10, false, got, nil)
	queued(t, f, 11)
	// One slot: each caller reports, then gives it back, so got has the
	// order of the grants.
	release()
	var order []string
	for range 11 {
		order = append(order, <-got)
	}
	if order[0] != "busy" || order[1] != "quiet" {
		t.Fatalf("order %v", order)
	}
}

// New keys take slots beyond newCap only while no established key waits;
// past it, freed slots go to established keys first, and no slot stays
// idle while anyone waits.
func TestFairSlotsNewKeysYieldPastTheirCap(t *testing.T) {
	f := newFairSlots(4, 1)
	r1 := grab(t, f, "new1", 4, true)
	r2 := grab(t, f, "new2", 4, true) // nobody established waits
	grab(t, f, "old", 4, false)
	grab(t, f, "old", 4, false)
	if _, newHeld := f.inUse(); newHeld != 2 {
		t.Fatalf("new held %d", newHeld)
	}
	got := make(chan string, 10)
	hold := make(chan struct{})
	defer close(hold)
	waiter(f, "new3", 4, true, got, hold)
	queued(t, f, 1)
	waiter(f, "old2", 4, false, got, hold)
	queued(t, f, 2)
	// New keys hold 2, past their cap of 1: the freed slot goes to the
	// established key, though the new one waited longer.
	r1()
	if k := <-got; k != "old2" {
		t.Fatalf("got %s", k)
	}
	// Nobody established waits: the new key gets the next one.
	r2()
	if k := <-got; k != "new3" {
		t.Fatalf("got %s", k)
	}
}

func TestFairSlotsAlternate(t *testing.T) {
	f := newFairSlots(2, 2)
	r1 := grab(t, f, "x", 2, false)
	r2 := grab(t, f, "x", 2, false)
	got := make(chan string, 10)
	hold := make(chan struct{})
	defer close(hold)
	for i := range 3 {
		waiter(f, fmt.Sprint("old", i), 1, false, got, hold)
	}
	queued(t, f, 3)
	waiter(f, "new", 1, true, got, hold)
	queued(t, f, 4)
	r1()
	r2()
	a, b := <-got, <-got
	if a != "new" && b != "new" {
		t.Fatalf("got %s and %s: the new key had no turn", a, b)
	}
}

func TestFairSlotsWaitingIsBounded(t *testing.T) {
	f := newFairSlots(1, 1).limitWaiting(1, 2, 1)
	grab(t, f, "x", 1, false)
	got := make(chan string, 10)
	hold := make(chan struct{})
	defer close(hold)
	waiter(f, "a", 1, false, got, hold)
	queued(t, f, 1)
	if _, ok := f.acquire(context.Background(), "a", 1, false, time.Minute); ok {
		t.Fatal("a second waiter of a key")
	}
	waiter(f, "n", 1, true, got, hold)
	queued(t, f, 2)
	if _, ok := f.acquire(context.Background(), "n2", 1, true, time.Minute); ok {
		t.Fatal("a second waiter of new keys")
	}
	// An established key takes the place of the new key's waiter.
	waiter(f, "b", 1, false, got, hold)
	if s := <-got; s != "timeout:n" {
		t.Fatalf("got %s", s)
	}
	queued(t, f, 2)
	// Keys of one waiter each: a third one finds nobody to displace.
	if _, ok := f.acquire(context.Background(), "c", 1, false, time.Minute); ok {
		t.Fatal("a third waiter")
	}
}

// The review attack on the full waiting room: two keys kept it full, and a
// third key, with no waiter at all, was refused at once. It now takes the
// place of the newest waiter of the key with the most, and gets the next
// freed slot in turn.
func TestFairSlotsFullWaitingRoomIsMaxMinFair(t *testing.T) {
	f := newFairSlots(4, 4).limitWaiting(2, 4, 1)
	var held []func()
	for _, k := range []string{"a", "b"} {
		for range 2 {
			held = append(held, grab(t, f, k, 2, false))
		}
	}
	got := make(chan string, 10)
	hold := make(chan struct{})
	defer close(hold)
	for i, k := range []string{"a", "b", "a", "b"} {
		waiter(f, k, 2, false, got, hold)
		queued(t, f, i+1)
	}
	waiter(f, "honest", 2, false, got, hold)
	if s := <-got; s != "timeout:b" {
		t.Fatalf("displaced %s, want the newest waiter of a key with the most", s)
	}
	queued(t, f, 4)
	held[0]() // a frees a slot: the honest key is first in turn
	if s := <-got; s != "honest" {
		t.Fatalf("the freed slot went to %s", s)
	}
	// Keys of two, one and one waiters: a key with none takes the place
	// of the one with two; then none has two more than a newcomer.
	waiter(f, "c", 2, false, got, hold)
	queued(t, f, 4)
	waiter(f, "d", 2, false, got, hold)
	if s := <-got; s != "timeout:a" {
		t.Fatalf("displaced %s", s)
	}
	queued(t, f, 4)
	if _, ok := f.acquire(context.Background(), "e", 2, false, time.Minute); ok {
		t.Fatal("displaced a key of one waiter for a key of none")
	}
	// New keys never displace established ones.
	if _, ok := f.acquire(context.Background(), "n", 2, true, time.Minute); ok {
		t.Fatal("a new key displaced an established one")
	}
}

// A key's status follows its latest caller also while it holds and waits
// for slots, and its counts move with it.
func TestFairSlotsStatusOfBusyKey(t *testing.T) {
	f := newFairSlots(2, 1)
	r1 := grab(t, f, "k", 2, true)
	if h, nh := f.inUse(); h != 1 || nh != 1 {
		t.Fatalf("held %d, new %d", h, nh)
	}
	r2 := grab(t, f, "k", 2, false) // established now
	if h, nh := f.inUse(); h != 2 || nh != 0 {
		t.Fatalf("after the change: held %d, new %d", h, nh)
	}
	got := make(chan string, 4)
	hold := make(chan struct{})
	waiter(f, "k", 2, false, got, hold)
	waiter(f, "n", 2, true, got, hold)
	queued(t, f, 2)
	// k turns new again while it waits: the next slot goes in turn by the
	// new status.
	go f.acquire(context.Background(), "k", 2, true, time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	f.mu.Lock()
	nw, w := f.newWaiting, f.waiting
	f.mu.Unlock()
	if nw != 2 || w != 2 {
		t.Fatalf("new waiting %d of %d", nw, w)
	}
	r1()
	<-got
	r2()
	<-got
	close(hold)
	for f.size() != 0 {
		time.Sleep(time.Millisecond)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.held != 0 || f.newHeld != 0 || f.waiting != 0 || f.newWaiting != 0 {
		t.Fatalf("left: %d %d %d %d", f.held, f.newHeld, f.waiting, f.newWaiting)
	}
}

func TestFairSlotsCancelAndForget(t *testing.T) {
	f := newFairSlots(1, 1)
	release := grab(t, f, "x", 1, false)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() {
		_, ok := f.acquire(ctx, "a", 1, false, time.Minute)
		done <- ok
	}()
	queued(t, f, 1)
	cancel()
	if <-done {
		t.Fatal("granted after cancel")
	}
	if _, ok := f.acquire(context.Background(), "b", 1, false, time.Millisecond); ok {
		t.Fatal("granted while full")
	}
	release()
	if f.size() != 0 {
		t.Fatalf("%d keys left", f.size())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ready[0].Len()+f.ready[1].Len() != 0 || f.waiting != 0 || f.held != 0 {
		t.Fatal("state left")
	}
}

// Many callers at once, keys changing status, a bounded waiting room: the
// bounds always hold, and nothing is left.
func TestFairSlotsConcurrent(t *testing.T) {
	f := newFairSlots(8, 2).limitWaiting(4, 40, 10)
	var held atomic.Int64
	perKey := make([]atomic.Int64, 20)
	var wg sync.WaitGroup
	var bad atomic.Value
	for g := range 200 {
		wg.Go(func() {
			k := g % 20
			for i := range 20 {
				isNew := k < 5 || (k < 10 && (g+i)%2 == 0)
				release, ok := f.acquire(context.Background(), fmt.Sprint("k", k), 3, isNew, time.Duration(g%3)*time.Millisecond)
				if !ok {
					continue
				}
				if held.Add(1) > 8 || perKey[k].Add(1) > 3 {
					bad.Store("over a bound")
				}
				time.Sleep(50 * time.Microsecond)
				perKey[k].Add(-1)
				held.Add(-1)
				release()
			}
		})
	}
	wg.Wait()
	if b := bad.Load(); b != nil {
		t.Fatal(b)
	}
	if f.size() != 0 {
		t.Fatalf("%d keys left", f.size())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.held != 0 || f.newHeld != 0 || f.waiting != 0 || f.newWaiting != 0 || f.ready[0].Len()+f.ready[1].Len() != 0 {
		t.Fatalf("left: %d %d %d %d", f.held, f.newHeld, f.waiting, f.newWaiting)
	}
	if !f.byWaiters.empty() {
		t.Fatal("keys left in byWaiters")
	}
}

// fcmApp is the app the FCM provider of sendRace serves.
const fcmApp = "app.dearpost.android"

// latencyProvider delivers every push after a fixed time.
type latencyProvider struct {
	latency time.Duration
	sent    atomic.Int64
}

func (p *latencyProvider) Send(ctx context.Context, t Target) Outcome {
	select {
	case <-time.After(p.latency):
	case <-ctx.Done():
		return Outcome{Result: Retry}
	}
	p.sent.Add(1)
	return Outcome{Result: Delivered}
}

func (p *latencyProvider) Accepts(app string, _ bool) bool { return app == fcmApp }

// sendRace runs, for a second, many registrable domains that keep 16
// sends each waiting for a push service (4 requests of 4 handles), and a
// victim, writeme.here, that keeps conc sends waiting. It returns how many
// of the victim's signals were sent and how many were answered "later".
// sybilsEstablished makes the other domains known for long, and
// victimEstablished the victim. The sender is driven directly, so the test
// measures the slots, not the CPU that signatures would take.
func sendRace(t *testing.T, sybils, conc int, sybilsEstablished, victimEstablished bool) (sent, later int64) {
	t.Helper()
	prov := &latencyProvider{latency: 20 * time.Millisecond}
	s := newSender(time.Now, map[string]Provider{dearpost.PushPlatformFCM: prov},
		16, 4, 200*time.Millisecond, // share 4: the default ratio of 256 and 64
		time.Hour, 1<<20, 1<<10, &Stats{}, slog.New(slog.DiscardHandler))
	var n atomic.Int64
	send := func(office string, established bool) dearpost.SignalResult {
		tok := fmt.Appendf(nil, "fcm:%d", n.Add(1))
		return s.signal(context.Background(), office, domOf(office), established,
			Target{Platform: dearpost.PushPlatformFCM, App: fcmApp, Token: tok}, time.Now())
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for gi := range sybils {
		office := fmt.Sprintf("o.sybil%d.example", gi)
		for range 16 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					send(office, sybilsEstablished)
				}
			})
		}
	}
	defer func() { close(stop); wg.Wait() }()
	time.Sleep(100 * time.Millisecond)
	var nSent, nLater atomic.Int64
	var vwg sync.WaitGroup
	deadline := time.Now().Add(time.Second)
	for range conc {
		vwg.Go(func() {
			for time.Now().Before(deadline) {
				if send("writeme.here", victimEstablished).Status == dearpost.SignalSent {
					nSent.Add(1)
				} else {
					nLater.Add(1)
				}
			}
		})
	}
	vwg.Wait()
	return nSent.Load(), nLater.Load()
}

// The review attack on the send slots: many registrable domains, each
// within its own share, keep every send slot of a push service busy. New
// domains hold at most a quarter of the slots, so an established post
// office keeps its full share; among established domains, freed slots go
// round in turn, so a post office that signals several devices at once
// does no worse than one that signals one at a time.
func TestGatewaySendSlotsUnderManyDomains(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	alone, _ := sendRace(t, 0, 4, false, true)
	sent, later := sendRace(t, 48, 4, false, true)
	t.Logf("alone %d; against 48 new domains: sent %d, later %d", alone, sent, later)
	if sent < alone/2 || later > sent/5 {
		t.Errorf("against new domains the office sent %d of %d alone, %d later", sent, alone, later)
	}
	quiet, _ := sendRace(t, 48, 1, true, true)
	busy, _ := sendRace(t, 48, 4, true, true)
	t.Logf("against 48 established domains: one at a time %d, four at a time %d", quiet, busy)
	if quiet == 0 || busy*4 < quiet*3 {
		t.Errorf("a busy office sent %d, a quiet one %d", busy, quiet)
	}
	// On a new gateway every post office is new: they share all the slots,
	// not a quarter of them, so a new office among new domains gets as many
	// turns as an established one among established domains.
	young, _ := sendRace(t, 48, 4, false, false)
	t.Logf("a new office against 48 new domains: %d", young)
	if young*4 < busy*3 {
		t.Errorf("a new office among new domains sent %d, an established one among established %d", young, busy)
	}
}
