package pushgw

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gateRig drives a cpuGate one grant at a time: each waiter started by
// wait sends its grant to grants, and the test gives the places back.
type gateRig struct {
	t      *testing.T
	q      *cpuGate
	grants chan gateGrant
}

type gateGrant struct {
	site    string
	release func()
}

func newGateRig(t *testing.T, n int) *gateRig {
	return &gateRig{t: t, q: newCPUGate(n), grants: make(chan gateGrant, 64)}
}

// begin begins n handshakes of site.
func (r *gateRig) begin(site string, kept bool, n int) []*gateHandshake {
	var hs []*gateHandshake
	for range n {
		hs = append(hs, r.q.begin(site, kept))
	}
	return hs
}

// wait has h wait for a place, and returns once it waits.
func (r *gateRig) wait(ctx context.Context, h *gateHandshake) {
	r.t.Helper()
	before := r.waiters()
	go func() {
		if release, ok := r.q.take(ctx, h); ok {
			r.grants <- gateGrant{h.k.name, release}
		}
	}()
	for deadline := time.Now().Add(5 * time.Second); r.waiters() == before; time.Sleep(50 * time.Microsecond) {
		if time.Now().After(deadline) {
			r.t.Fatal("the handshake does not wait")
		}
	}
}

func (r *gateRig) waiters() int {
	r.q.mu.Lock()
	defer r.q.mu.Unlock()
	n := r.q.queues[gateAlone].Len() + r.q.queues[gateMore].Len()
	for _, k := range r.q.keys {
		n += k.waiters.Len()
	}
	return n
}

// next returns the next grant.
func (r *gateRig) next() gateGrant {
	r.t.Helper()
	select {
	case g := <-r.grants:
		return g
	case <-time.After(5 * time.Second):
		r.t.Fatal("no place granted")
		return gateGrant{}
	}
}

// end ends the handshakes, and checks that the gate is empty after.
func (r *gateRig) end(hs ...*gateHandshake) {
	r.t.Helper()
	for _, h := range hs {
		r.q.end(h)
	}
	if held, nets := r.q.inUse(); held != 0 || nets != 0 || r.q.keptHeld != 0 || r.q.waiting() {
		r.t.Fatalf("%d places held, %d networks left", held, nets)
	}
}

// Freed places go to the handshakes alone of their network first, then to
// the networks in turn, however many handshakes each has waiting.
func TestCPUGateTurns(t *testing.T) {
	r := newGateRig(t, 1)
	ctx := context.Background()
	a, b, c := r.begin("a", false, 4), r.begin("b", false, 3), r.begin("c", false, 1)
	if !a[0].alone || a[1].alone || !b[0].alone || b[1].alone || !c[0].alone {
		t.Fatal("alone: only the first handshake of a network")
	}
	release, ok := r.q.take(ctx, a[0])
	if !ok {
		t.Fatal("no place")
	}
	for _, h := range []*gateHandshake{a[1], a[2], a[3], b[0], b[1], b[2], c[0]} {
		r.wait(ctx, h)
	}
	var order []string
	for range 7 {
		release()
		g := r.next()
		order = append(order, g.site)
		release = g.release
	}
	release()
	// b's first and c are alone, so they come first; then a and b in
	// turn.
	if want := []string{"b", "c", "a", "b", "a", "b", "a"}; !slices.Equal(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	r.end(slices.Concat(a, b, c)...)
}

// Networks with kept connections are served first while they hold less
// than half the places, then in turn with the others.
func TestCPUGateKeptFirst(t *testing.T) {
	r := newGateRig(t, 2)
	ctx := context.Background()
	x, y := r.q.begin("x", false), r.q.begin("y", false)
	r1, _ := r.q.take(ctx, x)
	r2, _ := r.q.take(ctx, y)
	f, k := r.begin("f", false, 3), r.begin("k", true, 3)
	for _, h := range slices.Concat(f, k) {
		r.wait(ctx, h)
	}
	r1()
	g1 := r.next() // first, though f came first
	r2()
	g2 := r.next() // k holds half the places: in turn
	g1.release()
	g3 := r.next()
	order := []string{g1.site, g2.site, g3.site}
	if fs := len(slices.DeleteFunc(slices.Clone(order), func(s string) bool { return s != "f" })); g1.site != "k" || fs != 1 {
		t.Fatalf("order %v: want k first, then f once in turn", order)
	}
	g2.release()
	g3.release()
	for range 3 {
		r.next().release()
	}
	r.end(slices.Concat([]*gateHandshake{x, y}, f, k)...)
}

// A handshake is alone of its network if no other of it is under way but
// one granted a place, still finishing.
func TestCPUGateAlone(t *testing.T) {
	r := newGateRig(t, 4)
	ctx := context.Background()
	h1 := r.q.begin("n", false)
	h2 := r.q.begin("n", false) // h1 has no place yet
	release, _ := r.q.take(ctx, h1)
	h3 := r.q.begin("n", false) // h2 has no place yet
	r.q.end(h2)
	r.q.end(h3)
	h4 := r.q.begin("n", false) // h1 finishing
	h5 := r.q.begin("n", false) // h1 and h4
	if got := []bool{h1.alone, h2.alone, h3.alone, h4.alone, h5.alone}; !slices.Equal(got, []bool{true, false, false, true, false}) {
		t.Fatalf("alone: %v", got)
	}
	release()
	r.end(h1, h4, h5)
}

// A handshake resuming after GetCertificate is served before all others,
// kept networks and handshakes alone of theirs included, first come, first
// served; another read of a started handshake waits in its class.
func TestCPUGateStartedFirst(t *testing.T) {
	r := newGateRig(t, 1)
	ctx := context.Background()
	s1, s2, s3, x := r.q.begin("s1", false), r.q.begin("s2", true), r.q.begin("s3", false), r.q.begin("x", false)
	for _, h := range []*gateHandshake{s1, s2, s3} {
		release, _ := r.q.take(ctx, h)
		release()
	}
	s1.resume, s2.resume = true, true
	release, _ := r.q.take(ctx, x)
	k, a, o := r.q.begin("k", true), r.q.begin("a", false), r.begin("o", false, 2)
	for _, h := range []*gateHandshake{k, a, o[1], s3, s2, s1} {
		r.wait(ctx, h)
	}
	var order []string
	for range 6 {
		release()
		g := r.next()
		order = append(order, g.site)
		release = g.release
	}
	release()
	if want := []string{"s2", "s1", "k", "a", "s3", "o"}; !slices.Equal(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	r.end(slices.Concat([]*gateHandshake{s1, s2, s3, x, k, a}, o)...)
}

// A handshake whose context ends while it waits leaves the queue, and the
// gate keeps nothing of a network none of whose handshakes is under way;
// a place granted as the context ends is given back.
func TestCPUGateCancel(t *testing.T) {
	r := newGateRig(t, 1)
	a := r.q.begin("a", false)
	release, _ := r.q.take(context.Background(), a)
	ctx, cancel := context.WithCancel(context.Background())
	b := r.begin("b", false, 2)
	r.wait(ctx, b[0])
	r.wait(ctx, b[1])
	cancel()
	for deadline := time.Now().Add(5 * time.Second); r.waiters() != 0; time.Sleep(50 * time.Microsecond) {
		if time.Now().After(deadline) {
			t.Fatal("cancelled handshakes still wait")
		}
	}
	release()
	r.end(append(b, a)...)

	// Many handshakes of a few networks, kept or not, that time out while
	// they wait or as they are granted: the places held never pass the
	// bound, and all are given back.
	q := newCPUGate(3)
	var inside, most atomic.Int64
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			for j := range 200 {
				h := q.begin(fmt.Sprintf("n%d", (i+j)%7), (i+j)%5 == 0)
				for range 3 {
					ctx, cancel := context.WithTimeout(context.Background(), time.Duration((i*j)%50)*time.Microsecond)
					release, ok := q.take(ctx, h)
					cancel()
					if !ok {
						continue
					}
					n := inside.Add(1)
					for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
					}
					time.Sleep(time.Duration(j%3) * time.Microsecond)
					inside.Add(-1)
					release()
					release() // twice is once
				}
				q.end(h)
			}
		})
	}
	wg.Wait()
	if m := most.Load(); m > 3 || m < 1 {
		t.Fatalf("%d places at once, want at most 3", m)
	}
	if held, nets := q.inUse(); held != 0 || nets != 0 || q.keptHeld != 0 || q.waiting() {
		t.Fatalf("%d places held, %d networks left", held, nets)
	}
}

// An honest handshake from a network of its own is not held up by a flood
// of handshakes from others: against 8,000 clients replaying their hellos
// from 1, 256 or 2,048 networks, with 1 or 4 places to compute, it waits
// for a few places granted to others, and under 50 ms in all at the gate,
// both at the 99th percentile. The review found a gate that served
// handshakes first come, first served, keeping them waiting 0.2 to 3.6 s;
// plain turns among networks kept them waiting 0.2 to 1.7 s, for 500 to
// 4,000 places granted to others.
//
// The whole handshake's time is logged, not checked: on a machine loaded
// by other work it follows the scheduling of the test's own goroutines,
// which the gate does not decide (2 to 190 ms at the 99th percentile on one
// where the honest handshakes waited for 5 places at most). The time at the
// gate depends on the machine too, so a configuration over it runs again,
// three times at most.
func TestListenerHandshakeLatencyUnderFlood(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("measures latency: not with the race detector or -short")
	}
	for _, places := range []int{1, 4} {
		for _, nets := range []int{1, 256, 2048} {
			for try := 1; ; try++ {
				r := floodHandshakes(t, places, 8000, nets, replay)
				t.Log(r)
				if r.failed > 0 || r.turns99 > 16 || nets > 1 && r.rate < 1000 {
					t.Error(r)
					break
				}
				if r.gate99 <= 50*time.Millisecond {
					break
				}
				if try == 3 {
					t.Error(r)
					break
				}
			}
		}
	}
}

type floodResult struct {
	places, nets  int
	p50, p99      time.Duration // the whole handshake
	gate99        time.Duration // waiting at the gate, all of a handshake's waits
	failed, waits int
	// Places granted to others while an honest handshake waited: the 99th
	// percentile and the most.
	turns99, most int
	rate          float64
}

func (r floodResult) String() string {
	return fmt.Sprintf("%d places, %d networks: honest handshakes p50 %v p99 %v, %d failed; at the gate %v at the 99th percentile; they waited %d times, for %d places granted to others at the 99th percentile, %d at most; the flood got %.0f answers a second",
		r.places, r.nets, r.p50.Round(time.Microsecond), r.p99.Round(time.Microsecond), r.failed, r.gate99.Round(time.Microsecond), r.waits, r.turns99, r.most, r.rate)
}

// A client that sends its hello a byte at a time waits for a place for each
// read in its class, not ahead of everyone: the review found the honest
// handshakes waiting 4.5 to 9 s behind 8 such clients per network when
// every read of a started handshake came first.
func TestListenerHandshakeUnderDribble(t *testing.T) {
	if raceEnabled || testing.Short() {
		t.Skip("floods the listener: not with the race detector or -short")
	}
	for _, places := range []int{1, 4} {
		r := floodHandshakes(t, places, 8*places, places, dribble)
		t.Log(r)
		if r.failed > 0 || r.turns99 > 16 {
			t.Error(r)
		}
	}
}

// replay sends the hello and reads the answer.
func replay(b net.Conn, hello []byte) bool {
	if _, err := b.Write(hello); err != nil {
		return false
	}
	_, err := b.Read(make([]byte, 1))
	return err == nil
}

// dribble sends a hello of 65,000 bytes in records of 16,250, a byte a
// write, so each byte is one read of the server; no answer comes.
func dribble(b net.Conn, _ []byte) bool {
	msg := append([]byte{1, 0, 0xfd, 0xe8}, make([]byte, 65000)...)
	for len(msg) > 0 {
		n := min(16250, len(msg))
		if _, err := b.Write([]byte{0x16, 3, 1, byte(n >> 8), byte(n)}); err != nil {
			return false
		}
		for i := range n {
			if _, err := b.Write(msg[i : i+1]); err != nil {
				return false
			}
		}
		msg = msg[n:]
	}
	return false
}

// floodHandshakes measures 200 handshakes from a network of their own
// against flood clients from nets networks, each running client in a loop.
func floodHandshakes(t *testing.T, places, flood, nets int, client func(b net.Conn, hello []byte) bool) floodResult {
	// 200, so that the 99th percentile is not the slowest: a stall of the
	// machine can hold up one handshake.
	const samples = 200
	cert := testCert(t)
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	clientCfg := &tls.Config{RootCAs: pool, ServerName: "gateway.test"}
	hello := clientHello(t, clientCfg)
	honest := &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 1}

	inner := newChanListener()
	// As with -acme: GetCertificate gives up the place, and the handshake
	// waits again to compute.
	getCert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
	l := NewListener(inner, &tls.Config{GetCertificate: getCert, MinVersion: tls.VersionTLS13}, ListenerLimits{MaxHandshakeCPU: places})
	var turns []int                              // under l.gate.mu
	atGate := map[*gateHandshake]time.Duration{} // under l.gate.mu
	l.gate.mu.Lock()
	l.gate.testHookWaited = func(h *gateHandshake, others int, waited time.Duration) {
		if h.k.name == honest.IP.String() {
			turns = append(turns, others)
			atGate[h] += waited
		}
	}
	l.gate.mu.Unlock()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var answers atomic.Int64
	for i := range flood {
		addr := &net.TCPAddr{IP: net.IPv4(10, byte(i%nets/250), byte(i%nets%250), 1), Port: 1}
		wg.Go(func() {
			for ctx.Err() == nil {
				a, b := net.Pipe()
				select {
				case inner.ch <- addrConn{Conn: a, addr: addr}:
				case <-ctx.Done():
					a.Close()
					b.Close()
					return
				}
				stop := context.AfterFunc(ctx, func() { b.Close() })
				answered := client(b, hello)
				if answered {
					answers.Add(1)
				}
				stop()
				b.Close()
				if !answered {
					// Turned away: try again after a while, as a client
					// over TCP would, not in a spin of the test's CPU.
					time.Sleep(10 * time.Millisecond)
				}
			}
		})
	}
	time.Sleep(time.Second)
	a0, start := answers.Load(), time.Now()
	r := floodResult{places: places, nets: nets}
	var lat []time.Duration
	for range samples {
		a, b := net.Pipe()
		inner.ch <- addrConn{Conn: a, addr: honest}
		hctx, hcancel := context.WithTimeout(context.Background(), 10*time.Second)
		began := time.Now()
		err := tls.Client(b, clientCfg).HandshakeContext(hctx)
		took := time.Since(began)
		hcancel()
		b.Close()
		if err != nil {
			r.failed++
			continue
		}
		lat = append(lat, took)
		time.Sleep(2 * time.Millisecond)
	}
	r.rate = float64(answers.Load()-a0) / time.Since(start).Seconds()
	cancel()
	l.Close()
	inner.Close()
	wg.Wait()
	l.gate.mu.Lock()
	r.waits = len(turns)
	if len(turns) > 0 {
		slices.Sort(turns)
		r.turns99, r.most = turns[len(turns)*99/100], turns[len(turns)-1]
	}
	gate := make([]time.Duration, samples-len(atGate)) // those that never waited
	for _, d := range atGate {
		gate = append(gate, d)
	}
	l.gate.mu.Unlock()
	slices.Sort(gate)
	r.gate99 = gate[len(gate)*99/100]
	if len(lat) > 0 {
		slices.Sort(lat)
		r.p50, r.p99 = lat[len(lat)/2], lat[min(len(lat)-1, len(lat)*99/100)]
	}
	return r
}
