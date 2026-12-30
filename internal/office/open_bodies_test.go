package office

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Networks that hold as much of the pool for unchecked bodies as they may,
// with large bodies or small ones, leave room for a registration from
// another network.
func TestRegistrationWhileNetworksHoldThePool(t *testing.T) {
	old := memWait
	memWait = 300 * time.Millisecond
	defer func() { memWait = old }()
	w := newWorldCfg(t, behindProxy(64<<20), "a.test")
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	var conns []net.Conn
	defer func() { closeAll(conns) }()
	const networks = 8
	for i, size := range []int{1 << 20, openSmall} {
		for n := range networks {
			for host := range 2 * (1 << 20) / size { // two addresses' worth, in one /24
				h := signedHead(t, alice.Base+"/v0/envelopes", size, alice.Device.ID, alice.Device.Key, w.clk.Now(), false)
				h.Set("X-Forwarded-For", fmt.Sprintf("203.0.%d.%d", n, host+1))
				c := rawPost(t, o, "/v0/envelopes", size, h)
				conns = append(conns, c)
				c.SetWriteDeadline(time.Now().Add(2 * time.Second))
				c.Write(make([]byte, size-1)) // the last byte never comes
			}
		}
		time.Sleep(200 * time.Millisecond)
		t.Logf("%d of %d bytes taken", o.unauthMem.inUse(), o.unauthMem.total)
		d, _ := dearpost.NewDevice(fmt.Sprintf("newbie%d@a.test", i), nil, w.clk.Now())
		nc := client.New(o.base, d)
		nc.Now = w.clk.Now
		nc.HTTP = &http.Client{Transport: xffTransport{"100.64.1.1"}}
		if _, err := nc.Register(context.Background(), 10); err != nil {
			t.Errorf("a registration while others hold bodies of %d bytes: %v", size, err)
		}
	}
}

// While more than half of the pool is taken a body must come at the higher
// floor; else a very slow one gets the time it needs.
func TestSlowBodiesMakeRoomUnderPressure(t *testing.T) {
	oldIdle, oldRate, oldPressed := readIdle, minDeviceRate, pressedRate
	readIdle, minDeviceRate, pressedRate = 400*time.Millisecond, 10, 1<<20
	defer func() { readIdle, minDeviceRate, pressedRate = oldIdle, oldRate, oldPressed }()
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	// send trickles a small body and returns the status it gets.
	send := func() int {
		const size = 40
		h := signedHead(t, alice.Base+"/v0/prekeys", size, alice.Device.ID, alice.Device.Key, w.clk.Now(), false)
		c := rawPost(t, o, "/v0/prekeys", size, h)
		defer c.Close()
		go func() {
			for range size {
				if _, err := c.Write([]byte{0}); err != nil {
					return
				}
				time.Sleep(40 * time.Millisecond)
			}
		}()
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := send(); got != http.StatusBadRequest {
		t.Errorf("a slow body with room left: %d, want it read to its end", got)
	}
	held, err := o.unauthMem.hold(context.Background(), o.unauthMem.total/2+1, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := send(); got != http.StatusRequestTimeout {
		t.Errorf("a slow body under pressure: %d", got)
	}
	held.release()
}

// What the limits of unchecked bodies leave a person on a slow line
// (docs/limits.md): the largest registration passes at 64 kbit/s also
// under pressure, and at a sixth of that without.
func TestOpenBodyArithmetic(t *testing.T) {
	const registration = 170 << 10 // with an attestation of 64 KiB
	pass := func(rate, floor int64) bool {
		return time.Duration(registration/rate)*time.Second <= readIdle+time.Duration(registration/floor)*time.Second
	}
	if registration > openSmall || !pass(8<<10, pressedRate) || !pass(3500, pressedRate) || !pass(1300, minDeviceRate) {
		t.Error("a registration does not fit")
	}
}
