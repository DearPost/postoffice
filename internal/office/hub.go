package office

import (
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// hub tracks devices that hold an open stream, so an envelope can be passed
// to them directly without touching the disk (PROTOCOL.md, section 8.2).
// It keeps no history: a connection is forgotten when it closes.
type hub struct {
	mu      sync.Mutex
	conns   map[string]map[*streamConn]struct{} // address -> connections
	waiters map[string]*waiter                  // direct item id -> first ack
}

// waiter waits for the first acknowledgement of a direct item by one of
// the devices it was offered to.
type waiter struct {
	acked   chan struct{}
	offered map[string]bool
}

type streamConn struct {
	address  string
	deviceID []byte
	wake     chan struct{}           // new stored items for this device
	direct   chan dearpost.InboxItem // items passed without storing
	cancel   func()                  // closes the stream
}

func newHub() *hub {
	return &hub{conns: map[string]map[*streamConn]struct{}{}, waiters: map[string]*waiter{}}
}

func (h *hub) add(c *streamConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.conns[c.address]
	if m == nil {
		m = map[*streamConn]struct{}{}
		h.conns[c.address] = m
	}
	m[c] = struct{}{}
}

func (h *hub) remove(c *streamConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := h.conns[c.address]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(h.conns, c.address)
		}
	}
}

// wakeAddress tells connected devices of an address to fetch stored items.
func (h *hub) wakeAddress(address string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.conns[address] {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
}

// connected reports whether any device of the address has a stream open.
func (h *hub) connected(address string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.conns[address]) > 0
}

// passDirect offers an item to the connected devices of the address that
// are among devices (those that may receive it now) and waits for the
// first acknowledgement by one of them. It returns false if no device
// acknowledged in time; the caller then stores the item.
func (h *hub) passDirect(address string, devices [][]byte, item dearpost.InboxItem, timeout time.Duration) bool {
	key := item.Kind + "\x00" + string(item.ID())
	eligible := map[string]bool{}
	for _, d := range devices {
		eligible[string(d)] = true
	}
	wt := &waiter{acked: make(chan struct{}), offered: map[string]bool{}}
	h.mu.Lock()
	var conns []*streamConn
	for c := range h.conns[address] {
		if eligible[string(c.deviceID)] {
			conns = append(conns, c)
		}
	}
	if len(conns) == 0 {
		h.mu.Unlock()
		return false
	}
	for _, c := range conns {
		wt.offered[string(c.deviceID)] = true
	}
	h.waiters[key] = wt
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.waiters[key] == wt {
			delete(h.waiters, key)
		}
		h.mu.Unlock()
	}()

	sent := false
	for _, c := range conns {
		select {
		case c.direct <- item:
			sent = true
		default: // that connection is busy; skip it
		}
	}
	if !sent {
		return false
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-wt.acked:
		return true
	case <-t.C:
		return false
	}
}

// acked is called for every acknowledgement a device sends. Only an
// acknowledgement by a device the item was offered to completes a direct
// pass.
func (h *hub) acked(kind string, id, deviceID []byte) {
	key := kind + "\x00" + string(id)
	h.mu.Lock()
	defer h.mu.Unlock()
	if wt, ok := h.waiters[key]; ok && wt.offered[string(deviceID)] {
		close(wt.acked)
		delete(h.waiters, key)
	}
}

// dropDevices closes the streams of devices that no longer belong to the
// address.
func (h *hub) dropDevices(address string, devices [][]byte) {
	gone := map[string]bool{}
	for _, d := range devices {
		gone[string(d)] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.conns[address] {
		if gone[string(c.deviceID)] && c.cancel != nil {
			c.cancel()
		}
	}
}

// dropAddress closes every stream of an address that is no longer served.
func (h *hub) dropAddress(address string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.conns[address] {
		if c.cancel != nil {
			c.cancel()
		}
	}
}
