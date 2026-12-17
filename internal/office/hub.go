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
	waiters map[string]chan struct{}            // direct item id -> first ack
}

type streamConn struct {
	address  string
	deviceID []byte
	wake     chan struct{}               // new stored items for this device
	direct   chan dearpost.InboxItem     // items passed without storing
}

func newHub() *hub {
	return &hub{conns: map[string]map[*streamConn]struct{}{}, waiters: map[string]chan struct{}{}}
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

// passDirect offers an item to every connected device of the address and
// waits for the first acknowledgement. It returns false if no device
// acknowledged in time; the caller then stores the item.
func (h *hub) passDirect(address string, item dearpost.InboxItem, timeout time.Duration) bool {
	key := item.Kind + "\x00" + string(item.ID())
	acked := make(chan struct{})
	h.mu.Lock()
	conns := make([]*streamConn, 0, len(h.conns[address]))
	for c := range h.conns[address] {
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		h.mu.Unlock()
		return false
	}
	h.waiters[key] = acked
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.waiters, key)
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
	select {
	case <-acked:
		return true
	case <-time.After(timeout):
		return false
	}
}

// acked is called for every acknowledgement a device sends.
func (h *hub) acked(kind string, id []byte) {
	key := kind + "\x00" + string(id)
	h.mu.Lock()
	defer h.mu.Unlock()
	if ch, ok := h.waiters[key]; ok {
		close(ch)
		delete(h.waiters, key)
	}
}
