package office

import (
	"bytes"
	"sync"
	"sync/atomic"
	"time"
)

// hub tracks devices that hold an open stream, so they can be woken when
// an item for them is stored (PROTOCOL.md, section 9.6). Every envelope is
// stored before its sender is answered, whether a device of the recipient
// is connected or not, so the hub never decides how a delivery goes and
// presence shows nowhere. It keeps no history: a connection is forgotten
// when it closes.
type hub struct {
	mu     sync.Mutex
	conns  map[string]map[*streamConn]struct{} // address -> connections
	moved  map[string]string                   // address left -> the one taken instead (move)
	closed bool                                // draining: no new connections
	active sync.WaitGroup                      // connections not yet done
}

// maxDeviceStreams is how many streams one device may hold open. A newer
// stream replaces the one that has been quiet longest, which is usually one
// the device lost track of (a network change), never one it still uses.
const maxDeviceStreams = 2

// How often a device may open a stream. A replaced stream ends only once
// the write under way is through, about two minutes at the slowest, so these
// bound the connections that a device can hold which opens one stream
// after the other and hardly reads. An app opens one when it comes to the
// screen and when the last one broke; even on a line that breaks all the
// time that is far less.
const (
	streamsPerHour = 300
	streamsBurst   = 60
)

// closeReplaced is the close reason of a stream replaced by a newer stream
// of the same device (close code 1008).
const closeReplaced = "replaced"

type streamConn struct {
	address  string
	deviceID []byte
	wake     chan struct{} // new stored items for this device
	recordAt chan uint64   // the new version of the address record, latest only
	quit     chan struct{} // closed when the office drains or the stream is replaced

	lastActive atomic.Int64 // unix nanoseconds of the last sign of life

	ended    bool // quit is closed; under hub.mu
	replaced bool // closed for a newer stream of the device; under hub.mu
	dropped  bool // closed because its device or address is no longer served; under hub.mu
}

// alive records a sign of life from the device: the stream opened, the
// device sent a message, or it answered a ping.
func (c *streamConn) alive() { c.lastActive.Store(time.Now().UnixNano()) }

// ending reports whether the stream is to end: it sends nothing more.
func (c *streamConn) ending() bool {
	select {
	case <-c.quit:
		return true
	default:
		return false
	}
}

func newHub() *hub {
	return &hub{conns: map[string]map[*streamConn]struct{}{}, moved: map[string]string{}}
}

// of returns the connections of the person of an address, whichever of
// their addresses it is. Called under mu.
func (h *hub) of(address string) map[*streamConn]struct{} { return h.conns[h.now(address)] }

// now follows the changes of address since the office started. Called
// under mu.
func (h *hub) now(address string) string {
	for {
		to, ok := h.moved[address]
		if !ok {
			return address
		}
		address = to
	}
}

// move makes the streams of an address follow its person to another one
// (PROTOCOL.md, section 6.8). What was on its way then, a letter being
// stored or a stream being opened for the address left, finds them too.
func (h *hub) move(from, to string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	from = h.now(from)
	if from == to {
		return
	}
	delete(h.moved, to) // an address taken back
	h.moved[from] = to
	m := h.conns[from]
	if m == nil {
		return
	}
	delete(h.conns, from)
	if h.conns[to] == nil {
		h.conns[to] = map[*streamConn]struct{}{}
	}
	for c := range m {
		c.address = to
		h.conns[to][c] = struct{}{}
	}
}

// add registers a connection. It returns false while the office drains.
// After a true result the caller must call done when the connection ends.
func (h *hub) add(c *streamConn) bool {
	c.alive()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	c.address = h.now(c.address)
	h.active.Add(1) // under mu and before closed: never races with wait
	m := h.conns[c.address]
	if m == nil {
		m = map[*streamConn]struct{}{}
		h.conns[c.address] = m
	}
	for {
		var quietest *streamConn
		n := 0
		for x := range m {
			if x.ended || !bytes.Equal(x.deviceID, c.deviceID) {
				continue
			}
			n++
			if quietest == nil || x.lastActive.Load() < quietest.lastActive.Load() {
				quietest = x
			}
		}
		if n < maxDeviceStreams {
			break
		}
		quietest.replaced = true
		h.end(quietest)
	}
	m[c] = struct{}{}
	return true
}

// end closes the quit channel of a connection once. Called under mu.
func (h *hub) end(c *streamConn) {
	if !c.ended {
		c.ended = true
		close(c.quit)
	}
}

// wasReplaced reports whether a connection was closed for a newer one.
func (h *hub) wasReplaced(c *streamConn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return c.replaced
}

// closeAll asks every connection to close and refuses new ones.
func (h *hub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for _, m := range h.conns {
		for c := range m {
			h.end(c)
		}
	}
}

// done marks a connection accepted by add as ended.
func (h *hub) done() { h.active.Done() }

// wait closes all connections and waits until they have ended.
func (h *hub) wait() {
	h.closeAll()
	h.active.Wait()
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
	for c := range h.of(address) {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
}

// recordChanged tells every open stream of an address that its record is
// now at version (PROTOCOL.md 9.6): a device that waits for confirmation
// learns at once that it was confirmed, the others of a new device. Only
// the latest version waits on each stream.
func (h *hub) recordChanged(address string, version uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.of(address) {
		select {
		case <-c.recordAt: // an older version not sent yet
		default:
		}
		select {
		case c.recordAt <- version:
		default: // a connection made without the channel
		}
	}
}

// dropDevices closes the streams of devices that no longer belong to the
// address (revoked, or retired by a rebind).
func (h *hub) dropDevices(address string, devices [][]byte) {
	gone := map[string]bool{}
	for _, d := range devices {
		gone[string(d)] = true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.of(address) {
		if gone[string(c.deviceID)] {
			c.dropped = true
			h.end(c)
		}
	}
}

// dropAddress closes every stream of an address that is no longer served,
// and forgets where it led.
func (h *hub) dropAddress(address string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.of(address) {
		c.dropped = true
		h.end(c)
	}
	delete(h.moved, address)
}

// wasDropped reports whether a connection was closed because its device
// or address is no longer served.
func (h *hub) wasDropped(c *streamConn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return c.dropped
}
