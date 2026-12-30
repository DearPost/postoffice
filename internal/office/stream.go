package office

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/DearPost/protocol/go/dearpost"
)

// Stream page bounds: a stream holds one inline item in memory at a time;
// larger envelopes go by reference (pickup.go).
const (
	streamPageItems = 32
	streamPageBytes = 1 << 62 // listed items cost nothing; inline ones one at a time
	streamMemWait   = 2 * time.Minute
)

// writeTimeout bounds writing n bytes to a device under the floors.
func writeTimeout(n int) time.Duration {
	return readIdle + time.Duration(n)*time.Second/time.Duration(minDeviceRate)
}

// streamFragment is the most a stream writes in one frame to a device
// that takes fragments (dearpost.StreamFragments). A message goes out in
// fragments, and control frames (the pongs to the device's pings) go
// between them, so on a link at the device floor a pong waits about two
// seconds behind a message, not the whole message: it may wait 5. A
// variable for tests.
var streamFragment = 2 << 10

// writeMessage writes data as one binary message: in fragments if
// fragments, else in one frame.
func writeMessage(ctx context.Context, c *websocket.Conn, data []byte, fragments bool) error {
	if !fragments || len(data) <= streamFragment {
		return c.Write(ctx, websocket.MessageBinary, data)
	}
	mw, err := c.Writer(ctx, websocket.MessageBinary)
	if err != nil {
		return err
	}
	for len(data) > 0 {
		k := min(len(data), streamFragment)
		if _, err := mw.Write(data[:k]); err != nil {
			return err
		}
		data = data[k:]
	}
	return mw.Close()
}

// handleStream serves GET /v0/stream (PROTOCOL.md, section 9.6): stored items
// first, then new ones as they arrive. The device acknowledges each item
// after it has stored it.
func (o *Office) handleStream(w http.ResponseWriter, r *http.Request) {
	if o.draining.Load() {
		retryAfter(w, 30*time.Second)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "restarting")
		return
	}
	// guardConn counts no stream: two are open per device. Checking who
	// asks counts like that of any other request.
	check := o.checkCaps(r, "hd:")
	if !takeAll(1, check...) {
		o.metrics.refusedNetwork.Add(1)
		o.metrics.hitLimit("stream-check")
		o.tooMany(w, dearpost.ErrCodeRateLimited, busyRetry, busyNetwork)
		return
	}
	a := o.requireDevice(w, r, nil)
	giveAll(1, check...)
	if a == nil {
		return
	}
	// A stream stays open for hours: it keeps the names of its device, not
	// the whole address record they were checked against (about 34 KB).
	a = &deviceAuth{address: a.address, person: a.person, deviceID: a.deviceID}
	// The WebSocket library matches a subprotocol in any case and answers
	// with the device's spelling. Only the exact name counts, and the
	// answer names it as the protocol spells it.
	opts := &websocket.AcceptOptions{}
	offered := offersProtocol(r.Header, dearpost.StreamFragments)
	r.Header.Del("Sec-WebSocket-Protocol")
	if offered {
		r.Header.Set("Sec-WebSocket-Protocol", dearpost.StreamFragments)
		opts.Subprotocols = []string{dearpost.StreamFragments}
	}
	c, err := websocket.Accept(w, r, opts)
	if err != nil {
		return
	}
	fragments := c.Subprotocol() == dearpost.StreamFragments
	sc := &streamConn{
		address:  a.address,
		deviceID: a.deviceID,
		wake:     make(chan struct{}, 1),
		recordAt: make(chan uint64, 1),
		quit:     make(chan struct{}),
	}
	if !o.hub.add(sc) {
		c.Close(websocket.StatusGoingAway, "restarting")
		return
	}
	defer o.hub.done() // last: the stream has ended
	defer c.CloseNow()
	defer o.hub.remove(sc)
	c.SetReadLimit(64 << 10)
	o.metrics.streams.Add(1)
	defer o.metrics.streams.Add(-1)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Acknowledgements are written in batches with other devices' (acks.go),
	// at most streamAcks of this stream waiting at once; their results
	// are taken in order by a goroutine of their own.
	acked := make(chan *ackReq, streamAcks)
	go func() {
		for req := range acked {
			if err := <-req.done; err != nil && !errors.Is(err, errAcksClosed) && !errors.Is(err, context.Canceled) {
				o.log.Warn("stream ack", "err", err)
			}
		}
	}()
	go func() {
		defer cancel()
		defer close(acked)
		var dropped time.Time
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				// To a device that takes no fragments, a pong waits
				// behind a whole message, and is dropped after 5
				// seconds without a byte of it written: the connection
				// is still sound, and the device, which sees the
				// message arrive, does not count the pong missing.
				// Anything else ends the stream.
				if !fragments && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil && time.Since(dropped) > time.Second {
					dropped = time.Now()
					continue
				}
				return
			}
			sc.alive()
			var m dearpost.StreamMessage
			if dearpost.Unmarshal(data, &m) != nil || m.T != dearpost.StreamAck || m.Ack == nil {
				continue
			}
			req := &ackReq{acks: ackRefs(a, []dearpost.Ack{*m.Ack}), done: make(chan error, 1)}
			select {
			case acked <- req:
			case <-ctx.Done():
				return
			}
			if err := o.acks.submit(ctx, req); err != nil {
				req.done <- err
				continue
			}
			o.metrics.acked.Add(1)
		}
	}()

	// send writes one message. held, if not nil, is the memory taken for
	// the item: once the message is encoded only the encoding is kept, and
	// all of it is released after the write. A device must take the
	// message at the minimum rate, or the stream ends.
	send := func(m dearpost.StreamMessage, held *memHold) error {
		defer held.release()
		hint := 64
		if m.Item != nil {
			hint += m.Item.SizeHint()
		}
		data, err := dearpost.MarshalAppend(make([]byte, 0, hint), m)
		if err != nil {
			return err
		}
		m.Item = nil
		held.shrink(int64(len(data)) + 4096)
		wctx, wcancel := context.WithTimeout(ctx, writeTimeout(len(data)))
		defer wcancel()
		return writeMessage(wctx, c, data, fragments)
	}
	// Items are paged by their delivery order. Commits are ordered, so
	// whatever arrives later sorts after the cursor and no item is sent
	// twice on one connection.
	var cursor int64
	flush := func() error {
		for {
			page, err := o.store.PendingPage(ctx, a.deviceID, cursor, streamPageItems, streamPageBytes)
			if err != nil {
				return err
			}
			if len(page) == 0 {
				break
			}
			for i := range page {
				s := &page[i]
				held, err := o.pickMem.hold(ctx, memFor(inlineSize(s)), streamMemWait)
				if err != nil {
					return err
				}
				it, ok, err := o.loadItem(ctx, s)
				if err == nil && ok {
					err = send(dearpost.StreamMessage{T: dearpost.StreamItem, Item: &it}, held)
				}
				held.release()
				if err != nil {
					return err
				}
				cursor = s.Seq
			}
		}
		if n, err := o.store.OneTimeCount(ctx, a.deviceID); err == nil && n < lowPrekeys {
			return send(dearpost.StreamMessage{T: dearpost.StreamPrekeysLow, Count: n}, nil)
		}
		return nil
	}
	if err := flush(); err != nil {
		return
	}
	ping := time.NewTicker(45 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			c.Close(websocket.StatusNormalClosure, "")
			return
		case <-sc.quit:
			if o.hub.wasReplaced(sc) {
				o.metrics.streamsReplaced.Add(1)
				c.Close(websocket.StatusPolicyViolation, closeReplaced)
			} else if o.hub.wasDropped(sc) {
				c.Close(websocket.StatusNormalClosure, "")
			} else {
				c.Close(websocket.StatusGoingAway, "restarting")
			}
			return
		case <-sc.wake:
			if err := flush(); err != nil {
				return
			}
		case v := <-sc.recordAt:
			if err := send(dearpost.StreamMessage{T: dearpost.StreamRecord, Version: v}, nil); err != nil {
				return
			}
		case <-ping.C:
			pctx, pcancel := context.WithTimeout(ctx, 15*time.Second)
			err := c.Ping(pctx)
			pcancel()
			if err != nil {
				return
			}
			sc.alive()
		}
	}
}

// offersProtocol reports whether a WebSocket handshake offers the
// subprotocol name, spelled exactly so.
func offersProtocol(h http.Header, name string) bool {
	for _, v := range h.Values("Sec-WebSocket-Protocol") {
		for p := range strings.SplitSeq(v, ",") {
			if strings.TrimSpace(p) == name {
				return true
			}
		}
	}
	return false
}
