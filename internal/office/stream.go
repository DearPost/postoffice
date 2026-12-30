package office

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/DearPost/postoffice/internal/panics"
	"github.com/DearPost/protocol/go/dearpost"
)

// Stream page bounds: a stream holds one inline item in memory at a time;
// larger envelopes go by reference (pickup.go).
const (
	streamPageItems = 32
	streamPageBytes = 1 << 62 // listed items cost nothing; inline ones one at a time
	streamMemWait   = 2 * time.Minute
)

// The buffers of an open stream, which it holds for hours. A device sends
// acknowledgements of about 70 bytes, and what does not fit passes the
// buffer by; a fragment and its frame's head go out in one write.
const (
	streamReadBuffer  = 512
	streamWriteBuffer = 2<<10 + 16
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

// streamUpgrade hands the connection of a stream over from net/http with
// buffers of its own: those of net/http, 4 KiB each, would stay for as long
// as the stream.
type streamUpgrade struct{ http.ResponseWriter }

func (u streamUpgrade) Unwrap() http.ResponseWriter { return u.ResponseWriter }

func (u streamUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, old, err := http.NewResponseController(u.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	if n := old.Reader.Buffered(); n > 0 {
		// The device sent its first messages right behind the handshake.
		early, _ := old.Reader.Peek(n)
		c = &earlyConn{Conn: c, early: bytes.Clone(early)}
	}
	return c, bufio.NewReadWriter(bufio.NewReaderSize(c, streamReadBuffer), bufio.NewWriterSize(c, streamWriteBuffer)), nil
}

// earlyConn is a connection of which some bytes were read already: Read
// returns them first.
type earlyConn struct {
	net.Conn
	early []byte
}

func (c *earlyConn) Read(p []byte) (int, error) {
	if len(c.early) == 0 {
		return c.Conn.Read(p)
	}
	n := copy(p, c.early)
	if c.early = c.early[n:]; len(c.early) == 0 {
		c.early = nil
	}
	return n, nil
}

// handleStream serves GET /v0/stream (PROTOCOL.md, section 9.6). It only
// opens the stream, which then runs in a goroutine of its own
// (serveStream): a stream stays open for hours, and once this handler has
// returned, net/http lets go of the request, its headers and its buffers,
// about two thirds of what a stream took.
//
// What the middleware counts ends with the handler. For a stream it counts
// nothing that has to last as long as the stream: the hub allows a device
// two of them, streamOpens so many an hour, and a listener that limits
// connections per network (LimitListener) counts one until it is closed.
func (o *Office) handleStream(w http.ResponseWriter, r *http.Request) {
	if o.draining.Load() {
		retryAfter(w, 30*time.Second)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "restarting")
		return
	}
	if r.ContentLength != 0 {
		// No handshake has a body. net/http would wait for this one before
		// it answers, for as long as the client likes.
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "a stream request has no body")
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
	if ok, wait := o.streamOpens.allow(string(a.deviceID), o.cfg.Now()); !ok {
		o.metrics.hitLimit("stream-opens")
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "too many streams opened")
		return
	}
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
	c, err := websocket.Accept(streamUpgrade{w}, r, opts)
	if err != nil {
		return
	}
	// The stream keeps the names of its device, not the whole address
	// record they were checked against (about 34 KB).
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
	go o.serveStream(sc, c)
}

// endStreamPanic, deferred, keeps a panic in a goroutine of a stream from
// taking the whole office down: it logs it, as logPanics does for requests
// and as silent about whose stream it was and what was in it, and only the
// stream ends.
func (o *Office) endStreamPanic() {
	if v := recover(); v != nil {
		o.log.Error("stream panicked", "panic", panics.Kind(v), "stack", string(debug.Stack()))
	}
}

// serveStream runs an open stream: stored items first, then new ones as
// they arrive. The device acknowledges each item after it has stored it.
func (o *Office) serveStream(sc *streamConn, c *websocket.Conn) {
	defer o.hub.done() // last: the stream has ended
	defer o.endStreamPanic()
	defer c.CloseNow()
	defer o.hub.remove(sc)
	fragments := c.Subprotocol() == dearpost.StreamFragments
	c.SetReadLimit(64 << 10)
	o.metrics.streams.Add(1)
	defer o.metrics.streams.Add(-1)

	ctx, cancel := context.WithCancel(o.running)
	defer cancel()

	// Acknowledgements are written in batches with other devices' (acks.go),
	// at most streamAcks of this stream waiting at once.
	waiting := make(chan struct{}, streamAcks)
	written := func(err error) {
		<-waiting
		if err != nil {
			o.log.Warn("stream ack", "err", err)
		}
	}
	go func() {
		defer cancel()
		defer o.endStreamPanic()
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
			select {
			case waiting <- struct{}{}:
			case <-ctx.Done():
				return
			}
			if err := o.acks.submit(ctx, &ackReq{acks: ackRefs(sc.deviceID, []dearpost.Ack{*m.Ack}), done: written}); err != nil {
				<-waiting // the stream or the office is closing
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
	// twice on one connection. A stream that is to end stops after the
	// item under way; the device gets the rest on its next stream.
	var cursor int64
	flush := func() error {
		var held *memHold // for the item being sent
		defer func() { held.release() }()
		for {
			page, err := o.store.PendingPage(ctx, sc.deviceID, cursor, streamPageItems, streamPageBytes)
			if err != nil {
				return err
			}
			if len(page) == 0 {
				break
			}
			for i := range page {
				s := &page[i]
				if held, err = o.pickMem.hold(ctx, memFor(inlineSize(s)), streamMemWait); err != nil {
					return err
				}
				if sc.ending() {
					return nil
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
		if n, err := o.store.OneTimeCount(ctx, sc.deviceID); err == nil && n < lowPrekeys {
			return send(dearpost.StreamMessage{T: dearpost.StreamPrekeysLow, Count: n}, nil)
		}
		return nil
	}
	if err := flush(); err != nil {
		return
	}
	if !sc.ending() { // else items may be left
		// The record may have changed while the device was away: a
		// confirmation or a revocation leaves no item. The hub has known the
		// stream since before this reads the version, so any later change
		// comes through recordAt.
		if v, err := o.store.RecordVersion(ctx, sc.deviceID); err == nil {
			if err := send(dearpost.StreamMessage{T: dearpost.StreamRecord, Version: v}, nil); err != nil {
				return
			}
		}
		// The device need not ask the inbox as well. This comes last, so
		// that a device that then closes the stream knows all.
		if err := send(dearpost.StreamMessage{T: dearpost.StreamInboxSent}, nil); err != nil {
			return
		}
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
