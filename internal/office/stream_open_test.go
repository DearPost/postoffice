package office

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/coder/websocket"
)

// streamHead is the handshake of c's stream as it goes over the wire, with
// more header lines, each ending in CRLF.
func streamHead(t *testing.T, c *client.Client, more string) []byte {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, c.Base+"/v0/stream", nil)
	if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "GET /v0/stream HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n%s", req.URL.Host, more)
	req.Header.Write(&b)
	b.WriteString("\r\n")
	return b.Bytes()
}

// maskedFrame is one binary message as a client sends it.
func maskedFrame(m dearpost.StreamMessage) []byte {
	data := dearpost.MustMarshal(m)
	b := binary.BigEndian.AppendUint16([]byte{0x82, 0x80 | 126}, uint16(len(data)))
	return append(append(b, 0, 0, 0, 0), data...) // a mask of zeros
}

// rawStream sends a handshake, and whatever follows it in the same write,
// over a connection of its own and returns it with the answer's status.
func rawStream(t *testing.T, addr string, head []byte) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write(head); err != nil {
		return c, nil, ""
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return c, nil, ""
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if h == "\r\n" {
			return c, br, strings.Fields(line)[1]
		}
	}
}

// rawNext reads one message of the office, in one frame.
func rawNext(br *bufio.Reader) (m dearpost.StreamMessage, err error) {
	var head [2]byte
	if _, err = io.ReadFull(br, head[:]); err != nil {
		return m, err
	}
	size := int(head[1])
	if size == 126 {
		var n [2]byte
		if _, err = io.ReadFull(br, n[:]); err != nil {
			return m, err
		}
		size = int(binary.BigEndian.Uint16(n[:]))
	}
	data := make([]byte, size)
	if _, err = io.ReadFull(br, data); err != nil {
		return m, err
	}
	if head[0] != 0x82 {
		return m, fmt.Errorf("frame %x", head[0])
	}
	return m, dearpost.Unmarshal(data, &m)
}

// rawUntil reads messages up to the first of type t.
func rawUntil(t *testing.T, br *bufio.Reader, typ string) dearpost.StreamMessage {
	t.Helper()
	for {
		m, err := rawNext(br)
		if err != nil {
			t.Fatalf("waiting for %s: %v", typ, err)
		}
		if m.T == typ {
			return m
		}
	}
}

func openStreams(o *testOffice) (n int) {
	o.hub.mu.Lock()
	defer o.hub.mu.Unlock()
	for _, m := range o.hub.conns {
		n += len(m)
	}
	return n
}

// A stream tells once that everything stored so far has been sent, after
// the items, a large one by reference, and after what it says about the
// prekeys and the record. Letters stored later follow, without another such
// message.
func TestStreamTellsTheInboxWasSent(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	alice, bob, carol := w.user("alice@a.test"), w.user("bob@a.test"), w.user("carol@a.test")
	small, large := fakeEnvelope("bob@a.test", 100), fakeEnvelope("bob@a.test", 100<<10)
	for _, env := range []dearpost.Envelope{small, large} {
		if err := alice.Post(ctx, env); err != nil {
			t.Fatal(err)
		}
	}
	for { // spend bob's one-time prekeys but the reserve
		n, err := w.offices["a.test"].store.OneTimeCount(ctx, bob.Device.ID)
		if err != nil {
			t.Fatal(err)
		}
		if n <= historyReserve {
			break
		}
		if _, err := w.offices["a.test"].store.ClaimPrekey(ctx, bob.Device.ID, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	read := func(c *client.Client, n int) (got []string, br *bufio.Reader) {
		_, br, status := rawStream(t, w.offices["a.test"].srv.Listener.Addr().String(), streamHead(t, c, ""))
		if status != "101" {
			t.Fatalf("status %s", status)
		}
		for range n {
			m, err := rawNext(br)
			if err != nil {
				t.Fatalf("after %q: %v", got, err)
			}
			if m.T == dearpost.StreamItem {
				got = append(got, fmt.Sprintf("%x listed %v", m.Item.ID(), m.Item.Listed()))
			} else {
				got = append(got, m.T)
			}
		}
		return got, br
	}
	got, br := read(bob, 5)
	want := []string{fmt.Sprintf("%x listed false", small.EnvelopeID), fmt.Sprintf("%x listed true", large.EnvelopeID),
		dearpost.StreamPrekeysLow, dearpost.StreamRecord, dearpost.StreamInboxSent}
	if !slices.Equal(got, want) {
		t.Fatalf("the stream said %q, want %q", got, want)
	}
	// Nothing waits.
	if got, _ := read(carol, 2); !slices.Equal(got, []string{dearpost.StreamRecord, dearpost.StreamInboxSent}) {
		t.Fatalf("an empty stream said %q", got)
	}
	for range 2 {
		next := fakeEnvelope("bob@a.test", 100)
		if err := alice.Post(ctx, next); err != nil {
			t.Fatal(err)
		}
		for {
			m, err := rawNext(br)
			if err != nil {
				t.Fatal(err)
			}
			if m.T == dearpost.StreamInboxSent {
				t.Fatal("inbox-sent came twice")
			}
			if m.T == dearpost.StreamItem {
				if !bytes.Equal(m.Item.ID(), next.EnvelopeID) {
					t.Fatalf("got %x, not the next letter", m.Item.ID())
				}
				break
			}
		}
	}
}

// An open stream holds little memory: no request, no headers and none of
// the buffers of net/http, which have done their work once it is open.
func TestOpenStreamsHoldLittleMemory(t *testing.T) {
	if raceDetector {
		t.Skip("the race detector adds memory of its own")
	}
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	addr := a.srv.Listener.Addr().String()
	const devices = 60
	var heads [][]byte
	for i := range devices {
		c := w.user(fmt.Sprintf("reader%d@a.test", i))
		for range maxDeviceStreams {
			heads = append(heads, streamHead(t, c, ""))
		}
	}
	open := func(head []byte) {
		_, br, status := rawStream(t, addr, head)
		if status != "101" {
			t.Fatalf("status %s", status)
		}
		rawUntil(t, br, dearpost.StreamInboxSent)
	}
	inUse := func() uint64 {
		var m runtime.MemStats
		for range 3 { // stacks shrink by half in each
			runtime.GC()
		}
		runtime.ReadMemStats(&m)
		return m.HeapAlloc + m.StackInuse
	}
	open(heads[0])
	before := inUse()
	for _, head := range heads[1:] {
		open(head)
	}
	if n := openStreams(a); n != len(heads) {
		t.Fatalf("%d streams open, want %d", n, len(heads))
	}
	each := int64(inUse()-before) / int64(len(heads)-1)
	t.Logf("%d bytes for each stream, the test's end included", each)
	if each > 24<<10 {
		t.Fatalf("an open stream holds %d bytes", each)
	}
}

// What a device sends right behind its handshake reaches the stream, also
// when net/http had read it already.
func TestStreamKeepsWhatFollowsTheHandshake(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")
	var acks []byte
	for range 20 {
		env := fakeEnvelope("bob@a.test", 100)
		if err := alice.Post(ctx, env); err != nil {
			t.Fatal(err)
		}
		acks = append(acks, maskedFrame(dearpost.StreamMessage{T: dearpost.StreamAck, Ack: &dearpost.Ack{Kind: dearpost.ItemEnvelope, ID: env.EnvelopeID}})...)
	}
	if storedBytes(t, a) == 0 {
		t.Fatal("no letter waits")
	}
	_, _, status := rawStream(t, a.srv.Listener.Addr().String(), append(streamHead(t, bob, ""), acks...))
	if status != "101" {
		t.Fatalf("status %s", status)
	}
	eventually(t, "every letter acknowledged", func() bool { return storedBytes(t, a) == 0 })
}

// A stream request that announces a body, which no client sends, is
// refused at once: it would hold a connection and a goroutine that nothing
// counts, waiting for a body that never comes.
func TestStreamRequestWithABodyIsRefused(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	bob := w.user("bob@a.test")
	for _, body := range []string{"Content-Length: 5\r\n", "Transfer-Encoding: chunked\r\n"} {
		start := time.Now()
		_, _, status := rawStream(t, w.offices["a.test"].srv.Listener.Addr().String(), streamHead(t, bob, body))
		if status != "400" || time.Since(start) > 5*time.Second {
			t.Fatalf("%q: status %q after %v", body, status, time.Since(start))
		}
	}
}

// A bug that panics in a stream ends that stream and nothing else: it is
// logged without the address or the client, what the stream held is free
// again, and the office goes on. The two goroutines of a stream run
// outside net/http, which would have caught it.
func TestPanicEndsOnlyItsStream(t *testing.T) {
	var logs lockedBuffer
	w := newWorldCfg(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) }, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	addr := a.srv.Listener.Addr().String()
	alice, bob, carol := w.user("alice@a.test"), w.user("bob@a.test"), w.user("carol@a.test")
	_, other, _ := rawStream(t, addr, streamHead(t, carol, ""))
	rawUntil(t, other, dearpost.StreamInboxSent)

	ends := func(what string, br *bufio.Reader) {
		t.Helper()
		for {
			if _, err := rawNext(br); err != nil {
				break
			}
		}
		eventually(t, what+" logged", func() bool { return strings.Contains(logs.String(), "stream panicked") })
		if s := logs.String(); !strings.Contains(s, "stream.go") || strings.Contains(s, "bob") || strings.Contains(s, "127.0.0.1") {
			t.Fatalf("%s: the log says %q", what, s)
		}
		logs.mu.Lock()
		logs.b.Reset()
		logs.mu.Unlock()
		eventually(t, what+": only the other stream open", func() bool { return openStreams(a) == 1 && a.metrics.streams.Load() == 1 })
	}
	// Writing an item.
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 100)); err != nil {
		t.Fatal(err)
	}
	pick := a.pickMem
	a.pickMem = nil
	_, br, _ := rawStream(t, addr, streamHead(t, bob, ""))
	ends("writer", br)
	a.pickMem = pick
	// Reading an acknowledgement.
	_, br, _ = rawStream(t, addr, streamHead(t, bob, ""))
	it := rawUntil(t, br, dearpost.StreamItem).Item
	rawUntil(t, br, dearpost.StreamInboxSent)
	acks := a.acks
	a.acks = nil
	_, br, _ = rawStream(t, addr, append(streamHead(t, bob, ""), maskedFrame(dearpost.StreamMessage{T: dearpost.StreamAck, Ack: &dearpost.Ack{Kind: it.Kind, ID: it.ID()}})...))
	eventually(t, "reader logged", func() bool { return strings.Contains(logs.String(), "stream panicked") })
	a.acks = acks
	for {
		if _, err := rawNext(br); err != nil {
			break
		}
	}
	// The other person's stream still works.
	if err := alice.Post(ctx, fakeEnvelope("carol@a.test", 100)); err != nil {
		t.Fatal(err)
	}
	rawUntil(t, other, dearpost.StreamItem)
	if n := a.pickMem.inUse(); n != 0 {
		t.Fatalf("%d bytes still held", n)
	}
}

// Shutdown waits for the streams although their requests are long over:
// a device that does not answer the close holds it up, until it goes.
func TestShutdownWaitsForStreams(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	bob := w.user("bob@a.test")
	c, br, _ := rawStream(t, a.srv.Listener.Addr().String(), streamHead(t, bob, ""))
	rawUntil(t, br, dearpost.StreamInboxSent)
	short, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := a.Shutdown(short); err == nil {
		t.Fatal("Shutdown did not wait for an open stream")
	}
	// The close frame says that the office restarts.
	var frame [4]byte
	if _, err := io.ReadFull(br, frame[:]); err != nil || frame[0] != 0x88 || websocket.StatusCode(binary.BigEndian.Uint16(frame[2:])) != websocket.StatusGoingAway {
		t.Fatalf("close frame % x, %v", frame, err)
	}
	c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := a.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

// While the office restarts, a new stream is refused before its handshake
// with 503 office-down and Retry-After, which clients wait by.
func TestStreamRefusedWhileDraining(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	bob := w.user("bob@a.test")
	a := w.offices["a.test"]
	a.Drain()
	_, resp, err := websocket.Dial(context.Background(), a.base+"/v0/stream", nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("%v, %+v", err, resp)
	}
	if _, err := bob.OpenStream(context.Background()); err == nil {
		t.Fatal("a signed stream was accepted while draining")
	}
}

// Streams that the office stops without a drain, or past its timeout, end
// with it.
func TestStreamsEndWithTheOffice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	bob := w.user("bob@a.test")
	_, br, _ := rawStream(t, a.srv.Listener.Addr().String(), streamHead(t, bob, ""))
	rawUntil(t, br, dearpost.StreamInboxSent)
	a.stop()
	if _, err := io.Copy(io.Discard, br); err != nil {
		t.Fatalf("the stream did not end: %v", err)
	}
	eventually(t, "no stream left", func() bool { return openStreams(a) == 0 })
}

// An open stream counts against the connections its network may hold until
// it is closed, though the handler that opened it returned at once: nobody
// can hold more streams than connections.
func TestOpenStreamsCountAsConnections(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: a.Handler()}
	go srv.Serve(LimitListener(ln, 2, nil))
	defer srv.Close()
	bob, carol := w.user("bob@a.test"), w.user("carol@a.test")
	addr := ln.Addr().String()
	var conns []net.Conn
	for _, c := range []*client.Client{bob, carol} {
		conn, br, status := rawStream(t, addr, streamHead(t, c, ""))
		if status != "101" {
			t.Fatalf("status %q", status)
		}
		rawUntil(t, br, dearpost.StreamInboxSent)
		conns = append(conns, conn)
	}
	time.Sleep(50 * time.Millisecond) // both handlers are long done
	if _, _, status := rawStream(t, addr, streamHead(t, bob, "")); status != "" {
		t.Fatalf("a third connection got %s", status)
	}
	conns[0].Close()
	eventually(t, "a closed stream makes room", func() bool {
		_, _, status := rawStream(t, addr, streamHead(t, bob, ""))
		return status == "101"
	})
}

// A stream that is to end, because a newer one of its device replaced it,
// its device was revoked or the office stops, ends after the item on its
// way. A device that reads slowly would hold it for all that waits
// otherwise. It does not say that the inbox was sent: it was not.
func TestEndingStreamSendsNoMore(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: a.Office.Handler()}
	go srv.Serve(l)
	defer srv.Close()
	alice := w.user("alice@a.test")
	for _, c := range []struct {
		name string
		end  func(c *client.Client)
		code websocket.StatusCode
	}{
		{"replaced", func(c *client.Client) {
			for range maxDeviceStreams {
				tcpStream(t, a, c)
			}
		}, websocket.StatusPolicyViolation},
		{"revoked", func(c *client.Client) {
			a.hub.dropDevices(c.Device.Address, [][]byte{c.Device.ID})
		}, websocket.StatusNormalClosure},
		{"stopping", func(*client.Client) { a.hub.closeAll() }, websocket.StatusGoingAway},
	} {
		address := c.name + "@a.test"
		bob := w.user(address)
		for range 3 {
			if err := alice.Post(ctx, fakeEnvelope(address, 20<<10)); err != nil {
				t.Fatal(err)
			}
		}
		ws := dialStream(t, bob, func() net.Conn {
			s, c := net.Pipe() // nothing passes until the test reads
			l.conns <- loopbackConn{s}
			return c
		})
		eventually(t, "the first item is on its way", func() bool { return a.pickMem.inUse() > 0 })
		c.end(bob)
		eventually(t, "the stream is to end", func() bool {
			a.hub.mu.Lock()
			defer a.hub.mu.Unlock()
			for x := range a.hub.conns[address] {
				if x.ended {
					return true
				}
			}
			return false
		})
		var got []string
		for {
			rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			_, data, err := ws.Read(rctx)
			cancel()
			if err != nil {
				if code := websocket.CloseStatus(err); code != c.code {
					t.Errorf("%s: closed with %d (%v), want %d", c.name, code, err, c.code)
				}
				break
			}
			var m dearpost.StreamMessage
			if err := dearpost.Unmarshal(data, &m); err != nil {
				t.Fatal(err)
			}
			got = append(got, m.T)
		}
		if !slices.Equal(got, []string{dearpost.StreamItem}) {
			t.Errorf("%s: the stream sent %q before it closed, want the item on its way", c.name, got)
		}
		eventually(t, "its memory is free", func() bool { return a.pickMem.inUse() == 0 })
	}
}

// A device opens only so many streams an hour: those replaced end one
// write later, so maxDeviceStreams alone does not bound the connections it
// holds. The budget is the device's own: others behind the same network
// have theirs, and nobody can spend it without the device's key.
func TestStreamsADeviceOpens(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	addr := a.srv.Listener.Addr().String()
	bob, carol := w.user("bob@a.test"), w.user("carol@a.test")
	open := func(c *client.Client) string {
		conn, _, status := rawStream(t, addr, streamHead(t, c, ""))
		conn.Close()
		return status
	}
	thief := client.New(a.base, &dearpost.Device{ID: bob.Device.ID, Key: carol.Device.Key})
	thief.Now = w.clk.Now
	for range 5 {
		if status := open(thief); status != "401" {
			t.Fatalf("a stream with another device's key: %s", status)
		}
	}
	for i := range streamsBurst {
		if status := open(bob); status != "101" {
			t.Fatalf("stream %d: %s", i+1, status)
		}
	}
	resp, _ := signedDo(t, w, a, bob, http.MethodGet, "/v0/stream", nil)
	wait, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if resp.StatusCode != http.StatusTooManyRequests || err != nil || wait <= 0 {
		t.Fatalf("a stream past the budget: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if got, want := a.metrics.limitLines(), []string{`dearpost_limit_refused_total{limit="stream-opens"} 1`}; !slices.Equal(got, want) {
		t.Errorf("metrics %q, want %q", got, want)
	}
	// Its letters still come over the inbox.
	if _, err := bob.Inbox(context.Background()); err != nil {
		t.Errorf("the inbox of the device: %v", err)
	}
	if status := open(carol); status != "101" {
		t.Errorf("another device of the network: %s", status)
	}
	w.clk.Advance(time.Duration(wait) * time.Second)
	if status := open(bob); status != "101" {
		t.Errorf("after Retry-After: %s", status)
	}

	// After a restart everybody comes back at once, bob too.
	w.restart("a.test", nil)
	devices := []*client.Client{bob, carol}
	for i := range 10 {
		devices = append(devices, w.user(fmt.Sprintf("person%d@a.test", i)))
	}
	heads := make([][]byte, len(devices))
	for i, c := range devices {
		heads[i] = streamHead(t, c, "")
	}
	answers := make(chan string, len(heads))
	for _, head := range heads {
		go func() {
			_, _, status := rawStream(t, addr, head)
			answers <- status
		}()
	}
	for range heads {
		if status := <-answers; status != "101" {
			t.Errorf("after the restart: %s", status)
		}
	}
}

// A phone that changes between Wi-Fi and mobile data every 20 seconds, all
// day, opens a stream each time. The apps wait longer than that after a
// stream that broke within a minute.
func TestFlakyLineStaysWithinTheStreamBudget(t *testing.T) {
	l := newLimiter(streamsPerHour, streamsBurst)
	start := time.Now()
	for at := time.Duration(0); at < 24*time.Hour; at += 20 * time.Second {
		if ok, _ := l.allow("phone", start.Add(at)); !ok {
			t.Fatalf("refused after %v", at)
		}
	}
}
