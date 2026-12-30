package office

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/coder/websocket"
)

// pipeListener hands out the server ends of in-memory connections, which
// hold no bytes in flight: a writer waits for its reader, as on a link
// whose buffers are full.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "pipe"} }

// loopbackConn is a pipe end that says it comes from loopback.
type loopbackConn struct{ net.Conn }

func (loopbackConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

// pacedConn reads at most step bytes every tick: a slow link.
type pacedConn struct {
	net.Conn
	step int
	tick time.Duration
}

func (c *pacedConn) Read(p []byte) (int, error) {
	time.Sleep(c.tick)
	return c.Conn.Read(p[:min(len(p), c.step)])
}

// recordConn keeps a copy of all it reads.
type recordConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *recordConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.buf.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (c *recordConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.buf.Bytes())
}

// wsFrame is the head of one WebSocket frame.
type wsFrame struct {
	fin    bool
	opcode byte
	size   int
}

// serverFrames parses what a server sent after its handshake: unmasked
// frames, the last of which may be cut short.
func serverFrames(raw []byte) []wsFrame {
	i := bytes.Index(raw, []byte("\r\n\r\n"))
	if i < 0 {
		return nil
	}
	raw = raw[i+4:]
	var out []wsFrame
	for len(raw) >= 2 {
		f := wsFrame{fin: raw[0]&0x80 != 0, opcode: raw[0] & 0x0f}
		size, head := int(raw[1]&0x7f), 2
		switch size {
		case 126:
			if len(raw) < 4 {
				return out
			}
			size, head = int(binary.BigEndian.Uint16(raw[2:])), 4
		case 127:
			if len(raw) < 10 {
				return out
			}
			size, head = int(binary.BigEndian.Uint64(raw[2:])), 10
		}
		f.size = size
		out = append(out, f)
		if len(raw) < head+size {
			return out
		}
		raw = raw[head+size:]
	}
	return out
}

// dialStream opens c's stream over the connection dial makes, offering
// the subprotocols given.
func dialStream(t *testing.T, c *client.Client, dial func() net.Conn, subprotocols ...string) *websocket.Conn {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, c.Base+"/v0/stream", nil)
	if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		t.Fatal(err)
	}
	ws, _, err := websocket.Dial(context.Background(), c.Base+"/v0/stream", &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return dial(), nil },
		}},
		HTTPHeader:   req.Header,
		Subprotocols: subprotocols,
	})
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(dearpost.MaxInlineItem + 64<<10)
	t.Cleanup(func() { ws.CloseNow() })
	return ws
}

// readStreamItem reads the stream up to its next item.
func readStreamItem(ws *websocket.Conn) (*dearpost.InboxItem, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return nil, err
		}
		var m dearpost.StreamMessage
		if err := dearpost.Unmarshal(data, &m); err != nil {
			return nil, err
		}
		if m.T == dearpost.StreamItem {
			return m.Item, nil
		}
	}
}

func nextStreamItem(t *testing.T, ws *websocket.Conn) *dearpost.InboxItem {
	t.Helper()
	item, err := readStreamItem(ws)
	if err != nil {
		t.Fatal(err)
	}
	return item
}

// A device that does not offer dearpost.StreamFragments (as deployed
// clients that drop continuation frames) gets every stream message in one
// frame; a device that offers it gets messages over 2 KiB in fragments.
// Both read the same item.
func TestStreamFragmentsOnlyWhenAsked(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")
	env := fakeEnvelope("bob@a.test", 60<<10)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	want := dearpost.MustMarshal(env)
	read := func(subprotocols ...string) []wsFrame {
		var rec *recordConn
		ws := dialStream(t, bob, func() net.Conn {
			c, err := net.Dial("tcp", w.offices["a.test"].srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			rec = &recordConn{Conn: c}
			return rec
		}, subprotocols...)
		item := nextStreamItem(t, ws)
		if item.Envelope == nil || !bytes.Equal(dearpost.MustMarshal(*item.Envelope), want) {
			t.Fatalf("offering %q: the item did not arrive whole", subprotocols)
		}
		asked := slices.Contains(subprotocols, dearpost.StreamFragments)
		if got := ws.Subprotocol(); (asked && got != dearpost.StreamFragments) || (!asked && got != "") {
			t.Fatalf("offering %q, the office took %q", subprotocols, got)
		}
		ws.Close(websocket.StatusNormalClosure, "")
		return serverFrames(rec.bytes())
	}
	// Only the exact name counts: another spelling is a protocol the
	// office does not speak.
	for _, offer := range [][]string{nil, {"DEARPOST.1"}, {"Dearpost.1", "dearpost.2"}} {
		for _, f := range read(offer...) {
			if f.opcode == 0 || !f.fin {
				t.Fatalf("a device that offered %q got a fragment: %+v", offer, f)
			}
		}
	}
	for _, offer := range [][]string{{dearpost.StreamFragments}, {"DEARPOST.1", dearpost.StreamFragments}} {
		var conts, largest int
		for _, f := range read(offer...) {
			if f.opcode == 0 {
				conts++
			}
			if f.opcode <= 2 {
				largest = max(largest, f.size)
			}
		}
		if conts < len(want)/streamFragment-1 || largest > streamFragment {
			t.Fatalf("a device that offered %q got %d continuation frames, the largest %d bytes", offer, conts, largest)
		}
	}
}

// On a slow link a large item takes seconds to go out. To a device that
// takes fragments, the pong to its ping goes out between them. To one that
// does not, the pong waits behind the whole message and is dropped after
// 5 seconds, but the stream stays open: the device, which sees the item
// arrive, keeps it, and gets the next letter on it.
func TestStreamSlowLinkLargeItem(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: a.Office.Handler()}
	go srv.Serve(l)
	defer srv.Close()
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")

	run := func(name string, step int, tick, pingWait time.Duration, subprotocols ...string) (pong error) {
		env := fakeEnvelope("bob@a.test", 60<<10)
		if err := alice.Post(ctx, env); err != nil {
			t.Fatal(err)
		}
		ws := dialStream(t, bob, func() net.Conn {
			s, c := net.Pipe()
			l.conns <- loopbackConn{s}
			return &pacedConn{Conn: c, step: step, tick: tick}
		}, subprotocols...)
		pongs := make(chan error, 1)
		go func() {
			time.Sleep(300 * time.Millisecond) // the item is on its way
			pctx, cancel := context.WithTimeout(ctx, pingWait)
			defer cancel()
			pongs <- ws.Ping(pctx)
		}()
		item := nextStreamItem(t, ws)
		if item.Envelope == nil || !bytes.Equal(dearpost.MustMarshal(*item.Envelope), dearpost.MustMarshal(env)) {
			t.Fatalf("%s: the item did not arrive whole", name)
		}
		if err := bob.Ack(ctx, *item); err != nil {
			t.Fatal(err)
		}
		// The stream is still open and carries the next letter.
		next := fakeEnvelope("bob@a.test", 100)
		if err := alice.Post(ctx, next); err != nil {
			t.Fatal(err)
		}
		readNext := make(chan *dearpost.InboxItem, 1)
		readErr := make(chan error, 1)
		go func() {
			item, err := readStreamItem(ws)
			if err != nil {
				readErr <- err
				return
			}
			readNext <- item
		}()
		pong = <-pongs
		select {
		case err := <-readErr:
			t.Fatalf("%s: the stream ended: %v", name, err)
		case got := <-readNext:
			if !bytes.Equal(got.ID(), next.EnvelopeID) {
				t.Fatalf("%s: the stream carried %x, not the next letter", name, got.ID())
			}
			if err := bob.Ack(ctx, *got); err != nil {
				t.Fatal(err)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("%s: the stream did not carry the next letter", name)
		}
		return pong
	}
	// About 30 KiB/s: 60 KiB in 2 seconds, a fragment in 70 ms.
	if err := run("in fragments", 512, 15*time.Millisecond, 1500*time.Millisecond, dearpost.StreamFragments); err != nil {
		t.Fatalf("in fragments, the pong did not pass the item: %v", err)
	}
	// About 9 KiB/s: 60 KiB in 7 seconds, longer than a pong may wait.
	if err := run("whole", 512, 55*time.Millisecond, 9*time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("written whole, the pong passed the item: %v", err)
	}
}

// nextRecord reads the stream up to its next record message and returns
// the version it tells.
func nextRecord(t *testing.T, ws *websocket.Conn) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("no record message: %v", err)
		}
		var m dearpost.StreamMessage
		if err := dearpost.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		if m.T == dearpost.StreamInboxSent {
			t.Fatal("inbox-sent came before the record")
		}
		if m.T == dearpost.StreamRecord {
			return m.Version
		}
	}
}

// tcpStream opens c's stream over a connection of its own.
func tcpStream(t *testing.T, o *testOffice, c *client.Client) *websocket.Conn {
	t.Helper()
	return dialStream(t, c, func() net.Conn {
		conn, err := net.Dial("tcp", o.srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return conn
	})
}

// A new device that waits for confirmation holds its stream open; when
// the phone confirms it, the post office tells it at once with a record
// message carrying the new version (PROTOCOL.md 9.6), so the device stops
// showing that it waits without looking up its record on a timer. A device
// whose stream was down then hears the version when it opens the next one:
// a confirmation leaves no item.
func TestStreamTellsTheRecordChanged(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	bob := w.user("bob@a.test")
	o := w.offices["a.test"]
	if v := nextRecord(t, tcpStream(t, o, bob)); v != 1 {
		t.Fatalf("the first record is version %d", v)
	}
	mac, _ := dearpost.NewDevice("bob@a.test", bob.Device.Identity, w.clk.Now().Add(24*time.Hour))
	mc := client.New(o.base, mac)
	mc.Now = w.clk.Now
	devices := []dearpost.DeviceCertificate{bob.Device.Cert, mac.Cert}
	waiting, _ := dearpost.NewRecord(bob.Device.Identity, "bob@a.test", 2, devices, nil)
	if err := mc.UpdateRecord(ctx, waiting); err != nil {
		t.Fatal(err)
	}
	ws := tcpStream(t, o, mc)
	if v := nextRecord(t, ws); v != 2 {
		t.Fatalf("the device that waits heard of version %d, want 2", v)
	}
	if _, _, err := ws.Read(ctx); err != nil { // inbox-sent
		t.Fatal(err)
	}
	// The phone confirms the Mac with one tap.
	devices[1].ActiveFrom = uint64(w.clk.Now().Unix())
	if err := devices[1].Sign(bob.Device.Identity); err != nil {
		t.Fatal(err)
	}
	confirmed, _ := dearpost.NewRecord(bob.Device.Identity, "bob@a.test", 3, devices, nil)
	if err := bob.UpdateRecord(ctx, confirmed); err != nil {
		t.Fatal(err)
	}
	if v := nextRecord(t, ws); v != 3 {
		t.Fatalf("record message for version %d, want 3", v)
	}
	if v := nextRecord(t, tcpStream(t, o, mc)); v != 3 {
		t.Fatalf("the next stream told version %d, want 3", v)
	}
}

// The record changes while a stream is opening: here while its first item
// is still on its way over a slow link. The device hears of the change
// before inbox-sent, or right after it, and never only of the old version.
func TestStreamTellsARecordThatChangesMeanwhile(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	srv := &http.Server{Handler: a.Office.Handler()}
	go srv.Serve(l)
	defer srv.Close()
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 60<<10)); err != nil {
		t.Fatal(err)
	}
	ws := dialStream(t, bob, func() net.Conn {
		s, c := net.Pipe() // nothing passes until the test reads
		l.conns <- loopbackConn{s}
		return c
	})
	eventually(t, "the stream is known", func() bool { return a.hub.connected("bob@a.test") })
	added, _ := dearpost.NewDevice("bob@a.test", bob.Device.Identity, w.clk.Now().Add(24*time.Hour))
	rec, _ := dearpost.NewRecord(bob.Device.Identity, "bob@a.test", 2, []dearpost.DeviceCertificate{bob.Device.Cert, added.Cert}, nil)
	if err := bob.UpdateRecord(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if v := nextRecord(t, ws); v != 2 {
		t.Fatalf("the stream told version %d after the record changed to 2", v)
	}
}
