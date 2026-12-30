package office

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// rawPost opens a connection and sends the head of a POST with the given
// headers and declared body size, and no body.
func rawPost(t *testing.T, o *testOffice, path string, size int, h http.Header) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(o.base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/cbor\r\nContent-Length: %d\r\n", path, size)
	for k, vs := range h {
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(c, b.String()); err != nil {
		t.Fatal(err)
	}
	return c
}

// signedHead returns the headers of a request to url signed for a body
// of size bytes by key in the name of device id. Without the body hash
// header (hashed false) the office cannot check them before the body.
func signedHead(t *testing.T, url string, size int, id []byte, key *dearpost.SigningKey, now time.Time, hashed bool) http.Header {
	t.Helper()
	body := make([]byte, size)
	req := httptest.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(id), key, now); err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for _, k := range []string{dearpost.HeaderDevice, dearpost.HeaderTime, dearpost.HeaderNonce, dearpost.HeaderSignature, dearpost.HeaderBodySHA256} {
		h.Set(k, req.Header.Get(k))
	}
	if !hashed {
		h.Del(dearpost.HeaderBodySHA256)
	}
	return h
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Clients that announce a large body and never send it hold no memory for
// it: unsigned ones are refused before the body, signed ones without the
// body hash may announce at most 1 MiB and wait in the unauthenticated
// pool within the cap of their network, which grows only as bytes arrive.
func TestIdleUploadsHoldNoMemory(t *testing.T) {
	old := memWait
	memWait = 300 * time.Millisecond
	defer func() { memWait = old }()
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@a.test")
	o := w.offices["a.test"]

	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	answer := func(c net.Conn) int {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, n := range []int{32 << 20, 1 << 20, 1} {
		c := rawPost(t, o, "/v0/envelopes", n, nil)
		conns = append(conns, c)
		if got := answer(c); got != http.StatusUnauthorized {
			t.Fatalf("unsigned %d bytes: %d", n, got)
		}
	}
	// Alice's device id is public (her address record); a signature that
	// is not hers passes every check that needs no body.
	forger, _ := dearpost.NewSigningKey()
	c := rawPost(t, o, "/v0/envelopes", 32<<20, signedHead(t, alice.Base+"/v0/envelopes", 32<<20, alice.Device.ID, forger, w.clk.Now(), false))
	conns = append(conns, c)
	if got := answer(c); got != http.StatusBadRequest {
		t.Fatalf("unhashed 32 MiB: %d", got)
	}
	for range 40 {
		conns = append(conns, rawPost(t, o, "/v0/envelopes", 1<<20, signedHead(t, alice.Base+"/v0/envelopes", 1<<20, alice.Device.ID, forger, w.clk.Now(), false)))
	}
	time.Sleep(300 * time.Millisecond)
	if used := o.sendMem.inUse(); used != 0 {
		t.Fatalf("idle uploads hold %d bytes of the main budget", used)
	}
	narrow, _ := o.networkCaps()
	if used := o.unauthMem.inUse(); used > narrow {
		t.Fatalf("one network holds %d bytes of the unauthenticated pool, over its cap %d", used, narrow)
	}
	if used := o.unauthMem.inUse(); used > 40*(4<<10) {
		t.Fatalf("idle requests hold %d bytes for bytes they did not send", used)
	}
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 5000)); err != nil {
		t.Fatalf("a signed post while idle uploads wait: %v", err)
	}
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 20<<20)); err != nil {
		t.Fatalf("a signed 20 MiB post while idle uploads wait: %v", err)
	}
}

// A body that stops arriving is cut off with 408 slow-upload, at once,
// and its memory and room in the cache returned.
func TestStalledBodyCutOff(t *testing.T) {
	oldIdle, oldRate := readIdle, minDeviceRate
	readIdle, minDeviceRate = 300*time.Millisecond, 64<<20
	defer func() { readIdle, minDeviceRate = oldIdle, oldRate }()
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	for _, hashed := range []bool{true, false} {
		c := rawPost(t, o, "/v0/envelopes", 1<<20, signedHead(t, alice.Base+"/v0/envelopes", 1<<20, alice.Device.ID, alice.Device.Key, w.clk.Now(), hashed))
		io.WriteString(c, "a few bytes, then nothing")
		start := time.Now()
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		c.Close()
		if resp.StatusCode != http.StatusRequestTimeout || time.Since(start) > time.Second {
			t.Fatalf("hashed %v: %d after %v", hashed, resp.StatusCode, time.Since(start))
		}
		eventually(t, "memory released", func() bool { return o.sendMem.inUse() == 0 && o.pickMem.inUse() == 0 && o.unauthMem.inUse() == 0 })
		st, err := o.store.Stats(context.Background())
		if err != nil || st.Used != 0 {
			t.Fatalf("hashed %v: %d bytes of the cache still reserved (%v)", hashed, st.Used, err)
		}
	}
}

// One sender's uploads in flight are capped, so a device that opens many
// slow uploads leaves memory and room for everyone else.
func TestSenderCapOnUploads(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	o := w.offices["a.test"]
	size := 4 << 20
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for range uploadsPerSender {
		conns = append(conns, rawPost(t, o, "/v0/envelopes", size, signedHead(t, alice.Base+"/v0/envelopes", size, alice.Device.ID, alice.Device.Key, w.clk.Now(), true)))
	}
	eventually(t, "uploads admitted", func() bool { return o.upCount.get("s:alice@a.test") == uploadsPerSender })
	if used := o.sendMem.inUse(); used > uploadsPerSender*uploadMem {
		t.Fatalf("idle uploads hold %d bytes", used)
	}
	var e *client.APIError
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 1000)); !errors.As(err, &e) || e.Status != http.StatusTooManyRequests {
		t.Fatalf("a fifth upload of one sender: %v", err)
	}
	// Everyone here shares one network, whose uploads in flight may
	// reserve one envelope of the largest size.
	if err := bob.Post(ctx, fakeEnvelope("alice@a.test", 16<<20)); err != nil {
		t.Fatalf("another sender: %v", err)
	}
}

// Requests without DearPost-Body-SHA256 still work up to 1 MiB, through
// the unauthenticated pool; larger ones must carry the hash.
func TestRequestsWithoutBodyHash(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	o := w.offices["a.test"]
	post := func(body, signed []byte, hashed bool) int {
		req, _ := http.NewRequest(http.MethodPost, o.base+"/v0/envelopes", bytes.NewReader(body))
		if err := dearpost.SignRequest(req, signed, dearpost.HeaderDevice, dearpost.B64(alice.Device.ID), alice.Device.Key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		if !hashed {
			req.Header.Del(dearpost.HeaderBodySHA256)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	body := dearpost.MustMarshal(fakeEnvelope("bob@a.test", 512<<10))
	if got := post(body, body, false); got != http.StatusAccepted {
		t.Fatalf("status %d", got)
	}
	if got := drainInbox(t, bob); len(got) != 1 {
		t.Fatalf("bob got %d items", len(got))
	}
	large := dearpost.MustMarshal(fakeEnvelope("bob@a.test", 3<<20))
	if got := post(large, large, false); got != http.StatusBadRequest {
		t.Fatalf("3 MiB without the hash: %d", got)
	}
	// A swapped body fails the signature on either path.
	for _, c := range []struct {
		hashed bool
		size   int
	}{{true, 3 << 20}, {false, 512 << 10}} {
		signed := dearpost.MustMarshal(fakeEnvelope("bob@a.test", c.size))
		other := dearpost.MustMarshal(fakeEnvelope("bob@a.test", c.size))
		if got := post(other, signed, c.hashed); got != http.StatusUnauthorized {
			t.Fatalf("hashed %v: swapped body got %d", c.hashed, got)
		}
	}
	if got := drainInbox(t, bob); len(got) != 0 {
		t.Fatalf("bob got %d items from refused posts", len(got))
	}
	// A handler gives its memory back just after it has answered.
	for end := time.Now().Add(5 * time.Second); o.sendMem.inUse()+o.pickMem.inUse()+o.unauthMem.inUse() != 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if o.sendMem.inUse() != 0 || o.pickMem.inUse() != 0 || o.unauthMem.inUse() != 0 {
		t.Fatalf("memory held after the requests: %d, %d, %d", o.sendMem.inUse(), o.pickMem.inUse(), o.unauthMem.inUse())
	}
}

// A large body must declare its size.
func TestLargeBodyNeedsLength(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	body := dearpost.MustMarshal(fakeEnvelope("alice@a.test", 2<<20))
	req, _ := http.NewRequest(http.MethodPost, o.base+"/v0/envelopes", io.MultiReader(bytes.NewReader(body)))
	dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(alice.Device.ID), alice.Device.Key, w.clk.Now())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusLengthRequired {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

// An envelope over the size limit, from a device or from another post
// office, gets 413 too-large rather than a retry.
func TestEnvelopeOverLimit(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("carol@b.test")
	env := fakeEnvelope("carol@b.test", 0)
	env.Ciphertext = make([]byte, dearpost.MaxEnvelopeSize-env.EncodedSize()-3)
	if env.EncodedSize() != dearpost.MaxEnvelopeSize+1 {
		t.Fatalf("test envelope is %d bytes", env.EncodedSize())
	}
	var e *client.APIError
	if err := alice.Post(ctx, env); !errors.As(err, &e) || e.Status != http.StatusRequestEntityTooLarge || e.Code != dearpost.ErrCodeTooLarge {
		t.Fatalf("from a device: %v", err)
	}
	envSum := sha256.Sum256(dearpost.MustMarshal(env))
	payload := dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: "alice@a.test", SHA256: envSum[:]})
	sum := sha256.Sum256(payload)
	ans, err := w.offices["a.test"].fed.call(ctx, "b.test", outbound{
		method: http.MethodPost, path: "/v0/federation/envelopes", signer: "a.test",
		body: bytes.NewReader(payload), size: int64(len(payload)), sum: sum[:], limit: maxErrorAnswer,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ans.release()
	var er dearpost.ErrorResponse
	dearpost.Unmarshal(ans.data, &er)
	if ans.status != http.StatusRequestEntityTooLarge || er.Error != dearpost.ErrCodeTooLarge {
		t.Fatalf("from another post office: %d %q", ans.status, er.Error)
	}
}

// Store errors that retrying cannot cure, or that only the operator can,
// get answers that say so.
func TestDeliveryErrorAnswers(t *testing.T) {
	o := &Office{}
	for _, c := range []struct {
		err    error
		status int
		code   string
		retry  bool
	}{
		{store.ErrTooLarge, http.StatusRequestEntityTooLarge, dearpost.ErrCodeTooLarge, false},
		{fmt.Errorf("%w: sync failed", store.ErrAreaBroken), http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, true},
	} {
		rec := httptest.NewRecorder()
		o.writeDeliveryResult(rec, c.err)
		var er dearpost.ErrorResponse
		dearpost.Unmarshal(rec.Body.Bytes(), &er)
		if rec.Code != c.status || er.Error != c.code || (rec.Header().Get("Retry-After") != "") != c.retry {
			t.Fatalf("%v: %d %q Retry-After %q", c.err, rec.Code, er.Error, rec.Header().Get("Retry-After"))
		}
	}
}

// A device holds at most two streams; a third replaces the one quiet
// longest, closed with the reason "replaced".
func TestStreamsPerDevice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	var streams []*client.Stream
	for range 3 {
		s, err := alice.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		streams = append(streams, s)
	}
	var err error
	for err == nil {
		_, err = streams[0].Next(ctx)
	}
	var ce websocket.CloseError
	if !errors.As(err, &ce) || ce.Code != websocket.StatusPolicyViolation || ce.Reason != closeReplaced {
		t.Fatalf("the oldest stream ended with %v", err)
	}
	if n := o.metrics.streamsReplaced.Load(); n != 1 {
		t.Fatalf("%d streams replaced", n)
	}
	o.hub.mu.Lock()
	open := 0
	for c := range o.hub.conns["alice@a.test"] {
		if !c.ended {
			open++
		}
	}
	o.hub.mu.Unlock()
	if open != maxDeviceStreams {
		t.Fatalf("%d streams open", open)
	}
}

// Behind a trusted proxy, clients are told apart by X-Forwarded-For, and
// counted per network.
func TestNetworkOfClient(t *testing.T) {
	o := &Office{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	for _, c := range []struct {
		remote, xff, want string
	}{
		{"192.0.2.7:1234", "", "192.0.2.0/24"},
		{"192.0.2.7:1234", "198.51.100.9", "192.0.2.0/24"}, // not a trusted proxy: the header is ignored
		{"10.1.2.3:443", "198.51.100.9, 10.0.0.5", "198.51.100.0/24"},
		{"10.1.2.3:443", "2001:db8:1:2::7", "2001:db8:1::/48"},
		{"10.1.2.3:443", "", "10.1.2.0/24"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/v0/envelopes", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if _, got := networkKeys(o.clientAddr(r), false); got != c.want {
			t.Errorf("%s via %q: %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}
