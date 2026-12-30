package office

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// signedFor signs a device request for body, which may then be sent in
// any way.
func signedFor(t *testing.T, url string, body, id []byte, key *dearpost.SigningKey, now time.Time) http.Header {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(id), key, now); err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for _, k := range []string{dearpost.HeaderDevice, dearpost.HeaderTime, dearpost.HeaderNonce, dearpost.HeaderSignature, dearpost.HeaderBodySHA256} {
		h.Set(k, req.Header.Get(k))
	}
	return h
}

// answerOn reads the answer on c and decodes its error body.
func answerOn(t *testing.T, c net.Conn) (status int, code string) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	defer resp.Body.Close()
	var e dearpost.ErrorResponse
	if data, _ := io.ReadAll(resp.Body); len(data) > 0 {
		dearpost.Unmarshal(data, &e)
	}
	return resp.StatusCode, e.Error
}

// slowFloors makes a body that keeps arriving, but below the floor, run
// out its deadline in a fraction of a second.
func slowFloors(t *testing.T) {
	oldIdle, oldDevice, oldOffice := readIdle, minDeviceRate, minOfficeRate
	readIdle, minDeviceRate, minOfficeRate = 300*time.Millisecond, 64<<20, 64<<20
	t.Cleanup(func() { readIdle, minDeviceRate, minOfficeRate = oldIdle, oldDevice, oldOffice })
}

// trickle writes data in pieces of 16 bytes every 20 ms, far below the
// floors, until the office answers or data runs out.
func trickle(c net.Conn, data []byte) {
	for len(data) > 0 {
		k := min(16, len(data))
		if _, err := c.Write(data[:k]); err != nil {
			return
		}
		data = data[k:]
		time.Sleep(20 * time.Millisecond)
	}
}

// A body that stalls, or keeps arriving below the floor, is answered 408
// slow-upload: on every way an envelope comes in, and on small bodies.
// Its memory and room in the cache are returned, and the same bytes sent
// again are taken, charged once.
func TestSlowBodyAnswered408(t *testing.T) {
	slowFloors(t)
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	alice := w.user("alice@a.test")
	w.user("bob@a.test")
	var stored int64 // cache bytes of the envelopes taken
	settled := func(what string) {
		t.Helper()
		eventually(t, what+": memory released", func() bool {
			return o.sendMem.inUse() == 0 && o.pickMem.inUse() == 0 && o.unauthMem.inUse() == 0
		})
		if st, err := o.store.Stats(ctx); err != nil || st.Used != stored {
			t.Fatalf("%s: %d bytes of the cache in use, %d stored (%v)", what, st.Used, stored, err)
		}
	}
	env := fakeEnvelope("bob@a.test", 2<<20)
	body := dearpost.MustMarshal(env)
	for _, c := range []struct {
		name string
		send func(net.Conn)
	}{
		{"stalled", func(c net.Conn) { c.Write(body[:1000]) }},
		{"below the floor", func(c net.Conn) { trickle(c, body) }},
	} {
		conn := rawPost(t, o, "/v0/envelopes", len(body), signedFor(t, alice.Base+"/v0/envelopes", body, alice.Device.ID, alice.Device.Key, w.clk.Now()))
		go c.send(conn)
		start := time.Now()
		status, code := answerOn(t, conn)
		conn.Close()
		if status != http.StatusRequestTimeout || code != dearpost.ErrCodeSlowUpload {
			t.Fatalf("envelope %s: %d %q", c.name, status, code)
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("envelope %s: the answer took %v", c.name, took)
		}
		settled("envelope " + c.name)
	}
	// The same bytes, sent again at speed, are taken and charged once.
	if err := alice.Post(ctx, env); err != nil {
		t.Fatalf("the same envelope sent again: %v", err)
	}
	st, _ := o.store.Stats(ctx)
	if st.Charged != store.ChargeOf(int64(len(body))) {
		t.Fatalf("charged %d for one envelope of %d bytes", st.Charged, len(body))
	}
	stored = st.Used

	// A small body that is read whole before it is checked.
	small := dearpost.MustMarshal(dearpost.BlockRequest{Address: "eve@b.test"})
	h := signedFor(t, alice.Base+"/v0/blocks", small, alice.Device.ID, alice.Device.Key, w.clk.Now())
	h.Del(dearpost.HeaderBodySHA256)
	conn := rawPost(t, o, "/v0/blocks", len(small), h)
	conn.Write(small[:3])
	if status, code := answerOn(t, conn); status != http.StatusRequestTimeout || code != dearpost.ErrCodeSlowUpload {
		t.Fatalf("small body stalled: %d %q", status, code)
	}
	conn.Close()
	settled("small body")

	// A delivery from another post office, stalled in its prefix and in
	// its envelope.
	b := w.offices["b.test"]
	delivery := append(dearpost.DeliveryPrefix("eve@b.test", nil, envSum(body)), body...)
	for _, cut := range []int{5, 100 << 10} {
		conn := rawPost(t, o, "/v0/federation/envelopes", len(delivery), fedHeadFor(t, "/v0/federation/envelopes", delivery, "b.test", b.key, w.clk.Now()))
		conn.Write(delivery[:cut])
		if status, code := answerOn(t, conn); status != http.StatusRequestTimeout || code != dearpost.ErrCodeSlowUpload {
			t.Fatalf("delivery stalled after %d bytes: %d %q", cut, status, code)
		}
		conn.Close()
		settled("delivery")
	}
}

func envSum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// fedHeadFor signs a request of a post office for body.
func fedHeadFor(t *testing.T, path string, body []byte, domain string, key *dearpost.SigningKey, now time.Time) http.Header {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	if err := dearpost.SignRequest(req, body, dearpost.HeaderOffice, domain, key, now); err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for _, k := range []string{dearpost.HeaderOffice, dearpost.HeaderTime, dearpost.HeaderNonce, dearpost.HeaderSignature, dearpost.HeaderBodySHA256} {
		h.Set(k, req.Header.Get(k))
	}
	return h
}

// A client that goes away in the middle of its body gets no answer: the
// connection is dropped, and no other answer goes out in place of one.
func TestCutShortBodyGetsNoAnswer(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	alice := w.user("alice@a.test")
	w.user("bob@a.test")
	body := dearpost.MustMarshal(fakeEnvelope("bob@a.test", 2<<20))
	small := dearpost.MustMarshal(dearpost.BlockRequest{Address: "eve@b.test"})
	smallHead := signedFor(t, alice.Base+"/v0/blocks", small, alice.Device.ID, alice.Device.Key, w.clk.Now())
	smallHead.Del(dearpost.HeaderBodySHA256)
	delivery := append(dearpost.DeliveryPrefix("eve@b.test", nil, envSum(body)), body...)
	b := w.offices["b.test"]
	for _, c := range []struct {
		name, path string
		body       []byte
		head       http.Header
		cut        int
	}{
		{"envelope", "/v0/envelopes", body, signedFor(t, alice.Base+"/v0/envelopes", body, alice.Device.ID, alice.Device.Key, w.clk.Now()), 100 << 10},
		{"small body", "/v0/blocks", small, smallHead, 3},
		{"delivery prefix", "/v0/federation/envelopes", delivery, fedHeadFor(t, "/v0/federation/envelopes", delivery, "b.test", b.key, w.clk.Now()), 5},
		{"delivery envelope", "/v0/federation/envelopes", delivery, fedHeadFor(t, "/v0/federation/envelopes", delivery, "b.test", b.key, w.clk.Now()), 100 << 10},
	} {
		conn := rawPost(t, o, c.path, len(c.body), c.head)
		conn.Write(c.body[:c.cut])
		conn.(*net.TCPConn).CloseWrite() // gone, as far as the office can tell
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		got, err := io.ReadAll(conn)
		conn.Close()
		if len(got) > 0 || err != nil {
			t.Fatalf("%s: answered %q (%v)", c.name, got, err)
		}
		eventually(t, c.name+": memory released", func() bool {
			return o.sendMem.inUse() == 0 && o.pickMem.inUse() == 0 && o.unauthMem.inUse() == 0
		})
		if st, err := o.store.Stats(ctx); err != nil || st.Used != 0 || st.Items != 0 {
			t.Fatalf("%s: %+v (%v)", c.name, st, err)
		}
	}
}

// A body that arrives whole but is not what it should be stays 400
// bad-request: the client must not send it again as it is.
func TestMalformedBodyStays400(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	o := w.offices["a.test"]
	alice := w.user("alice@a.test")
	junk := bytes.Repeat([]byte{0xff}, 2<<20)
	b := w.offices["b.test"]
	for _, c := range []struct {
		name, path string
		head       http.Header
	}{
		{"envelope", "/v0/envelopes", signedFor(t, alice.Base+"/v0/envelopes", junk, alice.Device.ID, alice.Device.Key, w.clk.Now())},
		{"delivery", "/v0/federation/envelopes", fedHeadFor(t, "/v0/federation/envelopes", junk, "b.test", b.key, w.clk.Now())},
	} {
		conn := rawPost(t, o, c.path, len(junk), c.head)
		go conn.Write(junk)
		status, code := answerOn(t, conn)
		conn.Close()
		if status != http.StatusBadRequest || code != dearpost.ErrCodeBadRequest {
			t.Fatalf("%s: %d %q", c.name, status, code)
		}
	}
}

// slowPart delays the body of the first part of an upload past the floor.
type slowPart struct {
	slowed atomic.Bool
	hold   time.Duration
}

func (s *slowPart) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPut && s.slowed.CompareAndSwap(false, true) {
		r = r.Clone(r.Context())
		r.Body = io.NopCloser(io.MultiReader(io.LimitReader(r.Body, 1000), &pause{d: s.hold}, r.Body))
	}
	return http.DefaultTransport.RoundTrip(r)
}

type pause struct {
	d    time.Duration
	done bool
}

func (p *pause) Read([]byte) (int, error) {
	if !p.done {
		p.done = true
		time.Sleep(p.d)
	}
	return 0, io.EOF
}

// A resumable upload whose part comes too slowly is answered 408; the
// client asks where the upload stands and goes on, and the envelope
// arrives once.
func TestUploadGoesOnAfterSlowPart(t *testing.T) {
	slowFloors(t)
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")
	sp := &slowPart{hold: time.Second}
	alice.HTTP = &http.Client{Transport: sp}
	env := fakeEnvelope("bob@a.test", 3<<20)
	u, err := alice.StartUpload(ctx, env, client.UploadOptions{Chunk: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Run(ctx); err != nil {
		var api *client.APIError
		errors.As(err, &api)
		t.Fatalf("upload after a slow part: %v (%+v)", err, api)
	}
	if !sp.slowed.Load() {
		t.Fatal("no part was slowed")
	}
	items, err := bob.Inbox(ctx)
	if err != nil || len(items) != 1 || !bytes.Equal(items[0].ID(), env.EnvelopeID) {
		t.Fatalf("inbox %d items (%v)", len(items), err)
	}
	if st, _ := o.store.Stats(ctx); st.Charged != store.ChargeOf(int64(len(dearpost.MustMarshal(env)))) {
		t.Fatalf("charged %d", st.Charged)
	}
}
