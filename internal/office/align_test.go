package office

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A sender who could choose how long the office works after the step's
// anchor could end that work just before the edge of a step: then any
// write of the recipient's device in the meantime would move the answer a
// whole step. So the step is anchored at the end of the last phase the
// sender can influence, and only work whose length it cannot choose
// follows (section 8.2). Each test here pads one such phase to just below
// a step, the way a sender would, and checks that the answer comes at the
// same time whether bob's device is online or not, and whether bob blocks
// mallory or not:
//
//   - the answer of the recipient's post office to a forwarded envelope,
//     which the sender may run (b.test here);
//   - a copy of an envelope in flight, which waits for the first copy;
//   - the descriptor of the sender's own post office, fetched to check
//     its signature;
//   - the size of an envelope, which reading it back and checking it would
//     take time in proportion to, on a slow machine.

// alignMargin is how far before the edge of a step the padded phase ends,
// and alignLead how far before that the letter to bob does.
const (
	alignMargin = 25 * time.Millisecond
	alignLead   = 6 * time.Millisecond
)

// fedWorld adds b.test, whose answers to a.test's deliveries and whose
// descriptor wait for the times the test sets, and xavier@b.test. Mallory
// runs b.test, so it takes as many letters from her as she likes: each
// gives its place among the first letters of a day back (section 13.2).
func (p *stepProbe) fedWorld() {
	p.b = p.w.offices["b.test"]
	inner := *p.b.handler.Load()
	var h http.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v0/federation/envelopes":
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			sleepUntil(p.fwdRelease.Load())
			defer p.b.ab.domains.give("a.test", 1)
		case r.Method == http.MethodGet && r.URL.Path == "/.well-known/dearpost":
			sleepUntil(p.descRelease.Load())
		}
		inner.ServeHTTP(rw, r)
	})
	p.b.handler.Store(&h)
	p.w.user("xavier@b.test")
}

func sleepUntil(ns int64) {
	if ns != 0 {
		time.Sleep(time.Until(time.Unix(0, ns)))
	}
}

// letterAt posts a letter from mallory to bob so that its body ends at at,
// and returns where its result goes.
func (p *stepProbe) letterAt(at time.Time) <-chan error {
	done := make(chan error, 1)
	go func() {
		time.Sleep(time.Until(at))
		done <- p.mallory.Post(context.Background(), fakeEnvelope("bob@a.test", 2000))
	}()
	return done
}

// inFlight reports whether an envelope is on its way into a.test.
func (p *stepProbe) inFlight(envelope []byte) bool {
	sum := sha256.Sum256(envelope)
	p.a.twins.mu.Lock()
	defer p.a.twins.mu.Unlock()
	for k := range p.a.twins.inFly {
		if strings.HasSuffix(k, string(sum[:])) {
			return true
		}
	}
	return false
}

// claimFromB claims bob's prekeys for xavier, as b.test does for its
// people (section 10.3).
func (p *stepProbe) claimFromB(t *testing.T) {
	t.Helper()
	ans, err := p.b.fed.call(context.Background(), "a.test", outbound{
		method: http.MethodPost, path: "/v0/federation/address/bob@a.test/prekeys", signer: "b.test",
		small: dearpost.MustMarshal(dearpost.ClaimRequest{From: "xavier@b.test"}), limit: maxLookupAnswer,
	})
	if err != nil {
		t.Error(err)
		return
	}
	defer ans.release()
	if ans.status != http.StatusOK {
		var e dearpost.ErrorResponse
		dearpost.Unmarshal(ans.data, &e)
		t.Errorf("claim of b.test answered %d %s", ans.status, e.Error)
	}
}

// The answer of the recipient's post office to a forwarded envelope comes
// when that post office chooses, and mallory may run it: here b.test
// answers a step less alignMargin after the end of her body, and her
// letter to bob ends just before. The step counts from that answer.
func TestForwardAnswerHidesRecipient(t *testing.T) {
	for _, hold := range probeHolds {
		t.Run(hold.String(), func(t *testing.T) {
			p := newStepProbeWith(t, hold, probeOpts{fed: true})
			p.probeConditions("forward answer", 20, func() []time.Duration {
				body := dearpost.MustMarshal(fakeEnvelope("xavier@b.test", 2000))
				head := signedFor(t, p.mallory.Base+"/v0/envelopes", body, p.mallory.Device.ID, p.mallory.Device.Key, p.w.clk.Now())
				c := rawPost(t, p.a, "/v0/envelopes", len(body), head)
				defer c.Close()
				p.pause(5 * time.Millisecond) // the headers are in
				sent := time.Now()
				d := probeStep - alignMargin
				p.fwdRelease.Store(sent.Add(d).UnixNano())
				letter := p.letterAt(sent.Add(d - alignLead))
				c.Write(body)
				status, code := answerOn(t, c)
				took := time.Since(sent)
				if status != http.StatusAccepted {
					t.Fatalf("envelope to xavier answered %d %s", status, code)
				}
				p.settle(letter)
				return []time.Duration{took}
			})
		})
	}
}

// Two copies of one envelope in flight: the second waits for the first,
// whose body mallory ends when she likes, and is then answered as its
// retry without its body. It is answered with the first copy.
func TestTwinCopyHidesRecipient(t *testing.T) {
	for _, hold := range probeHolds {
		t.Run(hold.String(), func(t *testing.T) {
			p := newStepProbe(t, hold)
			i := 0
			p.probeConditions("copy in flight", 20, func() []time.Duration {
				i++
				body := dearpost.MustMarshal(fakeEnvelope("mallory@a.test", 2000))
				head := signedFor(t, p.mallory.Base+"/v0/envelopes", body, p.mallory.Device.ID, p.mallory.Device.Key, p.w.clk.Now())
				first := rawPost(t, p.a, "/v0/envelopes", len(body), head)
				defer first.Close()
				eventually(t, "the first copy in flight", func() bool { return p.inFlight(body) })
				head2 := signedFor(t, p.mallory.Base+"/v0/envelopes", body, p.mallory.Device.ID, p.mallory.Device.Key, p.w.clk.Now())
				second := rawPost(t, p.a, "/v0/envelopes", len(body), head2) // its body never comes
				defer second.Close()
				h2 := time.Now()
				// The first copy's body ends 30 to 11 ms before a step
				// from the second copy's headers.
				end := h2.Add(probeStep - time.Duration(30-i%20)*time.Millisecond)
				letter := p.letterAt(end.Add(-alignLead))
				time.Sleep(time.Until(end))
				sent := time.Now()
				first.Write(body)
				status, code := answerOn(t, second)
				took2 := time.Since(sent)
				if status != http.StatusAccepted {
					t.Fatalf("second copy answered %d %s", status, code)
				}
				status, code = answerOn(t, first)
				took1 := time.Since(sent)
				if status != http.StatusAccepted {
					t.Fatalf("first copy answered %d %s", status, code)
				}
				p.settle(letter)
				return []time.Duration{took1, took2}
			})
		})
	}
}

// Another post office's signature is checked against its descriptor,
// which the office fetches from it the first time and after the key
// changes; mallory's own post office (b.test) serves it a step less
// alignMargin after its request arrived, here a claim of bob's prekeys,
// which takes the writer. The step counts from the check.
func TestDescriptorFetchHidesRecipient(t *testing.T) {
	for _, hold := range probeHolds {
		t.Run(hold.String(), func(t *testing.T) {
			p := newStepProbeWith(t, hold, probeOpts{fed: true})
			p.probeConditions("descriptor fetch", 20, func() []time.Duration {
				p.a.resolver.Forget("b.test") // a domain new to a.test
				start := time.Now()
				d := probeStep - alignMargin
				p.descRelease.Store(start.Add(d).UnixNano())
				letter := p.letterAt(start.Add(d - alignLead))
				p.claimFromB(t)
				took := time.Since(start)
				p.descRelease.Store(0)
				if t.Failed() {
					t.FailNow()
				}
				p.settle(letter)
				return []time.Duration{took}
			})
		})
	}
}

// probeReadDelay models a slow machine on which reading back and
// checking an envelope of probeChunks chunks (1 MiB) takes most of a
// step: the size is the sender's to choose. The envelopes stay small, so
// that every round of every condition, and the rounds run again after a
// disk stall, fit in the sender's share and the cache.
const probeChunks = 16

var probeReadDelay = max(0, probeStep-32*time.Millisecond) / probeChunks

// An envelope's size is the sender's: whatever the office does in
// proportion to it comes before the step's anchor.
func TestEnvelopeSizeHidesRecipient(t *testing.T) {
	for _, hold := range probeHolds {
		t.Run(hold.String(), func(t *testing.T) {
			p := newStepProbeWith(t, hold, probeOpts{large: true})
			p.w.user("carol@a.test") // never online: the large envelopes stay
			p.probeConditions("envelope size", 20, func() []time.Duration {
				body := dearpost.MustMarshal(fakeEnvelope("carol@a.test", probeChunks*64<<10-256))
				head := signedFor(t, p.mallory.Base+"/v0/envelopes", body, p.mallory.Device.ID, p.mallory.Device.Key, p.w.clk.Now())
				c := rawPost(t, p.a, "/v0/envelopes", len(body), head)
				defer c.Close()
				p.pause(5 * time.Millisecond)
				sent := time.Now()
				// Reading it back would take about this long.
				letter := p.letterAt(sent.Add(time.Duration(probeChunks)*probeReadDelay - 10*time.Millisecond))
				if _, err := c.Write(body); err != nil {
					t.Fatal(err)
				}
				status, code := answerOn(t, c)
				took := time.Since(sent)
				if status != http.StatusAccepted {
					t.Fatalf("envelope answered %d %s", status, code)
				}
				p.settle(letter)
				return []time.Duration{took}
			})
		})
	}
}

// The last part of a resumable upload completes the envelope, which is
// then read back and checked as a whole: work in proportion to a size the
// sender chose, so it too comes before the anchor.
func TestUploadSizeHidesRecipient(t *testing.T) {
	for _, hold := range probeHolds {
		t.Run(hold.String(), func(t *testing.T) {
			p := newStepProbeWith(t, hold, probeOpts{large: true})
			p.w.user("carol@a.test")
			p.probeConditions("upload size", 20, func() []time.Duration {
				env := fakeEnvelope("carol@a.test", probeChunks*64<<10-256)
				body := dearpost.MustMarshal(env)
				sum := sha256.Sum256(body)
				resp, err := p.hc.Do(p.signed(http.MethodPost, "/v0/uploads", dearpost.UploadRequest{
					Size: uint64(len(body)), SHA256: sum[:], EnvelopeID: env.EnvelopeID, To: env.To,
				}))
				if err != nil {
					t.Fatal(err)
				}
				data, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				var st dearpost.UploadStatus
				if resp.StatusCode != http.StatusCreated || dearpost.Unmarshal(data, &st) != nil {
					t.Fatalf("upload answered %d", resp.StatusCode)
				}
				path := "/v0/uploads/" + dearpost.B64(st.UploadID) + "/0"
				head := signedRequest(t, http.MethodPut, p.mallory.Base+path, body, p.mallory.Device.ID, p.mallory.Device.Key, p.w.clk.Now())
				c := rawRequest(t, p.a, http.MethodPut, path, len(body), head)
				defer c.Close()
				p.pause(5 * time.Millisecond)
				sent := time.Now()
				letter := p.letterAt(sent.Add(time.Duration(probeChunks)*probeReadDelay - 10*time.Millisecond))
				if _, err := c.Write(body); err != nil {
					t.Fatal(err)
				}
				status, code := answerOn(t, c)
				took := time.Since(sent)
				if status != http.StatusAccepted {
					t.Fatalf("last part answered %d %s", status, code)
				}
				p.settle(letter)
				return []time.Duration{took}
			})
		})
	}
}

// signedRequest signs a device request of any method for body.
func signedRequest(t *testing.T, method, url string, body, id []byte, key *dearpost.SigningKey, now time.Time) http.Header {
	t.Helper()
	req := httptest.NewRequest(method, url, bytes.NewReader(body))
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(id), key, now); err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for _, k := range []string{dearpost.HeaderDevice, dearpost.HeaderTime, dearpost.HeaderNonce, dearpost.HeaderSignature, dearpost.HeaderBodySHA256} {
		h.Set(k, req.Header.Get(k))
	}
	return h
}

// rawRequest is rawPost for any method.
func rawRequest(t *testing.T, o *testOffice, method, path string, size int, h http.Header) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(o.base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/cbor\r\nContent-Length: %d\r\n", method, path, size)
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
