package office

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Every route a device may use counts against one rate, and a refusal says
// when to come back. Others go on, also another device of the same person.
func TestSignerRateCoversEveryRoute(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")
	o := w.offices["a.test"]
	ack := dearpost.MustMarshal(dearpost.AckRequest{})
	for _, r := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodGet, "/v0/settings", nil},
		{http.MethodGet, "/v0/inbox", nil},
		{http.MethodPost, "/v0/inbox/ack", ack},
		{http.MethodPost, "/v0/blocks/remove", ack},
		{http.MethodPost, "/v0/prekeys", ack},
		{http.MethodGet, "/v0/stream", nil},
	} {
		o.signerRate = newLimiter(60, 3)
		for i := range 3 {
			if resp, _ := signedDo(t, w, o, alice, http.MethodGet, "/v0/settings", nil); resp.StatusCode == http.StatusTooManyRequests {
				t.Fatalf("request %d of 3 was refused", i+1)
			}
		}
		resp, body := signedDo(t, w, o, alice, r.method, r.path, r.body)
		var e dearpost.ErrorResponse
		dearpost.Unmarshal(body, &e)
		wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		if resp.StatusCode != http.StatusTooManyRequests || e.Error != dearpost.ErrCodeRateLimited || wait < 1 || wait > 61 {
			t.Errorf("%s %s past the rate: %d %s, wait %d s", r.method, r.path, resp.StatusCode, e.Error, wait)
		}
		if resp, _ := signedDo(t, w, o, bob, http.MethodGet, "/v0/settings", nil); resp.StatusCode == http.StatusTooManyRequests {
			t.Error("another device was refused")
		}
		w.clk.Advance(time.Duration(wait) * time.Second)
		if resp, _ := signedDo(t, w, o, alice, http.MethodGet, "/v0/settings", nil); resp.StatusCode == http.StatusTooManyRequests {
			t.Error("refused after the time it was told")
		}
	}
	if got := strings.Join(o.metrics.limitLines(), "\n"); !strings.Contains(got, `limit="signer-rate"} 6`) {
		t.Errorf("counted refusals: %s", got)
	}
}

// Only a request that proves the device counts: neither one signed by
// somebody else in its name nor a copy of one of its own uses up its rate.
func TestOthersCannotUseUpASigner(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice, mallory := w.user("alice@a.test"), w.user("mallory@a.test")
	o := w.offices["a.test"]
	o.signerRate = newLimiter(1, 3)
	do := func(h http.Header) int {
		req := httptest.NewRequest(http.MethodGet, "/v0/settings", nil)
		req.Header = h
		rec := httptest.NewRecorder()
		o.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	sign := func(key *dearpost.SigningKey, hashed bool) http.Header {
		req := httptest.NewRequest(http.MethodGet, alice.Base+"/v0/settings", nil)
		if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(alice.Device.ID), key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		if !hashed {
			req.Header.Del(dearpost.HeaderBodySHA256)
		}
		return req.Header
	}
	for i := range 10 {
		if c := do(sign(mallory.Device.Key, i%2 == 0)); c != http.StatusUnauthorized {
			t.Fatalf("a forged request: %d", c)
		}
	}
	own := sign(alice.Device.Key, true)
	first := do(own.Clone())
	for range 10 {
		if c := do(own.Clone()); c != http.StatusUnauthorized {
			t.Fatalf("a repeated request: %d", c)
		}
	}
	for i := range 2 {
		if c := do(sign(alice.Device.Key, true)); c != first {
			t.Fatalf("request %d of the device after them: %d, the first %d", i+2, c, first)
		}
	}
	if c := do(sign(alice.Device.Key, true)); c != http.StatusTooManyRequests {
		t.Fatalf("past the rate: %d", c)
	}
}

// Nor can somebody use up the rate of another post office by naming it: a
// request without the body hash counts once its signature proved it.
func TestOthersCannotUseUpAnOffice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	w.user("bob@a.test")
	a, b := w.offices["a.test"], w.offices["b.test"]
	a.fedLimit = newOfficeRate(1, 3)
	const path = "/v0/federation/address/bob@a.test"
	body := dearpost.MustMarshal(dearpost.LookupRequest{From: "carol@b.test"})
	do := func(key *dearpost.SigningKey, hashed bool) int {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
		if err := dearpost.SignRequest(req, body, dearpost.HeaderOffice, "b.test", key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		if !hashed {
			req.Header.Del(dearpost.HeaderBodySHA256)
		}
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	for i := range 10 {
		if c := do(a.key, i%2 == 0); c != http.StatusUnauthorized {
			t.Fatalf("a forged request: %d", c)
		}
	}
	for i := range 3 {
		if c := do(b.key, i%2 == 0); c != http.StatusOK {
			t.Fatalf("request %d of the post office: %d", i+1, c)
		}
	}
	if c := do(b.key, true); c != http.StatusTooManyRequests {
		t.Fatalf("past the rate: %d", c)
	}
	if c := do(b.key, false); c != http.StatusTooManyRequests {
		t.Fatalf("past the rate, without the body hash: %d", c)
	}
}

// The busiest honest hour (signers.go) passes: an app that comes back after
// weeks takes 500 letters over a poor line while it sends 100 large ones.
func TestBusiestHourOfAnAppPasses(t *testing.T) {
	l := newLimiter(signerPerHour, signerBurst)
	now := time.Unix(1_800_000_000, 0)
	// All that waits is asked for as fast as the line allows, the rest
	// comes evenly over the hour; everything twice, as an old build may.
	for i := range 2 * 1010 {
		if ok, wait := l.allow("phone", now); !ok {
			t.Fatalf("request %d of the first minute has to wait %v", i, wait)
		}
	}
	const rest = 2 * (3500 + 300)
	for i := range rest {
		now = now.Add(time.Hour / rest)
		if ok, wait := l.allow("phone", now); !ok {
			t.Fatalf("request %d of the hour has to wait %v", i, wait)
		}
	}
}

// A nonce is refused for as long as a copy of its request could pass, the
// memory is given back after, and a full memory makes signers wait, the
// busy ones first, instead of forgetting.
func TestNonceMemoryIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	n := newNonceCache()
	n.max = 4000
	nonce := func(i int) []byte { return fmt.Appendf(nil, "nonce-%d", i) }
	size := func() int { return len(n.cur.seen) + len(n.old.seen) }
	busy := 0
	for ; busy < 10*n.max; busy++ {
		if ok, wait := n.room("busy", now); !ok {
			if wait != 2*nonceTTL {
				t.Fatalf("wait %v for nonces that all came just now", wait)
			}
			break
		}
		if !n.use("busy", nonce(busy), now) {
			t.Fatal("a new nonce was refused")
		}
	}
	if busy != n.max/4*3 {
		t.Fatalf("one signer left %d nonces of %d", busy, n.max)
	}
	for i := range manyNonces {
		if ok, _ := n.room("quiet", now); !ok {
			t.Fatalf("a quiet signer was refused its request %d", i+1)
		}
		n.use("quiet", nonce(i), now)
	}
	for i := 0; ; i++ {
		s := "s" + strconv.Itoa(i)
		if ok, _ := n.room(s, now); !ok {
			break
		}
		n.use(s, nonce(0), now)
	}
	if size() != n.max {
		t.Fatalf("%d nonces kept, the most is %d", size(), n.max)
	}
	// No copy passes while its request could.
	for age := time.Duration(0); age < nonceTTL; age += nonceTTL / 7 {
		at := now.Add(age)
		n.room("busy", at)
		n.cleanup(at)
		for _, i := range []int{0, busy / 2, busy - 1} {
			if n.use("busy", nonce(i), at) {
				t.Fatalf("a repeated nonce passed after %v", age)
			}
		}
	}
	_, wait := n.room("busy", now)
	if ok, _ := n.room("busy", now.Add(wait)); !ok || size() != 0 {
		t.Fatalf("after %v: room %v, %d nonces kept", wait, ok, size())
	}
}

// What a signer at its rate leaves in memory, and what the memory takes
// when it is full (docs/limits.md).
func TestNonceArithmetic(t *testing.T) {
	const kept = 2 * nonceTTL // the longest a nonce is remembered
	if most := signerBurst + signerPerHour*int(kept/time.Minute)/60; most != 7000 {
		t.Errorf("a signer at its rate leaves %d nonces, docs/limits.md says 7000", most)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	n := newNonceCache()
	now := time.Unix(1_800_000_000, 0)
	for i := range maxNonces {
		n.use("s"+strconv.Itoa(i/20), strconv.AppendInt(nil, int64(i), 10), now)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if mb := (after.HeapAlloc - before.HeapAlloc) >> 20; mb > 80 {
		t.Errorf("a full memory takes %d MB", mb)
	} else {
		t.Logf("a full memory of %d signers takes %d MB", maxNonces/20, mb)
	}
	runtime.KeepAlive(n)
}

// One request acknowledges what a page of the inbox brings and much more,
// but not so much that others wait for it.
func TestAcksPerRequest(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	ack := func(n int) int {
		acks := make([]dearpost.Ack, n)
		for i := range acks {
			acks[i] = dearpost.Ack{Kind: "envelope", ID: dearpost.RandomBytes(16)}
		}
		resp, _ := signedDo(t, w, o, alice, http.MethodPost, "/v0/inbox/ack", dearpost.MustMarshal(dearpost.AckRequest{Acks: acks}))
		return resp.StatusCode
	}
	if c := ack(maxRequestAcks); c != http.StatusNoContent {
		t.Fatalf("%d acknowledgements: %d", maxRequestAcks, c)
	}
	if n := o.acks.batches.Load(); n > maxRequestAcks/maxAckBatch+1 {
		t.Fatalf("they took %d transactions", n)
	}
	if maxRequestAcks < 5*inboxPageItems {
		t.Fatalf("a page of the inbox has %d items", inboxPageItems)
	}
	if c := ack(maxRequestAcks + 1); c != http.StatusBadRequest {
		t.Fatalf("one more: %d", c)
	}
}
