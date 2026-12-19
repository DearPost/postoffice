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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Regression tests for attacks on the cache and its intake: each one
// failed against the design it guards against.

// xffTransport sends every request as if from ip, through a trusted proxy.
type xffTransport struct{ ip string }

func (x xffTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", x.ip)
	return http.DefaultTransport.RoundTrip(r)
}

// behindProxy trusts loopback as a reverse proxy, so tests can speak from
// many networks with X-Forwarded-For.
func behindProxy(cacheBytes int64) func(*Config) {
	return func(c *Config) {
		c.CacheBytes = cacheBytes
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	}
}

// fedHead signs the head of a federation request for a body of size bytes
// in the name of domain, with the body hash.
func fedHead(t *testing.T, path string, size int, domain string, key *dearpost.SigningKey, now time.Time) http.Header {
	t.Helper()
	body := make([]byte, size)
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

func closeAll(conns []net.Conn) {
	for _, c := range conns {
		c.Close()
	}
}

// answerOf is what a sender learns from the answer to a post.
type answerOf struct {
	status     int
	code, msg  string
	retryAfter time.Duration
}

// same reports whether two answers tell a sender the same: Retry-After
// of a full cache carries up to a fifth at random.
func (a answerOf) same(b answerOf) bool {
	lo, hi := min(a.retryAfter, b.retryAfter), max(a.retryAfter, b.retryAfter)
	return a.status == b.status && a.code == b.code && a.msg == b.msg && hi <= lo+lo/4+time.Second
}

func answerFor(err error) answerOf {
	var e *client.APIError
	switch {
	case err == nil:
		return answerOf{status: http.StatusAccepted}
	case errors.As(err, &e):
		return answerOf{e.Status, e.Code, e.Message, e.RetryAfter}
	default:
		return answerOf{status: -1, msg: err.Error()}
	}
}

// ----- presence and blocking (section 8.2) -----

// The answer to a sender is the same whether a device of the recipient is
// connected or not, and whether the recipient blocks the sender: every
// envelope is stored, charged and made durable before the answer, and the
// answer does not wait for any device.
func TestAnswerSameOnlineOfflineBlocked(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	mallory := w.user("mallory@a.test")
	bob := w.user("bob@a.test")
	w.user("carol@a.test")
	o := w.offices["a.test"]

	// Mallory fills her share with letters to carol, who is away.
	for i := 0; ; i++ {
		err := mallory.Post(ctx, fakeEnvelope("carol@a.test", 8<<20))
		if err != nil {
			wantFull(t, err)
			break
		}
		if i > 8 {
			t.Fatal("the share never filled")
		}
	}
	probe := func() answerOf { return answerFor(mallory.Post(ctx, fakeEnvelope("bob@a.test", 4<<20))) }
	offline := probe()
	if offline.status != http.StatusServiceUnavailable {
		t.Fatalf("bob away: %+v", offline)
	}

	// Bob connects with a stream that takes letters and never acknowledges.
	s, err := bob.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := make(chan []byte, 16)
	go func() {
		for {
			m, err := s.Next(ctx)
			if err != nil {
				return
			}
			if m.T == dearpost.StreamItem && m.Item.Envelope != nil {
				got <- m.Item.Envelope.EnvelopeID
			}
		}
	}()
	eventually(t, "stream registered", func() bool { return o.hub.connected("bob@a.test") })
	if online := probe(); !online.same(offline) {
		t.Fatalf("bob connected: %+v, away: %+v", online, offline)
	}
	if err := bob.Block(ctx, "mallory@a.test"); err != nil {
		t.Fatal(err)
	}
	if blocked := probe(); !blocked.same(offline) {
		t.Fatalf("mallory blocked: %+v, not blocked: %+v", blocked, offline)
	}
	if err := o.store.Unblock(ctx, "bob@a.test", dearpost.AddressHash("mallory@a.test")); err != nil {
		t.Fatal(err)
	}

	// For a sender with room in its share, every case is answered 202
	// without waiting for bob's device, and a letter for a connected
	// device is in the cache when the answer comes.
	dave := w.user("dave@a.test")
	post := func() (answerOf, time.Duration, []byte) {
		env := fakeEnvelope("bob@a.test", 1000)
		start := time.Now()
		a := answerFor(dave.Post(ctx, env))
		return a, time.Since(start), env.EnvelopeID
	}
	before, _ := o.store.Stats(ctx)
	a, d, id := post()
	if a.status != http.StatusAccepted || d > 2*time.Second {
		t.Fatalf("bob connected: %+v after %v", a, d)
	}
	if st, _ := o.store.Stats(ctx); st.Items != before.Items+1 {
		t.Fatalf("the letter for a connected device was answered before it was stored: %d items, %d before", st.Items, before.Items)
	}
	select {
	case gid := <-got:
		if !bytes.Equal(gid, id) {
			t.Fatal("another letter on the stream")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream did not get the letter")
	}
	s.Close()
	eventually(t, "stream gone", func() bool { return !o.hub.connected("bob@a.test") })
	if a, d, _ := post(); a.status != http.StatusAccepted || d > 2*time.Second {
		t.Fatalf("bob away: %+v after %v", a, d)
	}
	if err := bob.Block(ctx, "dave@a.test"); err != nil {
		t.Fatal(err)
	}
	if a, d, _ := post(); a.status != http.StatusAccepted || d > 2*time.Second {
		t.Fatalf("dave blocked: %+v after %v", a, d)
	}
}

// ----- shares and totals without a pickup signal (section 13.4) -----

// chargeOf is what an envelope is charged in the recipient's cache.
func chargeOf(env dearpost.Envelope) int64 {
	return store.ChargeOf(int64(len(dearpost.MustMarshal(env))))
}

// postCharged has c send letters to to whose charges add up to exactly
// total bytes, a multiple of the block size.
func postCharged(t *testing.T, c *client.Client, to string, total int64) {
	t.Helper()
	sendCharged(t, to, total, func(env dearpost.Envelope) error { return c.Post(context.Background(), env) })
}

// sendCharged has send take letters to to whose charges add up to exactly
// total bytes, a multiple of the block size.
func sendCharged(t *testing.T, to string, total int64, send func(dearpost.Envelope) error) {
	t.Helper()
	const minBody = 1 << 16 // from here on, an envelope's framing has one size
	frame := int64(len(dearpost.MustMarshal(fakeEnvelope(to, minBody)))) - minBody
	for total > 0 {
		want := total
		if want > 9<<20 {
			want = 8 << 20
		}
		lo, hi := int64(minBody), want
		for lo < hi {
			mid := (lo + hi + 1) / 2
			if store.ChargeOf(mid+frame) <= want {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		env := fakeEnvelope(to, int(lo))
		if chargeOf(env) != want {
			t.Fatalf("no letter is charged exactly %d bytes", want)
		}
		if err := send(env); err != nil {
			t.Fatalf("sending %d bytes: %v", want, err)
		}
		total -= want
	}
}

// redeliver has the post office of from deliver env again to the
// recipient's post office, as after an answer lost between the two.
func redeliver(t *testing.T, w *world, from string, env dearpost.Envelope) answerOf {
	t.Helper()
	_, fromDomain := dearpost.SplitAddress(from)
	_, toDomain := dearpost.SplitAddress(env.To)
	envSum := sha256.Sum256(dearpost.MustMarshal(env))
	payload := dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: from, SHA256: envSum[:]})
	sum := sha256.Sum256(payload)
	ans, err := w.offices[fromDomain].fed.call(context.Background(), toDomain, outbound{
		method: http.MethodPost, path: "/v0/federation/envelopes", signer: fromDomain,
		body: bytes.NewReader(payload), size: int64(len(payload)), sum: sum[:], limit: maxErrorAnswer,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ans.release()
	var er dearpost.ErrorResponse
	dearpost.Unmarshal(ans.data, &er)
	return answerOf{ans.status, er.Error, er.Message, ans.retryAfter}
}

// fillsShare is what a test learns after a sender fills a share exactly
// with its last letter to a target and the target does something with it.
type fillsShare struct {
	answers []answerOf // to new letters and to the last letter again, over time and a restart
	used    int64      // bytes the cache holds after the target acted
	charged int64      // bytes the shares count after the probes
}

// A sender that fills its share exactly with its last letter to a target
// learns nothing from the answers that follow (status, Retry-After) about
// whether the target picked it up, blocked the sender, or did nothing:
// the share counts letters until their 7 days have passed. The space
// itself is free at once. The last letter sent again, as after a lost
// answer, is accepted at once in every case, with no charge and nothing
// stored (section 8.2): the sender does not wait days for a letter that
// arrived.
func TestSenderShareShowsNoPickup(t *testing.T) {
	base := time.Now().Truncate(time.Hour).Add(time.Hour + 20*time.Minute)
	run := func(fate string) fillsShare {
		w := newWorld(t, 64<<20, "a.test")
		w.exact()
		w.clk.Set(base)
		ctx := context.Background()
		o := w.offices["a.test"]
		mallory := w.user("mallory@a.test")
		target := w.user("target@a.test")
		w.user("bob@a.test")
		if fate == "blocked" {
			if err := target.Block(ctx, "mallory@a.test"); err != nil {
				t.Fatal(err)
			}
		}
		last := fakeEnvelope("target@a.test", 1<<20)
		postCharged(t, mallory, "bob@a.test", o.quota("a.test").SenderShare-chargeOf(last))
		if err := mallory.Post(ctx, last); err != nil {
			t.Fatal(err)
		}
		if fate == "picked" {
			if got := drainInbox(t, target); len(got) != 1 {
				t.Fatalf("target got %d letters", len(got))
			}
		}
		var r fillsShare
		st, _ := o.store.Stats(ctx)
		r.used = st.Used
		probe := func() {
			r.answers = append(r.answers,
				answerFor(mallory.Post(ctx, fakeEnvelope("bob@a.test", 1000))),
				answerFor(mallory.Post(ctx, last)))
		}
		probe()
		w.clk.Advance(2 * time.Hour) // over two full hours
		probe()
		w.restart("a.test", nil)
		probe()
		o = w.offices["a.test"]
		if o.metrics.refusedSender.Load() != 1 || o.metrics.repeats.Load() != 1 {
			t.Fatal("refusals and repeats not counted by their reason")
		}
		if fate == "picked" && len(drainInbox(t, target)) != 0 {
			t.Fatal("a repeat was stored again after pickup")
		}
		st, _ = o.store.Stats(ctx)
		r.charged = st.Charged
		return r
	}
	waiting := run("waiting")
	first := waiting.answers[0]
	if first.status != http.StatusServiceUnavailable || first.code != dearpost.ErrCodeCacheFull || first.retryAfter < dearpost.EnvelopeTTL {
		t.Fatalf("a full share answered %+v", first)
	}
	for i := 1; i < len(waiting.answers); i += 2 {
		if waiting.answers[i] != (answerOf{status: http.StatusAccepted}) {
			t.Fatalf("the same letter again answered %+v", waiting.answers[i])
		}
	}
	for _, fate := range []string{"picked", "blocked"} {
		got := run(fate)
		if fmt.Sprint(got.answers) != fmt.Sprint(waiting.answers) {
			t.Fatalf("%s: %+v\nwaiting: %+v", fate, got.answers, waiting.answers)
		}
		if got.used >= waiting.used {
			t.Fatalf("%s: the cache holds %d bytes, %d while the letter waits", fate, got.used, waiting.used)
		}
		if got.charged != waiting.charged {
			t.Fatalf("%s: %d bytes charged, %d while the letter waits", fate, got.charged, waiting.charged)
		}
	}
}

// The same for the share of another post office's domain: senders of one
// domain fill it exactly, the last letter goes to a target, and nothing
// any sender of that domain is told afterwards shows what the target did.
// The last letter again is accepted at once, by the sender's post office,
// which remembers it passed it on, and by the recipient's, when the
// sender's post office lost the answer and delivers it again.
func TestDomainShareShowsNoPickup(t *testing.T) {
	base := time.Now().Truncate(time.Hour).Add(time.Hour + 20*time.Minute)
	run := func(fate string) fillsShare {
		w := newWorld(t, 64<<20, "a.test", "b.test")
		w.exact()
		w.clk.Set(base)
		ctx := context.Background()
		a := w.offices["a.test"]
		one := w.user("one@b.test")
		two := w.user("two@b.test")
		three := w.user("three@b.test")
		target := w.user("target@a.test")
		w.user("bob@a.test")
		if fate == "blocked" {
			if err := target.Block(ctx, "two@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		last := fakeEnvelope("target@a.test", 1<<20)
		rest := a.quota("b.test").DomainShare - chargeOf(last)
		half := rest / 2 / 4096 * 4096
		postCharged(t, one, "bob@a.test", half)
		postCharged(t, two, "bob@a.test", rest-half)
		if err := two.Post(ctx, last); err != nil {
			t.Fatal(err)
		}
		if fate == "picked" {
			if got := drainInbox(t, target); len(got) != 1 {
				t.Fatalf("target got %d letters", len(got))
			}
		}
		var r fillsShare
		st, _ := a.store.Stats(ctx)
		r.used = st.Used
		probe := func() {
			r.answers = append(r.answers,
				answerFor(three.Post(ctx, fakeEnvelope("bob@a.test", 1000))),
				answerFor(two.Post(ctx, last)),
				redeliver(t, w, "two@b.test", last))
		}
		probe()
		w.clk.Advance(2 * time.Hour)
		probe()
		w.restart("a.test", nil)
		probe()
		a = w.offices["a.test"]
		if a.metrics.refusedDomain.Load() != 1 || a.metrics.repeats.Load() != 1 || w.offices["b.test"].metrics.repeats.Load() != 3 {
			t.Fatal("refusals and repeats not counted by their reason")
		}
		st, _ = a.store.Stats(ctx)
		r.charged = st.Charged
		return r
	}
	waiting := run("waiting")
	first := waiting.answers[0]
	if first.status != http.StatusServiceUnavailable || first.code != dearpost.ErrCodeCacheFull || first.retryAfter < dearpost.EnvelopeTTL {
		t.Fatalf("a full domain share answered %+v", first)
	}
	for i, a := range waiting.answers {
		if i%3 != 0 && a != (answerOf{status: http.StatusAccepted}) {
			t.Fatalf("the same letter again answered %+v", a)
		}
	}
	for _, fate := range []string{"picked", "blocked"} {
		got := run(fate)
		if fmt.Sprint(got.answers) != fmt.Sprint(waiting.answers) {
			t.Fatalf("%s: %+v\nwaiting: %+v", fate, got.answers, waiting.answers)
		}
		if got.used >= waiting.used {
			t.Fatalf("%s: the cache holds %d bytes, %d while the letter waits", fate, got.used, waiting.used)
		}
		if got.charged != waiting.charged {
			t.Fatalf("%s: %d bytes charged, %d while the letter waits", fate, got.charged, waiting.charged)
		}
	}
}

// A letter whose answer was lost is sent again at the exact edge of the
// sender's share, by one request or as a resumable upload: it is accepted
// at once, before any of its body is sent, and it is not stored or charged
// again. A new letter is still refused.
func TestLostAnswerRetryAtShareEdge(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	w.exact()
	ctx := context.Background()
	o := w.offices["a.test"]
	mallory := w.user("mallory@a.test")
	bob := w.user("bob@a.test")
	byPost := fakeEnvelope("bob@a.test", 1<<20)
	byUpload := fakeEnvelope("bob@a.test", 2<<20)
	postCharged(t, mallory, "bob@a.test", o.quota("a.test").SenderShare-chargeOf(byPost)-chargeOf(byUpload))
	if err := mallory.Post(ctx, byPost); err != nil {
		t.Fatal(err)
	}
	if err := mallory.SendUpload(ctx, byUpload, client.UploadOptions{}); err != nil {
		t.Fatal(err)
	}
	if a := answerFor(mallory.Post(ctx, fakeEnvelope("bob@a.test", 1000))); a.status != http.StatusServiceUnavailable {
		t.Fatalf("over the share: %+v", a)
	}
	drainInbox(t, bob)
	before, _ := o.store.Stats(ctx)
	for _, env := range []dearpost.Envelope{byPost, byUpload} {
		if err := mallory.Post(ctx, env); err != nil {
			t.Fatalf("again in one request: %v", err)
		}
		u, err := mallory.StartUpload(ctx, env, client.UploadOptions{})
		if err != nil || !u.Status().Done || u.Status().Offset != 0 {
			t.Fatalf("again as an upload: %+v, %v", u, err)
		}
		if err := u.Run(ctx); err != nil {
			t.Fatal(err)
		}
		// Asked about later, the upload is done; a part of it is answered
		// as the last.
		path := "/v0/uploads/" + dearpost.B64(u.Status().UploadID)
		got, data := signedDo(t, w, o, mallory, http.MethodGet, path, nil)
		var st dearpost.UploadStatus
		if got.StatusCode != http.StatusOK || dearpost.Unmarshal(data, &st) != nil || !st.Done || st.Offset != 0 {
			t.Fatalf("status of a done upload: %d %+v", got.StatusCode, st)
		}
		if resp, _ := signedDo(t, w, o, mallory, http.MethodPut, path+"/0", []byte("part")); resp.StatusCode != http.StatusAccepted {
			t.Fatalf("a part of a done upload: %d", resp.StatusCode)
		}
		if resp, _ := signedDo(t, w, o, bob, http.MethodGet, path, nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("another sender asks about the upload: %d", resp.StatusCode)
		}
		// The headers are enough: the answer comes before the body.
		body := dearpost.MustMarshal(env)
		req := httptest.NewRequest(http.MethodPost, "/v0/envelopes", bytes.NewReader(body))
		if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(mallory.Device.ID), mallory.Device.Key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		for _, k := range []string{dearpost.HeaderDevice, dearpost.HeaderTime, dearpost.HeaderNonce, dearpost.HeaderSignature, dearpost.HeaderBodySHA256} {
			h.Set(k, req.Header.Get(k))
		}
		c := rawPost(t, o, "/v0/envelopes", len(body), h)
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil || resp.StatusCode != http.StatusAccepted {
			t.Fatalf("headers of a repeat: %v %v", resp, err)
		}
	}
	after, _ := o.store.Stats(ctx)
	if after.Charged != before.Charged || after.Used != before.Used || o.metrics.repeats.Load() != 6 {
		t.Fatalf("repeats charged or stored: before %+v, after %+v, %d repeats", before, after, o.metrics.repeats.Load())
	}
	if got := drainInbox(t, bob); len(got) != 0 {
		t.Fatalf("%d letters stored again", len(got))
	}
	if a := answerFor(mallory.Post(ctx, fakeEnvelope("bob@a.test", 1000))); a.status != http.StatusServiceUnavailable {
		t.Fatalf("a new letter after the repeats: %+v", a)
	}
	// Another sender's copy of the same bytes is not a repeat of mallory's.
	if a := answerFor(bob.Post(ctx, byPost)); a.status != http.StatusAccepted || o.metrics.repeats.Load() != 6 {
		t.Fatalf("another sender: %+v", a)
	}
}

// A letter to another post office whose answer was lost on the way to the
// device is accepted again by the sender's post office at once: it
// remembers that the other post office took it, and asks it nothing.
func TestForwardedRetryAnsweredAtOnce(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("carol@b.test")
	env := fakeEnvelope("carol@b.test", 100_000)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int64
	down := http.Handler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		rw.WriteHeader(http.StatusServiceUnavailable)
	}))
	w.offices["b.test"].handler.Store(&down)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatalf("again in one request: %v", err)
	}
	if err := alice.SendUpload(ctx, env, client.UploadOptions{}); err != nil {
		t.Fatalf("again as an upload: %v", err)
	}
	a := w.offices["a.test"]
	if asked.Load() != 0 || a.metrics.repeats.Load() != 2 || a.metrics.forwarded.Load() != 1 {
		t.Fatalf("asked %d times, %d repeats, %d forwarded", asked.Load(), a.metrics.repeats.Load(), a.metrics.forwarded.Load())
	}
	if st, _ := a.store.Stats(ctx); st.Used != 0 || st.Repeats != 1 {
		t.Fatalf("stats %+v", st)
	}
	if answerFor(alice.Post(ctx, fakeEnvelope("carol@b.test", 1000))).status == http.StatusAccepted || asked.Load() == 0 {
		t.Fatal("a new letter did not go to the other post office")
	}
}

// The whole cache counts what is stored, and what left since the last
// full hour: when it is full, pickups change nothing a sender is told
// until the hour is full, and every refusal names that moment.
func TestTotalCreditedHourly(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	w.exact()
	w.clk.Set(time.Now().Truncate(time.Hour).Add(time.Hour + 20*time.Minute))
	ctx := context.Background()
	o := w.offices["a.test"]
	bob := w.user("bob@a.test")
	// Local senders have only their own shares (33 MiB): three fill the
	// cache.
	postCharged(t, w.user("first@a.test"), "bob@a.test", 24<<20)
	postCharged(t, w.user("second@a.test"), "bob@a.test", 24<<20)
	s3 := w.user("third@a.test")
	var full answerOf
	for i := 0; ; i++ {
		full = answerFor(s3.Post(ctx, fakeEnvelope("bob@a.test", 1<<20)))
		if full.status != http.StatusAccepted {
			break
		}
		if i > 32 {
			t.Fatal("the cache never filled")
		}
	}
	if full.status != http.StatusServiceUnavailable || full.retryAfter != 40*time.Minute+time.Second {
		t.Fatalf("a full cache answered %+v, want a wait until the full hour", full)
	}
	drainInbox(t, bob)
	if st, _ := o.store.Stats(ctx); st.Used != 0 || st.Held == 0 {
		t.Fatalf("after pickup: %+v", st)
	}
	if got := answerFor(s3.Post(ctx, fakeEnvelope("bob@a.test", 1<<20))); got != full {
		t.Fatalf("after pickup %+v, before %+v", got, full)
	}
	w.clk.Advance(10 * time.Minute)
	if got := answerFor(s3.Post(ctx, fakeEnvelope("bob@a.test", 1<<20))); got.retryAfter != 30*time.Minute+time.Second {
		t.Fatalf("ten minutes later %+v", got)
	}
	if o.metrics.refusedTotal.Load() != 3 {
		t.Fatalf("%d refusals by the total", o.metrics.refusedTotal.Load())
	}
	w.clk.Advance(30 * time.Minute)
	if err := s3.Post(ctx, fakeEnvelope("bob@a.test", 1<<20)); err != nil {
		t.Fatalf("at the full hour: %v", err)
	}
}

// ----- memory held for bytes not sent (section 8.3) -----

// Other post offices that announce large deliveries and send nothing hold
// one small buffer each, and their reservations in the cache count
// against their domain at once: honest uploads go on.
func TestIdleSignedUploadsHoldNoMemory(t *testing.T) {
	old := memWait
	memWait = 300 * time.Millisecond
	defer func() { memWait = old }()
	w := newWorldCfg(t, behindProxy(128<<20), "a.test", "e1.test", "e2.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	alice.HTTP = &http.Client{Transport: xffTransport{"198.51.100.7"}}
	w.user("bob@a.test")
	a := w.offices["a.test"]
	var conns []net.Conn
	defer func() { closeAll(conns) }()
	// Each sends the start of a delivery, then nothing.
	idle := func(domain string, size int, ip string) net.Conn {
		h := fedHead(t, "/v0/federation/envelopes", size, domain, w.offices[domain].key, w.clk.Now())
		h.Set("X-Forwarded-For", ip)
		c := rawPost(t, a, "/v0/federation/envelopes", size, h)
		conns = append(conns, c)
		c.Write(append(dearpost.DeliveryPrefix("eve@"+domain, nil, dearpost.RandomBytes(32)), make([]byte, 1000)...))
		return c
	}
	idle("e1.test", 32<<20, "203.0.113.5")
	idle("e2.test", 9<<20, "192.0.2.9")
	eventually(t, "both admitted", func() bool {
		st, _ := a.store.Stats(context.Background())
		return a.upCount.get("d:e1.test") == 1 && a.upCount.get("d:e2.test") == 1 && st.Writing == 2
	})
	if used := a.sendMem.inUse(); used > 2*uploadMem {
		t.Fatalf("two idle deliveries hold %d bytes", used)
	}
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 20<<20)); err != nil {
		t.Fatalf("an honest 20 MiB letter while two offices idle: %v", err)
	}
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 2<<20)); err != nil {
		t.Fatalf("an honest 2 MiB letter while two offices idle: %v", err)
	}
	// The idle reservation of e1.test counts against its domain's share
	// at once: one more large delivery from it does not fit.
	c := idle("e1.test", 8<<20, "203.0.114.5")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a second delivery past the domain's share: %d", resp.StatusCode)
	}
}

// One registrable domain may have only so many uploads in flight, from
// however many networks.
func TestUploadsPerDomainCapped(t *testing.T) {
	w := newWorldCfg(t, behindProxy(128<<20), "a.test", "e1.test")
	a := w.offices["a.test"]
	w.user("bob@a.test")
	var conns []net.Conn
	defer func() { closeAll(conns) }()
	for i := range uploadsPerDomain {
		h := fedHead(t, "/v0/federation/envelopes", 1000, "e1.test", w.offices["e1.test"].key, w.clk.Now())
		h.Set("X-Forwarded-For", fmt.Sprintf("10.%d.%d.1", i/200, i%200))
		conns = append(conns, rawPost(t, a, "/v0/federation/envelopes", 1000, h))
	}
	eventually(t, "uploads admitted", func() bool { return a.upCount.get("d:e1.test") == uploadsPerDomain })
	h := fedHead(t, "/v0/federation/envelopes", 1000, "e1.test", w.offices["e1.test"].key, w.clk.Now())
	h.Set("X-Forwarded-For", "10.99.99.1")
	c := rawPost(t, a, "/v0/federation/envelopes", 1000, h)
	conns = append(conns, c)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("one upload past the domain's cap: %d", resp.StatusCode)
	}
}

// Behind one carrier NAT address, other users' slow uploads do not crowd
// out a sender: uploads authenticated from their headers count against
// their sender, or against the domain of the post office that sends them,
// not against the network. Four senders each hold their four uploads from
// one address, and a fifth on it still sends; a peer office on one
// address has its domain's 64 deliveries in flight.
func TestUploadsNotCappedPerNetworkWhenSigned(t *testing.T) {
	w := newWorldCfg(t, behindProxy(512<<20), "a.test", "b.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	const shared = "198.51.100.9"
	alice := w.user("alice@a.test")
	alice.HTTP = &http.Client{Transport: xffTransport{shared}}
	w.user("bob@a.test")
	var conns []net.Conn
	defer func() { closeAll(conns) }()
	const attackers = 4
	for i := range attackers {
		eve := w.user(fmt.Sprintf("eve%d@a.test", i))
		for range uploadsPerSender {
			body := dearpost.MustMarshal(fakeEnvelope("bob@a.test", 2<<20))
			h := signedFor(t, "/v0/envelopes", body, eve.Device.ID, eve.Device.Key, w.clk.Now())
			h.Set("X-Forwarded-For", shared)
			c := rawPost(t, a, "/v0/envelopes", len(body), h)
			c.Write(body[:1000]) // and then nothing more for now
			conns = append(conns, c)
		}
	}
	eventually(t, "the others' uploads in flight", func() bool {
		st, _ := a.store.Stats(ctx)
		return st.Writing == attackers*uploadsPerSender
	})
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 1000)); err != nil {
		t.Fatalf("a sender behind the same address: %v", err)
	}
	b := w.offices["b.test"]
	for i := range uploadsPerDomain {
		h := fedHead(t, "/v0/federation/envelopes", 100<<10, "b.test", b.key, w.clk.Now())
		h.Set("X-Forwarded-For", "203.0.113.5")
		c := rawPost(t, a, "/v0/federation/envelopes", 100<<10, h)
		c.Write(append(dearpost.DeliveryPrefix(fmt.Sprintf("sender%d@b.test", i), nil, dearpost.RandomBytes(32)), make([]byte, 100)...))
		conns = append(conns, c)
	}
	eventually(t, "the peer's deliveries in flight", func() bool { return a.upCount.get("d:"+registrable("b.test")) == uploadsPerDomain })
}

// ----- the unauthenticated pool (section 9.2) -----

// Device ids are public, so anyone can sign a head in a device's name.
// Such heads may not take the unauthenticated pool from everyone: a large
// one is refused before its body, and a network holds only its cap. A
// record update by a known device does not use the pool at all.
func TestUnauthPoolNotTakenByTwoNetworks(t *testing.T) {
	old := memWait
	memWait = 300 * time.Millisecond
	defer func() { memWait = old }()
	w := newWorldCfg(t, behindProxy(64<<20), "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	bob.HTTP = &http.Client{Transport: xffTransport{"198.51.100.7"}}
	o := w.offices["a.test"]
	forger, _ := dearpost.NewSigningKey()
	var conns []net.Conn
	defer func() { closeAll(conns) }()
	for _, ip := range []string{"203.0.113.5", "192.0.2.9"} {
		h := signedHead(t, "/v0/envelopes", 32<<20, alice.Device.ID, forger, w.clk.Now(), false)
		h.Set("X-Forwarded-For", ip)
		c := rawPost(t, o, "/v0/envelopes", 32<<20, h)
		conns = append(conns, c)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("an unhashed 32 MiB head: %d", resp.StatusCode)
		}
		// As many 1 MiB heads as the network may have.
		for range 64 {
			h := signedHead(t, "/v0/envelopes", 1<<20, alice.Device.ID, forger, w.clk.Now(), false)
			h.Set("X-Forwarded-For", ip)
			conns = append(conns, rawPost(t, o, "/v0/envelopes", 1<<20, h))
		}
	}
	time.Sleep(300 * time.Millisecond)
	_, wide := o.networkCaps()
	if used := o.unauthMem.inUse(); used > 2*wide {
		t.Fatalf("two networks hold %d bytes of the pool", used)
	}
	rec2, err := dearpost.NewRecord(bob.Device.Identity, "bob@a.test", 2, []dearpost.DeviceCertificate{bob.Device.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.UpdateRecord(ctx, rec2); err != nil {
		t.Fatalf("a record update from a third network: %v", err)
	}
	d, _ := dearpost.NewDevice("newbie@a.test", nil, w.clk.Now())
	nc := client.New(o.base, d)
	nc.Now = w.clk.Now
	nc.HTTP = &http.Client{Transport: xffTransport{"100.64.1.1"}}
	if _, err := nc.Register(ctx, 10); err != nil {
		t.Fatalf("a registration from a fourth network: %v", err)
	}
}

// ----- slow links (sections 9.5 and 9.6) -----

// slowLink is a client link of rate bytes per second each way. With cut
// set, every connection breaks after carrying that many bytes.
type slowLink struct {
	rate   int64
	cut    int64
	breaks atomic.Int32
}

func (l *slowLink) client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &slowConn{Conn: c, l: l}, nil
		},
	}}
}

type slowConn struct {
	net.Conn
	l      *slowLink
	mu     sync.Mutex
	moved  int64
	broken bool
	// The pace of each direction, used by one goroutine each.
	rNext, wNext time.Time
}

// slowStep is the most bytes moved at once.
const slowStep = 4 << 10

func (c *slowConn) carry(n int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken {
		return net.ErrClosed
	}
	c.moved += int64(n)
	if c.l.cut > 0 && c.moved > c.l.cut {
		c.broken = true
		c.l.breaks.Add(1)
		c.Conn.Close()
		return errors.New("the link broke")
	}
	return nil
}

func pace(next *time.Time, n int, rate int64) {
	now := time.Now()
	if next.Before(now) {
		*next = now
	}
	*next = next.Add(time.Duration(int64(n) * int64(time.Second) / rate))
	time.Sleep(time.Until(*next))
}

func (c *slowConn) Write(p []byte) (int, error) {
	done := 0
	for done < len(p) {
		k := min(len(p)-done, slowStep)
		if err := c.carry(k); err != nil {
			return done, err
		}
		pace(&c.wNext, k, c.l.rate)
		n, err := c.Conn.Write(p[done : done+k])
		done += n
		if err != nil {
			return done, err
		}
	}
	return done, nil
}

func (c *slowConn) Read(p []byte) (int, error) {
	if len(p) > slowStep {
		p = p[:slowStep]
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		if cerr := c.carry(n); cerr != nil {
			return 0, cerr
		}
		pace(&c.rNext, n, c.l.rate)
	}
	return n, err
}

// A 20 MiB letter goes up and comes down over a 64 kbit/s link that
// breaks again and again: the floors leave such a link far above them,
// and uploads and downloads resume where they broke. Time is scaled down
// 1024 times: link, floors and the idle timeout alike.
func TestSlowLinkLargeLetter(t *testing.T) {
	const link = 64000 / 8 // 64 kbit/s in bytes per second
	if minDeviceRate*4 > link {
		t.Fatalf("the device floor of %d B/s cuts off a 64 kbit/s link", minDeviceRate)
	}
	if readIdle < 10*time.Second {
		t.Fatalf("readIdle %v leaves a 64 kbit/s link no room for a stall", readIdle)
	}
	const scale = 1024
	oldIdle, oldRate := readIdle, minDeviceRate
	readIdle, minDeviceRate = readIdle/scale+500*time.Millisecond, minDeviceRate*scale
	defer func() { readIdle, minDeviceRate = oldIdle, oldRate }()
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	up := &slowLink{rate: link * scale, cut: 3 << 20}
	down := &slowLink{rate: link * scale, cut: 3 << 20}
	alice.HTTP, bob.HTTP = up.client(), down.client()

	env := fakeEnvelope("bob@a.test", 20<<20)
	if err := alice.SendUpload(ctx, env, client.UploadOptions{}); err != nil {
		t.Fatalf("upload over a breaking link: %v", err)
	}
	if up.breaks.Load() < 3 {
		t.Fatalf("the upload link broke %d times", up.breaks.Load())
	}
	items, err := bob.Inbox(ctx)
	if err != nil {
		t.Fatalf("download over a breaking link: %v", err)
	}
	if down.breaks.Load() < 3 {
		t.Fatalf("the download link broke %d times", down.breaks.Load())
	}
	if len(items) != 1 || items[0].Envelope == nil || !bytes.Equal(items[0].Envelope.Ciphertext, env.Ciphertext) {
		t.Fatal("bob did not get the letter whole")
	}
	if err := bob.Ack(ctx, items...); err != nil {
		t.Fatal(err)
	}
	// One request of 4 MiB at the link's pace is never cut off either.
	alice.HTTP = (&slowLink{rate: link * scale}).client()
	if err := alice.Post(ctx, fakeEnvelope("bob@a.test", 4<<20)); err != nil {
		t.Fatalf("a single post over a slow link: %v", err)
	}
}

// The resumable upload API: parts at the offset the post office holds,
// a part at another offset refused with the offset to use, an answer lost
// after the last part, an upload dropped by its device.
func TestResumableUploadAPI(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	env := fakeEnvelope("bob@a.test", 300<<10)
	u, err := alice.StartUpload(ctx, env, client.UploadOptions{Chunk: dearpost.UploadChunk})
	if err != nil {
		t.Fatal(err)
	}
	data := dearpost.MustMarshal(env)
	path := "/v0/uploads/" + dearpost.B64(u.Status().UploadID)
	put := func(off int, part []byte) *http.Response {
		req, _ := http.NewRequest(http.MethodPut, alice.Base+path+"/"+fmt.Sprint(off), bytes.NewReader(part))
		if err := dearpost.SignRequest(req, part, dearpost.HeaderDevice, dearpost.B64(alice.Device.ID), alice.Device.Key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	if r := put(0, data[:dearpost.UploadChunk]); r.StatusCode != http.StatusOK {
		t.Fatalf("first part: %d", r.StatusCode)
	}
	if r := put(0, data[:dearpost.UploadChunk]); r.StatusCode != http.StatusConflict {
		t.Fatalf("a part at an old offset: %d", r.StatusCode)
	}
	// Run asks where the upload stands and sends the rest.
	if err := u.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// The answer to the last part was lost: the same part again is
	// answered as before, and the upload reads as done.
	if r := put(len(data), nil); r.StatusCode != http.StatusAccepted {
		t.Fatalf("the last part again: %d", r.StatusCode)
	}
	if got := drainInbox(t, bob); len(got) != 1 || !bytes.Equal(got[0].Envelope.Ciphertext, env.Ciphertext) {
		t.Fatalf("bob got %d items", len(got))
	}
	u2, err := alice.StartUpload(ctx, fakeEnvelope("bob@a.test", 1000), client.UploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := u2.Cancel(ctx); err != nil {
		t.Fatal(err)
	}
	if err := u2.Run(ctx); !client.IsCode(err, dearpost.ErrCodeNotFound) {
		t.Fatalf("a dropped upload: %v", err)
	}
	if st, _ := w.offices["a.test"].store.Stats(ctx); st.Used != 0 {
		t.Fatalf("%d bytes still reserved", st.Used)
	}
}

// Item bodies are served in ranges, so a broken download resumes.
func TestItemRanges(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	env := fakeEnvelope("bob@a.test", 200<<10)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	data := dearpost.MustMarshal(env)
	get := func(rng string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodGet, bob.Base+"/v0/items/envelope/"+dearpost.B64(env.EnvelopeID), nil)
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(bob.Device.ID), bob.Device.Key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	if r, b := get(""); r.StatusCode != http.StatusOK || !bytes.Equal(b, data) {
		t.Fatalf("whole item: %d, %d bytes", r.StatusCode, len(b))
	}
	from := 100000
	r, b := get(fmt.Sprintf("bytes=%d-", from))
	if r.StatusCode != http.StatusPartialContent || !bytes.Equal(b, data[from:]) ||
		r.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", from, len(data)-1, len(data)) {
		t.Fatalf("range: %d %q, %d bytes", r.StatusCode, r.Header.Get("Content-Range"), len(b))
	}
	if r, _ := get(fmt.Sprintf("bytes=%d-", len(data))); r.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("a range past the end: %d", r.StatusCode)
	}
	// Alice's device was never handed the item.
	req, _ := http.NewRequest(http.MethodGet, alice.Base+"/v0/items/envelope/"+dearpost.B64(env.EnvelopeID), nil)
	dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(alice.Device.ID), alice.Device.Key, w.clk.Now())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("another device's item: %d", resp.StatusCode)
	}
}

// ----- pickups in flight (section 9.6) -----

// A device may have two inbox requests in flight; a third is refused, so
// one device cannot hold the pickup memory of everyone.
func TestInboxRequestsPerDevice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	mallory := w.user("mallory@a.test")
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	key := "inbox:" + string(mallory.Device.ID)
	var held []func()
	for range inboxPerDevice {
		done, ok := o.pickupSlot(httptest.NewRecorder(), key, inboxPerDevice)
		if !ok {
			t.Fatal("a slot was refused")
		}
		held = append(held, done)
	}
	var e *client.APIError
	if _, err := mallory.Inbox(ctx); !errors.As(err, &e) || e.Status != http.StatusTooManyRequests {
		t.Fatalf("a third inbox request: %v", err)
	}
	if _, err := alice.Inbox(ctx); err != nil {
		t.Fatalf("another device: %v", err)
	}
	for _, done := range held {
		done()
	}
	if _, err := mallory.Inbox(ctx); err != nil {
		t.Fatalf("after the others ended: %v", err)
	}
}

// ----- answers of other post offices (section 13.4) -----

// Answers of other post offices are read within caps and the memory
// budget, and calls to one post office are bounded: a post office that
// sends endless answers or never answers costs little.
func TestRemoteAnswersBounded(t *testing.T) {
	oldWait := outWait
	outWait = 300 * time.Millisecond
	defer func() { outWait = oldWait }()
	w := newWorld(t, 64<<20, "a.test", "evil.test")
	ctx := context.Background()
	// One writer per lookup: a person's own lookups of addresses that may
	// not exist are limited too (section 13.5), and this test is about
	// the calls to one post office.
	writers := make([]*client.Client, 8+outPerDomain+8)
	for i := range writers {
		writers[i] = w.user(fmt.Sprintf("mallory%d@a.test", i))
	}
	evil := w.offices["evil.test"]
	a := w.offices["a.test"]
	real := *evil.handler.Load()
	release := make(chan struct{})
	var releaseOnce sync.Once
	letGo := func() { releaseOnce.Do(func() { close(release) }) }
	defer letGo()
	var inFlight, most atomic.Int32
	var mode atomic.Int32 // 0: a long answer, 1: no answer
	var h http.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v0/federation/address/") {
			real.ServeHTTP(rw, r)
			return
		}
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		if mode.Load() == 0 {
			// 30 MiB without a length, and the end never comes.
			rw.WriteHeader(http.StatusOK)
			chunk := make([]byte, 1<<20)
			for range 30 {
				if _, err := rw.Write(chunk); err != nil {
					return
				}
			}
			rw.(http.Flusher).Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	evil.handler.Store(&h)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			_, err := writers[i].Lookup(ctx, fmt.Sprintf("someone%d@evil.test", i))
			var e *client.APIError
			if !errors.As(err, &e) || e.Status != http.StatusBadGateway {
				t.Errorf("lookup of an endless answer: %v", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("lookup took %v", d)
			}
		}()
	}
	wg.Wait()
	eventually(t, "answer memory returned", func() bool { return a.sendMem.inUse() == 0 })

	mode.Store(1)
	results := make(chan error, outPerDomain+8)
	for i := range outPerDomain + 8 {
		go func() {
			_, err := writers[8+i].Lookup(ctx, fmt.Sprintf("other%d@evil.test", i))
			results <- err
		}()
	}
	busy := 0
	for range 8 {
		err := <-results
		var e *client.APIError
		if errors.As(err, &e) && e.Status == http.StatusServiceUnavailable && e.Code == dearpost.ErrCodeOfficeDown {
			busy++
		}
	}
	if busy != 8 {
		t.Fatalf("%d calls past the cap were refused, want 8", busy)
	}
	if m := most.Load(); m > outPerDomain {
		t.Fatalf("%d calls in flight to one post office", m)
	}
	// The calls that got a slot end when the post office lets go.
	letGo()
	for range outPerDomain {
		<-results
	}
	eventually(t, "calls ended", func() bool { return inFlight.Load() == 0 && a.sendMem.inUse() == 0 })
}

// ----- connections (section 9) -----

// A request whose body the handler did not read gets its answer at once,
// and the connection is closed rather than drained without a deadline.
func TestUnreadBodyDoesNotHoldConnection(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	o := w.offices["a.test"]
	c, err := net.Dial("tcp", strings.TrimPrefix(o.base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /v0/inbox HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(lingerTime + 3*time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("answer cut short: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !resp.Close {
		t.Fatalf("status %d, close %v", resp.StatusCode, resp.Close)
	}
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("the connection stayed open")
	}
}

// One network may hold only so many connections at once.
func TestConnectionsPerNetwork(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := LimitListener(ln, 2, nil)
	defer l.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var conns []net.Conn
	defer func() { closeAll(conns) }()
	for range 3 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for range 2 {
		select {
		case <-accepted:
		case <-time.After(5 * time.Second):
			t.Fatal("a connection within the limit was not accepted")
		}
	}
	conns[2].SetReadDeadline(time.Now().Add(5 * time.Second))
	var ne net.Error
	if _, err := conns[2].Read(make([]byte, 1)); err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("the third connection was not closed: %v", err)
	}
	select {
	case <-accepted:
		t.Fatal("the third connection was handed to the server")
	default:
	}
}

// ----- envelope ids (sections 7.3 and 9.4) -----

// An envelope is named by its recipient and id. The same id for another
// recipient is another envelope; a repeat for the same recipient is
// answered alike whether the first copy waits or was picked up, so no
// answer shows a pickup.
func TestEnvelopeIDPerRecipient(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	mallory := w.user("mallory@a.test")
	bob := w.user("bob@a.test")
	carol := w.user("carol@a.test")
	env := fakeEnvelope("bob@a.test", 1000)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	reuse := func(to string) answerOf {
		e := fakeEnvelope(to, 2000)
		e.EnvelopeID = env.EnvelopeID
		return answerFor(mallory.Post(ctx, e))
	}
	// While bob's letter waits.
	before := reuse("carol@a.test")
	repeatBefore := answerFor(mallory.Post(ctx, env))
	got := drainInbox(t, bob)
	if len(got) != 1 || !bytes.Equal(got[0].Envelope.Ciphertext, env.Ciphertext) {
		t.Fatalf("bob got %d items, or another letter", len(got))
	}
	if items := drainInbox(t, carol); len(items) != 1 {
		t.Fatalf("carol got %d items for a reused id", len(items))
	}
	// After bob picked it up.
	after := reuse("carol@a.test")
	repeatAfter := answerFor(mallory.Post(ctx, env))
	if before != after || before.status != http.StatusAccepted {
		t.Fatalf("another recipient: %+v before the pickup, %+v after", before, after)
	}
	if repeatBefore != repeatAfter || repeatBefore.status != http.StatusAccepted {
		t.Fatalf("a repeat: %+v before the pickup, %+v after", repeatBefore, repeatAfter)
	}
}

// An acknowledgement counts only from a device the item was handed to.
func TestAckOnlyFromHandedDevices(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	mallory := w.user("mallory@a.test")
	bob := w.user("bob@a.test")
	o := w.offices["a.test"]
	s, err := bob.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := make(chan struct{}, 1)
	go func() {
		for {
			m, err := s.Next(ctx)
			if err != nil {
				return
			}
			if m.T == dearpost.StreamItem {
				got <- struct{}{} // bob's device holds it, unacknowledged
			}
		}
	}()
	eventually(t, "stream registered", func() bool { return o.hub.connected("bob@a.test") })
	env := fakeEnvelope("bob@a.test", 1000)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	<-got
	if err := mallory.Ack(ctx, dearpost.InboxItem{Kind: dearpost.ItemEnvelope, Envelope: &env}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	items, err := bob.Inbox(ctx)
	if err != nil || len(items) != 1 {
		t.Fatalf("bob has %d items (%v) after an acknowledgement by another device", len(items), err)
	}
}

// ----- returns (section 8.4) -----

// A post office that answers slowly and asks to wait holds up only its own
// returns: one call per round, and its returns are kept 7 days from when
// they fell due, with the age of the oldest in the metrics.
func TestSlowPeerDelaysOnlyItsReturns(t *testing.T) {
	old := returnTimeout
	returnTimeout = 2 * time.Second
	defer func() { returnTimeout = old }()
	w := newWorld(t, 64<<20, "a.test", "h.test", "c.test")
	ctx := context.Background()
	w.user("bob@a.test")
	eve := w.user("eve@h.test")
	carol := w.user("carol@c.test")
	for range 12 {
		if err := eve.Post(ctx, fakeEnvelope("bob@a.test", 100)); err != nil {
			t.Fatal(err)
		}
	}
	if err := carol.Post(ctx, fakeEnvelope("bob@a.test", 100)); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	restore := intercept(w.offices["h.test"], func(rw http.ResponseWriter, r *http.Request) bool {
		calls.Add(1)
		time.Sleep(500 * time.Millisecond)
		rw.Header().Set("Retry-After", "10")
		rw.WriteHeader(http.StatusServiceUnavailable)
		return true
	})
	defer restore()
	a := w.offices["a.test"]
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	due := w.clk.Now()
	start := time.Now()
	a.Sweep(ctx)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the sweep took %v", d)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d calls to the slow office in one round", n)
	}
	if got := returnReasons(t, carol); len(got) != 1 {
		t.Fatalf("carol got %d returns", len(got))
	}
	kept := func() int {
		rs, err := a.store.DueReturnsFor(ctx, "h.test", w.clk.Now().Add(30*24*time.Hour), 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(rs)
	}
	if n := kept(); n != 12 {
		t.Fatalf("%d returns of h.test kept", n)
	}
	w.clk.Advance(6 * 24 * time.Hour)
	a.expireReturns(ctx)
	if n := kept(); n != 12 {
		t.Fatalf("%d returns kept after 6 days", n)
	}
	if age := time.Duration(a.metrics.returnsAge.Load()) * time.Second; age < 6*24*time.Hour-time.Minute || a.metrics.returnsQueued.Load() != 12 {
		t.Fatalf("metrics: %d queued, oldest %v", a.metrics.returnsQueued.Load(), age)
	}
	w.clk.Advance(due.Add(store.ReturnKeep + time.Minute).Sub(w.clk.Now()))
	a.expireReturns(ctx)
	if n := kept(); n != 0 || a.metrics.returnsGivenUp.Load() != 12 {
		t.Fatalf("after 7 days: %d kept, %d given up", n, a.metrics.returnsGivenUp.Load())
	}
}

// ----- fair shares (section 13.4) -----

// Subdomains share the share of their registrable domain, and all other
// post offices together leave room for local senders.
func TestFewDomainsCannotFillCache(t *testing.T) {
	w := newWorld(t, 128<<20, "a.test")
	ctx := context.Background()
	bob := w.user("bob@a.test")
	a := w.offices["a.test"]
	fill := func(domain string) (stored int64, full *store.FullError) {
		q := a.quota(domain)
		for i := 0; ; i++ {
			it := store.Item{
				Kind: store.KindEnvelope, ID: dearpost.RandomBytes(16), Address: "bob@a.test",
				Sender: fmt.Sprintf("s%d@%s", i, domain), Size: 4 << 20,
				Expires: w.clk.Now().Add(time.Hour).Unix(), Data: dearpost.RandomBytes(4 << 20),
			}
			err := a.store.PutItem(ctx, it, [][]byte{bob.Device.ID}, q)
			if errors.As(err, &full) {
				return stored, full
			}
			if err != nil {
				t.Fatal(err)
			}
			stored += it.Size
		}
	}
	var evil int64
	for i := 1; i <= 5; i++ {
		n, full := fill(fmt.Sprintf("x%d.evil.test", i))
		evil += n
		if i > 1 && (n != 0 || full.Scope != store.ScopeDomain) {
			t.Fatalf("subdomain %d stored %d bytes, refused for %s", i, n, full.Scope)
		}
	}
	if q := a.quota("x1.evil.test"); evil > q.DomainShare || q.SenderDomain != "evil.test" {
		t.Fatalf("five subdomains stored %d bytes, share %d of %q", evil, q.DomainShare, q.SenderDomain)
	}
	var remote int64 = evil
	for i := 1; ; i++ {
		n, full := fill(fmt.Sprintf("r%d.test", i))
		remote += n
		if full.Scope == store.ScopeRemote {
			break
		}
		if i > 8 {
			t.Fatal("the remote share never filled")
		}
	}
	if q := a.quota("r1.test"); remote > q.RemoteShare {
		t.Fatalf("other post offices stored %d bytes, more than %d", remote, q.RemoteShare)
	}
	// Local senders still have room.
	n, full := fill("a.test")
	if n < 16<<20 {
		t.Fatalf("local senders stored %d bytes before %s", n, full.Scope)
	}
}

// ----- streams (section 9.6) -----

// A third stream of a device replaces the one quiet longest, not the
// oldest, so a stream the device still uses is never closed.
func TestThirdStreamReplacesQuietest(t *testing.T) {
	h := newHub()
	dev := []byte{1}
	mk := func(last time.Time) *streamConn {
		c := &streamConn{address: "bob@a.test", deviceID: dev, wake: make(chan struct{}, 1), quit: make(chan struct{})}
		h.add(c)
		c.lastActive.Store(last.UnixNano())
		return c
	}
	now := time.Now()
	oldest := mk(now)                  // opened first, still used
	quiet := mk(now.Add(-time.Minute)) // opened later, silent since
	third := &streamConn{address: "bob@a.test", deviceID: dev, wake: make(chan struct{}, 1), quit: make(chan struct{})}
	h.add(third)
	if !h.wasReplaced(quiet) || h.wasReplaced(oldest) || h.wasReplaced(third) {
		t.Fatalf("replaced: oldest %v, quiet %v, new %v", h.wasReplaced(oldest), h.wasReplaced(quiet), h.wasReplaced(third))
	}
}

// signedDo sends a request signed by a user's device and returns the
// answer and its body.
func signedDo(t *testing.T, w *world, o *testOffice, c *client.Client, method, path string, body []byte) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, o.base+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}
