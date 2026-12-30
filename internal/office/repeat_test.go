package office

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Repeats (section 8.2): an envelope is named by the hash of its own
// bytes, a different envelope under a used id takes the way every
// envelope takes, and identical envelopes in flight at once wait for each
// other. In each case the sender is told the same whether the recipient
// blocks it or not.

// deliverWritten has the post office of the sender deliver env to the
// recipient's post office, with the sender written as from (any case).
func deliverWritten(t *testing.T, w *world, from string, env dearpost.Envelope) answerOf {
	t.Helper()
	_, fromDomain := dearpost.SplitAddress(from)
	fromDomain = strings.ToLower(fromDomain)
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

// A delivery sent again after a lost answer, on another day and with its
// sender written another way, is the same envelope: its name covers the
// envelope's bytes and nothing the sending post office wraps them in. At
// the edge of the domain's share it is accepted at once, as a repeat,
// whether the recipient blocks the sender or not, while a new envelope is
// refused.
func TestRepeatNamedByEnvelopeOnly(t *testing.T) {
	now := time.Now().UTC()
	beforeMidnight := time.Date(now.Year(), now.Month(), now.Day(), 23, 40, 0, 0, time.UTC)
	run := func(blocked bool) []answerOf {
		w := newWorld(t, 64<<20, "a.test", "b.test")
		w.exact()
		w.clk.Set(beforeMidnight)
		ctx := context.Background()
		a := w.offices["a.test"]
		target := w.user("target@a.test")
		w.user("bob@a.test")
		w.user("two@b.test")
		if blocked {
			if err := target.Block(ctx, "two@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		last := fakeEnvelope("target@a.test", 1<<20)
		// Fill the domain's share up to the last letter with deliveries.
		sendCharged(t, "bob@a.test", a.quota("b.test").DomainShare-chargeOf(last), func(env dearpost.Envelope) error {
			if got := deliverWritten(t, w, "two@b.test", env); got.status != http.StatusAccepted {
				return fmt.Errorf("%+v", got)
			}
			return nil
		})
		if got := deliverWritten(t, w, "two@b.test", last); got.status != http.StatusAccepted {
			t.Fatalf("the last letter: %+v", got)
		}
		w.clk.Advance(40 * time.Minute) // past midnight
		answers := []answerOf{
			deliverWritten(t, w, "two@b.test", last),
			deliverWritten(t, w, "TWO@B.test", last),
			deliverWritten(t, w, "two@b.test", fakeEnvelope("bob@a.test", 1000)),
		}
		if a.metrics.repeats.Load() != 2 {
			t.Fatalf("%d repeats counted", a.metrics.repeats.Load())
		}
		return answers
	}
	control := run(false)
	if control[0].status != http.StatusAccepted || control[1].status != http.StatusAccepted || control[2].status != http.StatusServiceUnavailable {
		t.Fatalf("after midnight: %+v", control)
	}
	if blocked := run(true); fmt.Sprint(blocked) != fmt.Sprint(control) {
		t.Fatalf("blocked: %+v\ncontrol: %+v", blocked, control)
	}
}

// A different envelope under the id of one already sent to the same
// recipient is accepted and charged like any envelope, the same way
// whether the recipient blocks the sender, has the first one waiting, or
// picked it up already. While the first one waits it is dropped: a
// recipient never has two envelopes of one id waiting.
func TestReusedEnvelopeIDTakesOneWay(t *testing.T) {
	type outcome struct {
		answers []answerOf
		charged int64
	}
	run := func(fate string) outcome {
		w := newWorld(t, 64<<20, "a.test")
		w.exact()
		ctx := context.Background()
		o := w.offices["a.test"]
		mallory := w.user("mallory@a.test")
		target := w.user("target@a.test")
		if fate == "blocked" {
			if err := target.Block(ctx, "mallory@a.test"); err != nil {
				t.Fatal(err)
			}
		}
		first := fakeEnvelope("target@a.test", 20000)
		var r outcome
		r.answers = append(r.answers, answerFor(mallory.Post(ctx, first)))
		if fate == "picked" {
			if got := drainInbox(t, target); len(got) != 1 {
				t.Fatalf("target got %d letters", len(got))
			}
		}
		second := first
		second.Ciphertext = dearpost.RandomBytes(20000)
		r.answers = append(r.answers, answerFor(mallory.Post(ctx, second)), answerFor(mallory.Post(ctx, second)))
		st, err := o.store.Stats(ctx)
		if err != nil {
			t.Fatal(err)
		}
		r.charged = st.Charged
		if fate == "waiting" {
			items := drainInbox(t, target)
			if len(items) != 1 || !bytes.Equal(items[0].Envelope.Ciphertext, first.Ciphertext) {
				t.Fatalf("the recipient got %d letters, or the second one", len(items))
			}
		}
		return r
	}
	waiting := run("waiting")
	for _, a := range waiting.answers {
		if a.status != http.StatusAccepted {
			t.Fatalf("answers: %+v", waiting.answers)
		}
	}
	for _, fate := range []string{"blocked", "picked"} {
		got := run(fate)
		if fmt.Sprint(got.answers) != fmt.Sprint(waiting.answers) || got.charged != waiting.charged {
			t.Fatalf("%s: %+v, %d charged\nwaiting: %+v, %d charged", fate, got.answers, got.charged, waiting.answers, waiting.charged)
		}
	}
}

// Sixteen copies of one letter posted at once at the exact edge of the
// sender's share: one is stored, the others wait for it and are answered
// as its repeats, never refused as over the share, whether the recipient
// blocks the sender or not. Copies past the sender's uploads in flight are
// told to retry, as any request past them is. The same for deliveries
// from another post office.
func TestIdenticalPostsAtOnce(t *testing.T) {
	const copies = 16
	tally := func(answers []answerOf) map[int]int {
		m := map[int]int{}
		for _, a := range answers {
			m[a.status]++
		}
		return m
	}
	run := func(remote, blocked bool) []answerOf {
		w := newWorld(t, 64<<20, "a.test", "b.test")
		w.exact()
		ctx := context.Background()
		a := w.offices["a.test"]
		target := w.user("target@a.test")
		w.user("bob@a.test")
		sender := "mallory@a.test"
		if remote {
			sender = "two@b.test"
		}
		c := w.user(sender)
		if blocked {
			if err := target.Block(ctx, sender); err != nil {
				t.Fatal(err)
			}
		}
		last := fakeEnvelope("target@a.test", 1<<20)
		send := func(env dearpost.Envelope) answerOf {
			if remote {
				return deliverWritten(t, w, sender, env)
			}
			return answerFor(c.Post(ctx, env))
		}
		share := a.quota("a.test").SenderShare
		if remote {
			share = a.quota("b.test").DomainShare
		}
		sendCharged(t, "bob@a.test", share-chargeOf(last), func(env dearpost.Envelope) error {
			if got := send(env); got.status != http.StatusAccepted {
				return fmt.Errorf("%+v", got)
			}
			return nil
		})
		answers := make([]answerOf, copies)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range copies {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				answers[i] = send(last)
			}()
		}
		close(start)
		wg.Wait()
		return answers
	}
	for _, remote := range []bool{false, true} {
		for _, blocked := range []bool{false, true} {
			answers := run(remote, blocked)
			m := tally(answers)
			t.Logf("remote %v, blocked %v: %v", remote, blocked, m)
			if m[http.StatusAccepted] < 1 || m[http.StatusAccepted]+m[http.StatusTooManyRequests] != copies {
				t.Fatalf("remote %v, blocked %v: %+v", remote, blocked, answers)
			}
		}
	}
}

// A repeat is answered before its body is read, while the client is still
// sending it. The answer is whole at once: it declares a length of 0 and
// is not chunked, so the client sees its end without waiting for the
// office to drop the rest of the body.
func TestRepeatAnswerWholeBeforeBody(t *testing.T) {
	w := newWorld(t, 256<<20, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	alice := w.user("alice@a.test")
	w.user("bob@a.test")
	env := fakeEnvelope("bob@a.test", 4<<20)
	if err := alice.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	body := dearpost.MustMarshal(env)
	head := signedFor(t, alice.Base+"/v0/envelopes", body, alice.Device.ID, alice.Device.Key, w.clk.Now())
	c := rawPost(t, a, "/v0/envelopes", len(body), head)
	defer c.Close()
	start := time.Now()
	go func() { // the client keeps sending, slowly
		for off := 0; off < len(body); off += 8 << 10 {
			if _, err := c.Write(body[off:min(off+8<<10, len(body))]); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	took := time.Since(start)
	if resp.StatusCode != http.StatusAccepted || resp.Header.Get("Content-Length") != "0" || len(resp.TransferEncoding) != 0 || n != 0 || err != nil {
		t.Fatalf("repeat answered %d, Content-Length %q, Transfer-Encoding %v, %d bytes, %v", resp.StatusCode, resp.Header.Get("Content-Length"), resp.TransferEncoding, n, err)
	}
	if took > time.Second {
		t.Fatalf("the answer was whole after %v, while the body still came", took)
	}
}
