package office

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

func someAcks(n int) []store.AckRef {
	refs := make([]store.AckRef, n)
	for i := range refs {
		refs[i] = store.AckRef{Kind: store.KindEnvelope, ID: dearpost.RandomBytes(16), Device: dearpost.RandomBytes(16)}
	}
	return refs
}

// A request with thousands of acknowledgements delays nobody else's: the
// next transaction holds some of every request, and one that did not fit is
// first in the one after.
func TestAcknowledgementsTakeTurns(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := &ackWriter{st: w.offices["a.test"].store}
	results := map[*ackReq]int{}
	req := func(n int) *ackReq {
		r := &ackReq{acks: someAcks(n)}
		r.done = func(err error) {
			if err != nil {
				t.Fatal(err)
			}
			results[r]++
		}
		return r
	}
	written := func(r *ackReq) bool { return results[r] == 1 }
	big, small, none := req(3000), req(3), req(0)
	rest := a.flush([]*ackReq{big, small, none})
	if !written(small) || !written(none) || written(big) || len(rest) != 1 || rest[0] != big {
		t.Fatalf("a request of 3 waits behind one of 3000; %d left", len(rest))
	}
	if n := len(big.acks); n != 3000-(maxAckBatch-3) {
		t.Fatalf("%d of the large request are left: the transaction was not filled", n)
	}

	// More requests than one transaction holds a share of.
	var reqs []*ackReq
	for range maxAckBatch/ackShare + 1 {
		reqs = append(reqs, req(100))
	}
	last := reqs[len(reqs)-1]
	if rest = a.flush(reqs); rest[0] != last {
		t.Fatal("the request that was not reached is not the next")
	}
	for range 100 {
		if rest = a.flush(rest); len(rest) == 0 {
			break
		}
	}
	for i, r := range reqs {
		if !written(r) {
			t.Fatalf("request %d got no result", i)
		}
	}
}

// Only what can name an item goes to the writer.
func TestAcknowledgementsOfNoItem(t *testing.T) {
	id := dearpost.RandomBytes(16)
	var acks []dearpost.Ack
	for _, k := range []string{"envelope", "return", "rebind", "device", "domain", "address"} {
		acks = append(acks, dearpost.Ack{Kind: k, ID: id})
	}
	known := len(acks)
	acks = append(acks, dearpost.Ack{}, dearpost.Ack{Kind: "envelope"}, dearpost.Ack{Kind: "envelope", ID: id[:15]},
		dearpost.Ack{Kind: "envelope", ID: append(id, 0)}, dearpost.Ack{Kind: "upload", ID: id}, dearpost.Ack{Kind: "", ID: id})
	refs := ackRefs(&deviceAuth{deviceID: id}, acks)
	if len(refs) != known {
		t.Fatalf("%d acknowledgements go to the writer, want %d", len(refs), known)
	}
	for i, r := range refs {
		if r.Kind != acks[i].Kind {
			t.Fatalf("got %q, want %q", r.Kind, acks[i].Kind)
		}
	}
}

// A device has two requests waiting for the writer at most. They count
// until they are written, also if the device has left meanwhile, and other
// devices do not feel it.
func TestAcknowledgementsWaitingPerDevice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	a := w.offices["a.test"]
	a.acks.linger = time.Minute // until a batch is full, or the first comes
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")
	body := dearpost.MustMarshal(dearpost.AckRequest{Acks: []dearpost.Ack{{Kind: "envelope", ID: dearpost.RandomBytes(16)}}})
	key := "acks:" + string(alice.Device.ID)

	ctx, leave := context.WithCancel(context.Background())
	left := make(chan error, acksPerDevice)
	for range acksPerDevice {
		go func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/v0/inbox/ack", bytes.NewReader(body))
			if err == nil {
				req.Header = signedRequest(t, http.MethodPost, "/v0/inbox/ack", body, alice.Device.ID, alice.Device.Key, w.clk.Now())
				_, err = http.DefaultClient.Do(req)
			}
			left <- err
		}()
	}
	eventually(t, "both wait", func() bool { return a.pickups.get(key) == acksPerDevice })
	leave()
	for range acksPerDevice {
		if err := <-left; err == nil {
			t.Fatal("answered before it was written")
		}
	}
	resp, _ := signedDo(t, w, a, alice, http.MethodPost, "/v0/inbox/ack", body)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("a third one: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if a.metrics.limits["acks"] != 1 {
		t.Fatal("the refusal is not counted")
	}

	// Another device's fill the batch, and all are written.
	other := dearpost.AckRequest{}
	for range maxAckBatch {
		other.Acks = append(other.Acks, dearpost.Ack{Kind: "envelope", ID: dearpost.RandomBytes(16)})
	}
	if resp, _ := signedDo(t, w, a, bob, http.MethodPost, "/v0/inbox/ack", dearpost.MustMarshal(other)); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("another device: %d", resp.StatusCode)
	}
	eventually(t, "its requests are written", func() bool { return a.pickups.get(key) == 0 })
}
