package office

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/DearPost/protocol/go/dearpost"
)

// A delivery may carry meta of up to 4 KiB besides its sender: it is
// taken, and the envelope reaches the recipient's device byte for byte as
// it was sealed. Meta over the limit, or that is not one CBOR item, is
// answered 400 and nothing of it is kept.
func TestDeliveryMeta(t *testing.T) {
	w := newWorld(t, 256<<20, "a.test", "b.test")
	a, b := w.offices["a.test"], w.offices["b.test"]
	bob := w.user("bob@a.test")
	// A meta is a CBOR map; a post office ignores the fields it does not
	// know (PROTOCOL.md, section 10.2).
	atLimit := paddedMeta(t, map[string]any{"note": "x"}, dearpost.MaxMeta)
	over := paddedMeta(t, map[string]any{"note": "x"}, dearpost.MaxMeta+1)
	deliver := func(meta []byte) (dearpost.Envelope, int, string) {
		env := fakeEnvelope("bob@a.test", 3000)
		raw := dearpost.MustMarshal(env)
		body := append(dearpost.DeliveryPrefix("eve@b.test", meta, envSum(raw)), raw...)
		c := rawPost(t, a, "/v0/federation/envelopes", len(body), fedHeadFor(t, "/v0/federation/envelopes", body, "b.test", b.key, w.clk.Now()))
		defer c.Close()
		c.Write(body)
		status, code := answerOn(t, c)
		return env, status, code
	}
	var sent [][]byte
	for _, c := range []struct {
		name string
		meta []byte
	}{
		{"no meta", nil},
		{"meta", dearpost.MustMarshal(map[string]string{"note": "x"})},
		{"meta at the limit", atLimit},
	} {
		env, status, code := deliver(c.meta)
		if status != http.StatusAccepted {
			t.Fatalf("%s: %d %s", c.name, status, code)
		}
		sent = append(sent, dearpost.MustMarshal(env))
	}
	for _, c := range []struct {
		name string
		meta []byte
	}{
		{"meta over the limit", over},
		{"meta that is not CBOR", []byte{0x5f, 0x41}},
	} {
		if _, status, code := deliver(c.meta); status != http.StatusBadRequest || code != dearpost.ErrCodeBadRequest {
			t.Fatalf("%s: %d %s", c.name, status, code)
		}
	}
	got := drainInbox(t, bob)
	if len(got) != len(sent) {
		t.Fatalf("bob got %d envelopes, want %d", len(got), len(sent))
	}
	for _, it := range got {
		raw := dearpost.MustMarshal(*it.Envelope)
		found := false
		for _, s := range sent {
			found = found || bytes.Equal(raw, s)
		}
		if !found {
			t.Fatal("an envelope arrived changed")
		}
	}
}

// The framing a delivery adds to its envelope, with the longest sender and
// the largest meta, fits the bound the office reads a delivery body with.
func TestDeliveryFramingBound(t *testing.T) {
	from := strings.Repeat("a", 32) + "@" + strings.Repeat("d", 253)
	prefix := dearpost.DeliveryPrefix(from, bytes.Repeat([]byte{0x40}, dearpost.MaxMeta), make([]byte, 32))
	if len(prefix) > maxDeliveryFraming {
		t.Fatalf("a delivery prefix takes %d bytes, over the %d the office allows", len(prefix), maxDeliveryFraming)
	}
}
