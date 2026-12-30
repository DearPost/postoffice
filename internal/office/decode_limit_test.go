package office

import (
	"bytes"
	"net/http"
	"slices"
	"testing"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/fxamacker/cbor/v2"
)

// A body over a limit of the decoder is refused for good, as any malformed
// request, and counted; one that is only malformed is not counted.
func TestDecodeLimitsAreCounted(t *testing.T) {
	w := newWorld(t, smallCacheArea, "a.test")
	o := w.offices["a.test"]
	post := func(body []byte) {
		t.Helper()
		status, code, err := postFrom(o, body, "198.51.100.7")
		if err != nil || status != http.StatusBadRequest || code != dearpost.ErrCodeBadRequest {
			t.Fatalf("status %d, code %q, err %v", status, code, err)
		}
	}
	counted := func(want ...string) {
		t.Helper()
		if got := o.metrics.limitLines(); !slices.Equal(got, want) {
			t.Fatalf("counted %q, want %q", got, want)
		}
	}
	empty := cbor.RawMessage(append([]byte{0x99, 0xff, 0xff}, bytes.Repeat([]byte{0xa0}, 1<<16-1)...)) // 65535 empty maps

	post([]byte("not cbor"))
	post(dearpost.MustMarshal(map[string]any{"prekeys": "text"}))
	counted()
	post(dearpost.MustMarshal(map[string]any{"prekeys": empty}))
	counted(`dearpost_limit_refused_total{limit="decode"} 1`)
	record := map[string]any{"devices": empty}
	for range dearpost.MaxRebindDepth + 1 {
		record = map[string]any{"rebind": map[string]any{"previous": record}}
	}
	post(dearpost.MustMarshal(map[string]any{"record": record}))
	counted(`dearpost_limit_refused_total{limit="decode"} 2`)

	// The heads another post office answers with.
	if err := o.decodeAnswer(dearpost.MustMarshal(map[string]any{"heads": empty}), new(dearpost.KTHeadsResponse)); err == nil {
		t.Fatal("65535 empty heads decoded")
	}
	counted(`dearpost_limit_refused_total{limit="decode"} 3`)
}
