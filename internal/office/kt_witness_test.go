package office

import (
	"testing"

	"github.com/DearPost/protocol/go/dearpost"
)

// A report gives the heads of a stall only if they lie around it: heads
// kept from another stall are left out (section 16.9).
func TestKTStallOfBrackets(t *testing.T) {
	head := func(log string, gen, epoch uint64) []byte {
		return dearpost.MustMarshal(dearpost.SignedHead{Head: dearpost.TreeHead{Log: log, Gen: gen, Epoch: epoch}, Cosigs: []dearpost.Cosignature{}})
	}
	for _, tc := range []struct {
		name        string
		last, ahead []byte
		want        bool
	}{
		{"around the stall", head("a.test", 0, 9), head("a.test", 0, 12), true},
		{"last at the stall", head("a.test", 0, 10), head("a.test", 0, 12), false},
		{"ahead at the stall", head("a.test", 0, 9), head("a.test", 0, 10), false},
		{"both before", head("a.test", 0, 3), head("a.test", 0, 5), false},
		{"another generation", head("a.test", 0, 9), head("a.test", 1, 12), false},
		{"another log", head("a.test", 0, 9), head("b.test", 0, 12), false},
		{"no ahead", head("a.test", 0, 9), nil, false},
		{"damaged", []byte{0xff}, head("a.test", 0, 12), false},
	} {
		st := stallOf(10, 100, tc.last, tc.ahead)
		if got := st.Last != nil && st.Ahead != nil; got != tc.want || (st.Last == nil) != (st.Ahead == nil) {
			t.Fatalf("%s: %+v", tc.name, st)
		}
		if st.Epoch != 10 || st.Since != 100 {
			t.Fatalf("%s: %+v", tc.name, st)
		}
	}
}
