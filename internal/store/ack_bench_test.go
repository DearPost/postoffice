package store

import (
	"encoding/binary"
	"testing"
	"time"
)

// How long acknowledgements hold the writer while 20,000 letters wait for
// the device and as many for another: a request of 64, the newest letters
// first, and one of ids that nothing waits under.
func BenchmarkAckBacklog(b *testing.B) {
	const waiting, batch = 20000, 64
	clk := newClock()
	s := openAt(b, b.TempDir(), 256<<20, clk)
	defer s.Close()
	dev, other := dev1, []byte("another-device-1")
	id := func(i int) []byte { return binary.BigEndian.AppendUint64(make([]byte, 8), uint64(i)) }
	for i := range 2 * waiting {
		it := Item{Kind: KindEnvelope, ID: id(i), Address: "m@a.test", Sender: "x@a.test", Expires: clk.Now().Add(7 * 24 * time.Hour).Unix(), Data: append(id(i), make([]byte, 200)...)}
		d := dev
		if i%2 == 1 {
			it.Address, d = "n@a.test", other
		}
		put(b, s, it, Quota{}, d)
	}
	last := waiting - 1
	b.Run("newest first", func(b *testing.B) {
		for range b.N {
			var refs []AckRef
			for range batch {
				refs = append(refs, AckRef{Kind: KindEnvelope, ID: id(2 * last), Device: dev})
				last = max(0, last-1)
			}
			if err := s.AckMany(ctx, refs); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("unknown", func(b *testing.B) {
		for range b.N {
			var refs []AckRef
			for range batch {
				refs = append(refs, AckRef{Kind: KindEnvelope, ID: randBytes(16), Device: dev})
			}
			if err := s.AckMany(ctx, refs); err != nil {
				b.Fatal(err)
			}
		}
	})
}
