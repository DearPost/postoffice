package store

import (
	"fmt"
	"testing"
)

// Of a long backlog an acknowledgement passes over a part, and the next
// ones go on where it stopped (ackedPast).
func TestPassingOverALongBacklog(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone")
	const waiting = maxPassedOver + 10
	name := func(i int) string { return fmt.Sprintf("letter %05d", i) }
	letter := func(id string) {
		put(t, n.s, Item{Kind: KindEnvelope, ID: []byte(id), Address: "bob@x.test", Sender: "a@y.test", Data: []byte(id),
			Expires: n.clk.Now().Add(7 * day24).Unix()}, Quota{Total: 64 << 20}, []byte("phone"))
	}
	for i := range waiting {
		letter(name(i))
	}
	left := func() (k int) {
		if err := n.s.db.QueryRow(`SELECT COUNT(*) FROM items WHERE notice != 0`).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	for i, want := range []int{waiting - 1 - maxPassedOver, 0, 0} {
		n.ack("phone", name(waiting-1-i))
		if got := left(); got != want {
			t.Fatalf("after %d acknowledgements %d letters have a notice, want %d", i+1, got, want)
		}
	}
	// What comes later has its own.
	letter("later")
	if got := left(); got != 1 {
		t.Fatalf("%d letters have a notice, want the new one", got)
	}
}
