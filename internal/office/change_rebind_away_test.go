package office

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// TestReplacedKeyActsForNobodyAfterLeaving: after a rebind replaced the
// identity key and the person left for another post office, the replaced
// key still stands in the last record of an address left before the
// rebind. It may neither point that address elsewhere nor delete the
// person (PROTOCOL.md 6.8: such a pointer "can no longer be changed, only
// deleted with the rest"); the key that replaced it still may.
func TestReplacedKeyActsForNobodyAfterLeaving(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test", "c.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	find := func(_ context.Context, domain string) (string, error) {
		if o := w.offices[domain]; o != nil {
			return o.base, nil
		}
		return "", errors.New("no such post office")
	}
	anna, err := w.register("first@a.test", p.ios(w.clk, "anna-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	k1 := anna.Device.Identity
	w.clk.Advance(2 * time.Hour)
	mustMove(t, anna, "anna@a.test", client.ChangeOptions{})
	w.clk.Advance(2 * time.Hour)

	// The phone is lost; the person rebinds the address to a new key.
	phone := w.newClient("anna@a.test")
	if _, err := phone.Rebind(ctx, p.ios(w.clk, "anna-apple"), 5); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	w.clk.Advance(dearpost.RebindHold + time.Minute)
	a.Sweep(ctx)
	if _, err := phone.CompleteRebind(ctx); err != nil {
		t.Fatalf("complete: %v", err)
	}
	k2 := phone.Device.Identity
	w.clk.Advance(2 * time.Hour)
	// The person leaves for b.test, and a.test forgets the devices a week
	// later.
	phone.Discover = find
	if _, err := phone.RegisterElsewhere(ctx, "anna@b.test", client.RegisterOptions{Prekeys: 5, Attester: p.ios(w.clk, "anna-apple")}); err != nil {
		t.Fatalf("register elsewhere: %v", err)
	}
	if err := phone.LeaveFor(ctx, "anna@b.test", client.ChangeOptions{}); err != nil {
		t.Fatalf("leave: %v", err)
	}
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	a.Sweep(ctx)
	carl, err := w.register("carl@c.test", p.ios(w.clk, "carl-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	carl.Discover = find
	follows := func(when string) {
		t.Helper()
		if rec, err := carl.Follow(ctx, "anna@a.test", nil); err != nil || rec.Address != "anna@b.test" {
			t.Fatalf("%s: anna@a.test leads to %q, %v", when, rec.Address, err)
		}
	}
	follows("before")

	// Whoever holds the replaced key, the lost phone, signs for the
	// address left under it.
	w.clk.Advance(2 * time.Hour)
	m, err := dearpost.NewMovePointer(k1, "first@a.test", "thief@c.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status, e := asOwner(t, w, a.base, "first@a.test", k1, dearpost.PathMove, dearpost.MoveRequest{Move: m, Show: true}); status != http.StatusUnauthorized {
		t.Fatalf("the replaced key points the address elsewhere: %d %+v", status, e)
	}
	del, err := dearpost.NewAddressDeletion(k1, "first@a.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status, e := asOwner(t, w, a.base, "first@a.test", k1, dearpost.PathAddressDelete, del); status != http.StatusUnauthorized {
		t.Fatalf("the replaced key asks to delete the person: %d %+v", status, e)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	follows("after the replaced key tried")

	// The key that replaced it cannot change that pointer either, but it
	// deletes the person, the addresses left before the rebind with them.
	m2, err := dearpost.NewMovePointer(k2, "first@a.test", "anna@b.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status, e := asOwner(t, w, a.base, "anna@a.test", k2, dearpost.PathMove, dearpost.MoveRequest{Move: m2, Show: false}); status != http.StatusConflict {
		t.Fatalf("the pointer of an address left before the rebind changed: %d %+v", status, e)
	}
	del2, err := dearpost.NewAddressDeletion(k2, "anna@a.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if status, e := asOwner(t, w, a.base, "anna@a.test", k2, dearpost.PathAddressDelete, del2); status != http.StatusAccepted {
		t.Fatalf("the person asks to delete: %d %+v", status, e)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	for _, address := range []string{"first@a.test", "anna@a.test"} {
		if gone, err := a.store.Deleted(ctx, address); err != nil || !gone {
			t.Errorf("%s is not deleted: %v", address, err)
		}
	}
}
