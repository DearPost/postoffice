package office

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// Coming back from another post office to an address left here (PROTOCOL.md,
// section 6.8), with the Go client.

// findIn finds the offices of a world; a.test serves testHostedName.
func findIn(w *world) func(context.Context, string) (string, error) {
	return func(_ context.Context, domain string) (string, error) {
		if domain == testHostedName {
			domain = "a.test"
		}
		return w.offices[domain].base, nil
	}
}

// moveTo takes a person to an address at another post office and returns the
// client there.
func moveTo(t *testing.T, c *client.Client, to string, a client.Attester) *client.Client {
	t.Helper()
	ctx := context.Background()
	next, err := c.RegisterElsewhere(ctx, to, client.RegisterOptions{Prekeys: 5, Attester: a})
	if err != nil {
		t.Fatalf("register %s: %v", to, err)
	}
	if err := c.LeaveFor(ctx, to, client.ChangeOptions{}); err != nil {
		t.Fatalf("leave for %s: %v", to, err)
	}
	return next
}

// awayNotice takes the notice that the person moved to another post office.
func awayNotice(t *testing.T, c *client.Client) *client.Client {
	t.Helper()
	for _, it := range inboxItems(t, c) {
		if it.Address != nil && it.Address.Away != nil {
			next, err := c.TakeNotice(context.Background(), *it.Address)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Ack(context.Background(), it); err != nil {
				t.Fatal(err)
			}
			return next
		}
	}
	t.Fatal("no notice of a move")
	return nil
}

func TestComeBackToAnAddressLeft(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test", "c.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	app := func() client.Attester { return p.ios(w.clk, "anna-apple") }
	anna, err := w.register("anna@a.test", app(), nil)
	if err != nil {
		t.Fatal(err)
	}
	mac, lost := another(t, w, anna), another(t, w, anna)
	bob, err := w.register("bob@c.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*client.Client{anna, mac, bob} {
		c.Discover = findIn(w)
	}
	annaOfBob := pinned(anna)
	before, err := bob.Lookup(ctx, "anna@a.test")
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(2 * time.Hour)
	there := moveTo(t, anna, "anna@b.test", app())
	macThere := awayNotice(t, mac)
	w.clk.Advance(2 * time.Hour)
	// A device is lost there: it is not hers here either.
	cur, err := there.Lookup(ctx, "anna@b.test")
	if err != nil {
		t.Fatal(err)
	}
	var stay []dearpost.DeviceCertificate
	for _, d := range cur.Devices {
		if !bytes.Equal(d.DeviceID, lost.Device.ID) {
			stay = append(stay, d)
		}
	}
	rec, err := dearpost.NewRecord(there.Device.Identity, cur.Address, cur.Version+1, stay, [][]byte{lost.Device.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := there.UpdateRecord(ctx, rec); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(20 * day)
	a.Sweep(ctx)

	// Nobody else gets the name, and the person not as a new address.
	if _, err := w.register("anna@a.test", p.ios(w.clk, "other-apple"), nil); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("somebody else: %v", err)
	}
	dev, err := dearpost.NewDevice("anna@a.test", anna.Device.Identity, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	asNew := client.New(a.base, dev)
	asNew.Now = w.clk.Now
	if _, err := asNew.RegisterWith(ctx, client.RegisterOptions{Prekeys: 5, Attester: app()}); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("registered as a new address: %v", err)
	}

	home := moveTo(t, there, "anna@a.test", app())
	now, err := home.Lookup(ctx, "anna@a.test")
	if err != nil || now.Version != before.Version+1 || len(now.Devices) != 2 || !now.IsRevoked(lost.Device.ID) {
		t.Fatalf("the record: version %d after %d, %d devices, %v", now.Version, before.Version, len(now.Devices), err)
	}
	if err := before.CheckNext(now); err != nil {
		t.Fatal(err)
	}
	if s := settingsOf(t, home); left(s.AddressesLeft) != 2 || s.AddressesNext != 0 || len(s.Left) != 0 {
		t.Fatalf("settings: %+v", s)
	}
	macHome := awayNotice(t, macThere)
	if _, err := macHome.UploadPrekeys(ctx, 5, true); err != nil {
		t.Fatal(err)
	}
	// Whoever kept the old address writes to it as ever, and the history of
	// its key goes on.
	if env := send1(t, bob, "anna@a.test", "Welcome home", client.SendOptions{ExpectedIdentity: &annaOfBob.Identity}); env.To != "anna@a.test" {
		t.Fatalf("sealed for %s", env.To)
	}
	for _, c := range []*client.Client{home, macHome} {
		if got := openAll(t, c); len(got) != 1 || got[0].Letter.Body != "Welcome home" {
			t.Fatalf("%d letters", len(got))
		}
	}
	w.clk.Advance(2 * time.Hour)
	a.Sweep(ctx)
	known := kt.Owner{KnownDevice: func(id []byte) bool { return bytes.Equal(id, home.Device.ID) || bytes.Equal(id, mac.Device.ID) }}
	if evs, err := home.Monitor(ctx, known); err != nil || len(evs) != 0 {
		t.Fatalf("the history of the address: %+v %v", evs, err)
	}
	// And away again: nothing of the first time is left.
	again := moveTo(t, home, "anna.again@c.test", app())
	if rec, err := bob.Follow(ctx, "anna@a.test", &annaOfBob.Identity); err != nil || rec.Address != again.Device.Address {
		t.Fatalf("followed to %q, %v", rec.Address, err)
	}
}

// Somebody who comes back while the place they gave up is still held for
// them takes that one; otherwise they wait like for any other address, and
// a new phone comes back like the old one.
func TestComeBackUsesAPlace(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	app := func() client.Attester { return p.ios(w.clk, "anna-apple") }
	var cs []*client.Client
	for _, name := range []string{"anna", "anna.two", "anna.three"} {
		c, err := w.register(name+"@a.test", app(), nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Discover = findIn(w)
		cs = append(cs, c)
	}
	there := moveTo(t, cs[0], "anna@b.test", app())
	w.clk.Advance(2 * day)
	if s := settingsOf(t, cs[1]); left(s.AddressesLeft) != 0 || s.AddressesNext == 0 {
		t.Fatalf("two days after leaving: %+v", s)
	}
	home := moveTo(t, there, "anna@a.test", app())
	if s := settingsOf(t, home); left(s.AddressesLeft) != 0 || s.AddressesNext != 0 {
		t.Fatalf("back in the place that was held: %+v", s)
	}
	w.clk.Advance(2 * time.Hour)

	// Away again, longer, and another address takes the place.
	// A new address there meets the device it still knows; the one she left
	// there is hers.
	if _, err := home.RegisterElsewhere(ctx, "anna.new@b.test", client.RegisterOptions{Prekeys: 5, Attester: app()}); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("another address there: %v", err)
	}
	there = moveTo(t, home, "anna@b.test", app())
	w.clk.Advance(8 * day)
	a.Sweep(ctx)
	if _, err := w.register("anna.four@a.test", app(), nil); err != nil {
		t.Fatal(err)
	}
	del, err := cs[1].DeleteAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Her phone is new since.
	phone := another(t, w, there)
	phone.Discover = findIn(w)
	w.clk.Advance(2 * day)
	if _, err := phone.RegisterElsewhere(ctx, "anna@a.test", client.RegisterOptions{Prekeys: 5, Attester: app()}); errCode(err) != dearpost.ErrCodeAccountLimit || !untilOf(err).Equal(del.PlaceAt) {
		t.Fatalf("with no place left: %v, until %v, not %v", err, untilOf(err), del.PlaceAt)
	}
	w.clk.Advance(del.PlaceAt.Sub(w.clk.Now()) + time.Second)
	a.Sweep(ctx)
	home = moveTo(t, phone, "anna@a.test", app())
	send1(t, cs[2], "anna@a.test", "To the new phone", client.SendOptions{})
	if got := openAll(t, home); len(got) != 1 {
		t.Fatalf("%d letters on the new phone", len(got))
	}
}

// Only the key that acts for the person brings an address back, also one
// they left before the last, and not while a deletion waits.
func TestWhoComesBack(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	anna, bob := w.user("first@a.test"), w.user("bob@a.test")
	anna.Discover = findIn(w)
	mustMove(t, anna, "anna@a.test", client.ChangeOptions{})
	mac := another(t, w, anna)
	// While she has an address here, a change takes the other one back.
	w.clk.Advance(2 * time.Hour)
	dev, err := anna.Device.At("first@a.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	c := client.New(anna.Base, dev)
	c.Now = w.clk.Now
	if _, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2}); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("registered beside her address: %v", err)
	}
	send1(t, bob, "anna@a.test", "Before she left", client.SendOptions{})
	there := moveTo(t, anna, "anna@b.test", nil)

	key := anna.Device.Identity
	del, err := dearpost.NewAddressDeletion(key, "anna@a.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	asOwner(t, w, anna.Base, "anna@a.test", key, dearpost.PathAddressDelete, del)
	if _, err := there.RegisterElsewhere(ctx, "first@a.test", client.RegisterOptions{Prekeys: 2}); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("while a deletion waits: %v", err)
	}
	asOwner(t, w, anna.Base, "anna@a.test", key, dearpost.PathDeletionCancel, nil)

	// Back to the first one within the week: the letter that waits for the
	// phone goes back to be sealed again, and the other address leads here.
	home := moveTo(t, there, "first@a.test", nil)
	if s := settingsOf(t, home); len(s.Left) != 1 || s.Left[0].Address != "anna@a.test" {
		t.Fatalf("addresses left: %+v", s.Left)
	}
	if err := home.RenewMoves(ctx); err != nil {
		t.Fatal(err)
	}
	if rec, err := bob.Follow(ctx, "anna@a.test", nil); err != nil || rec.Address != "first@a.test" || rec.Version != 3 {
		t.Fatalf("the other address leads to %q (version %d), %v", rec.Address, rec.Version, err)
	}
	if _, err := mac.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized && err != nil {
		t.Fatalf("the Mac: %v", err)
	}
	send1(t, bob, "first@a.test", "She is back", client.SendOptions{})
	if got := openAll(t, home); len(got) != 1 {
		t.Fatalf("%d letters", len(got))
	}
}

// TestComeBackWithAGrant: at a post office that is closed, or beyond the
// limits, the operator's grant lets in whoever left the address, and nobody
// else.
func TestComeBackWithAGrant(t *testing.T) {
	ctx := context.Background()
	grant := func(t *testing.T, w *world, address string, beyond bool) ([]byte, error) {
		t.Helper()
		return GrantName(ctx, w.offices["a.test"].cfg.DataDir, address, beyond, w.clk.Now().Add(day))
	}
	t.Run("closed", func(t *testing.T) {
		w := newWorld(t, 64<<20, "a.test", "b.test")
		anna, bob := w.user("anna@a.test"), w.user("bob@a.test")
		anna.Discover = findIn(w)
		if _, err := grant(t, w, "anna@a.test", false); err == nil {
			t.Fatal("a grant of an address in use")
		}
		there := moveTo(t, anna, "anna@b.test", nil)
		w.restart("a.test", func(c *Config) { c.Registration = RegistrationClosed })
		w.clk.Advance(2 * time.Hour)
		if _, err := there.RegisterElsewhere(ctx, "anna@a.test", client.RegisterOptions{Prekeys: 2}); errCode(err) != dearpost.ErrCodeForbidden {
			t.Fatalf("without a grant: %v", err)
		}
		code, err := grant(t, w, "anna@a.test", false)
		if err != nil {
			t.Fatal(err)
		}
		// The code is worth nothing to somebody without her key, and stays.
		stranger := w.newClient("anna@a.test")
		if _, err := stranger.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Grant: code}); errCode(err) != dearpost.ErrCodeNameTaken {
			t.Fatalf("somebody else with the code: %v", err)
		}
		home, err := there.RegisterElsewhere(ctx, "anna@a.test", client.RegisterOptions{Prekeys: 5, Grant: code})
		if err != nil {
			t.Fatalf("with the grant: %v", err)
		}
		send1(t, bob, "anna@a.test", "She is back", client.SendOptions{})
		if got := openAll(t, home); len(got) != 1 {
			t.Fatalf("%d letters", len(got))
		}
		// Once.
		if err := there.LeaveFor(ctx, "anna@a.test", client.ChangeOptions{}); err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(2 * time.Hour)
		home.Discover = findIn(w)
		there = moveTo(t, home, "anna@b.test", nil)
		if _, err := there.RegisterElsewhere(ctx, "anna@a.test", client.RegisterOptions{Prekeys: 2, Grant: code}); errCode(err) != dearpost.ErrCodeForbidden {
			t.Fatalf("with a grant that was used: %v", err)
		}
	})
	t.Run("beyond the limits", func(t *testing.T) {
		w, p := newAttestedWorld(t, 3, "a.test", "b.test")
		// Her phone before the one she has now: on that one she registers
		// three times at once below, all in one month whatever the date.
		old := func() *iosApp {
			a := p.ios(w.clk, "anna-apple")
			a.deviceToken = []byte("dc-old-phone")
			return a
		}
		anna, err := w.register("anna@a.test", old(), nil)
		if err != nil {
			t.Fatal(err)
		}
		anna.Discover = findIn(w)
		there := moveTo(t, anna, "anna@b.test", old())
		w.clk.Advance(8 * day)
		w.offices["a.test"].Sweep(ctx)
		var other *client.Client
		for _, name := range []string{"anna.two", "anna.three", "anna.four"} {
			if other, err = w.register(name+"@a.test", p.ios(w.clk, "anna-apple"), nil); err != nil {
				t.Fatal(err)
			}
		}
		back := func(code []byte) (*client.Client, error) {
			// The phone has registered as often as it may this month, too.
			return there.RegisterElsewhere(ctx, "anna@a.test", client.RegisterOptions{Prekeys: 5, Attester: p.ios(w.clk, "anna-apple"), Grant: code})
		}
		code, err := grant(t, w, "anna@a.test", false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := back(code); errCode(err) != dearpost.ErrCodeDeviceLimit {
			t.Fatalf("with a grant of the name only: %v", err)
		}
		if code, err = grant(t, w, "anna@a.test", true); err != nil {
			t.Fatal(err)
		}
		home, err := back(code)
		if err != nil {
			t.Fatalf("with a grant beyond the limits: %v", err)
		}
		if err := there.LeaveFor(ctx, "anna@a.test", client.ChangeOptions{}); err != nil {
			t.Fatal(err)
		}
		// It holds no place: with one of the others deleted there is room
		// for one more.
		if s := settingsOf(t, home); left(s.AddressesLeft) != 0 {
			t.Fatalf("settings: %+v", s)
		}
		del, err := other.DeleteAddress(ctx)
		if err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(del.PlaceAt.Sub(w.clk.Now()) + time.Second)
		w.offices["a.test"].Sweep(ctx)
		if s := settingsOf(t, home); left(s.AddressesLeft) != 1 {
			t.Fatalf("after a deletion: %+v", s)
		}
	})
}
