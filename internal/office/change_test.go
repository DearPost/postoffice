package office

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// Changing and deleting an address with the Go client, between two post
// offices (PROTOCOL.md, sections 6.8 and 6.9).

// another returns a client for one more device of a person.
func another(t *testing.T, w *world, c *client.Client) *client.Client {
	t.Helper()
	n := client.New(c.Base, addDevice(t, c, w.clk.Now()))
	n.Now = w.clk.Now
	if _, err := n.UploadPrekeys(context.Background(), 10, true); err != nil {
		t.Fatal(err)
	}
	return n
}

// pinned is the contact a client keeps for another.
func pinned(c *client.Client) *client.Contact {
	return &client.Contact{Address: c.Device.Address, Identity: c.Device.Identity.Public()}
}

// readLetters opens what waits for a client, keeps the acceptances for
// the contact who wrote, and lets the contact follow.
func readLetters(t *testing.T, c *client.Client, from *client.Contact) []dearpost.SignedLetter {
	t.Helper()
	ctx := context.Background()
	var out []dearpost.SignedLetter
	for _, it := range inboxItems(t, c) {
		if it.Envelope == nil {
			continue
		}
		var known []string
		var held []dearpost.Acceptance
		if from != nil {
			known, held = append([]string{from.Address}, from.Former...), from.Acceptances
		}
		sl, kept, err := c.OpenLetter(it, held, known...)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if from != nil {
			mine, err := c.FromContact(ctx, from, sl)
			if err != nil {
				t.Fatalf("from a contact: %v", err)
			}
			if mine {
				from.Acceptances = kept
			}
		}
		out = append(out, sl)
		if err := c.Ack(ctx, it); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// takeNotices applies the notices about the address that wait for a device.
func takeNotices(t *testing.T, c *client.Client) []dearpost.AddressNotice {
	t.Helper()
	ctx := context.Background()
	var out []dearpost.AddressNotice
	for _, it := range inboxItems(t, c) {
		if it.Address == nil {
			continue
		}
		if _, err := c.TakeNotice(ctx, *it.Address); err != nil {
			t.Fatalf("notice: %v", err)
		}
		out = append(out, *it.Address)
		if err := c.Ack(ctx, it); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func changesLeft(t *testing.T, c *client.Client) (uint64, []dearpost.LeftAddress) {
	t.Helper()
	_, s, err := c.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.ChangesLeft == nil {
		t.Fatal("no changes_left")
	}
	return *s.ChangesLeft, s.Left
}

func mustMove(t *testing.T, c *client.Client, to string, opt client.ChangeOptions) {
	t.Helper()
	rec, err := c.ChangeAddress(context.Background(), to, opt)
	if err != nil {
		t.Fatalf("change to %s: %v", to, err)
	}
	if rec.Address != to || c.Device.Address != to {
		t.Fatalf("changed to %s, device has %s", rec.Address, c.Device.Address)
	}
}

func send1(t *testing.T, c *client.Client, to, body string, opt client.SendOptions) dearpost.Envelope {
	t.Helper()
	env, err := c.Send(context.Background(), to, body, opt)
	if err != nil {
		t.Fatalf("%s to %s: %v", c.Device.Address, to, err)
	}
	return env
}

func TestAPersonAndTheirContactsThroughChangesAndDeletion(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	a, b := w.offices["a.test"], w.offices["b.test"]
	anna := w.user("anna@a.test")
	mac := another(t, w, anna)
	bob, dora := w.user("bob@b.test"), w.user("dora@b.test")
	carl := w.user("carl@a.test")
	annaOfBob, annaOfCarl, annaOfDora := pinned(anna), pinned(anna), pinned(anna)

	// Everybody writes, and one letter waits for the Mac.
	for _, c := range []*client.Client{bob, carl, dora} {
		send1(t, c, "anna@a.test", "Dear Anna, "+c.Device.Address, client.SendOptions{})
	}
	if got := openAll(t, anna); len(got) != 3 {
		t.Fatalf("anna has %d letters", len(got))
	}
	for _, x := range []struct {
		c *client.Client
		k *client.Contact
	}{{bob, annaOfBob}, {carl, annaOfCarl}, {dora, annaOfDora}} {
		send1(t, anna, x.c.Device.Address, "Dear "+x.c.Device.Address, client.SendOptions{})
		if got := readLetters(t, x.c, x.k); len(got) != 1 || len(x.k.Acceptances) == 0 || x.k.Address != "anna@a.test" {
			t.Fatalf("%s: %d letters, contact %+v", x.c.Device.Address, len(got), x.k)
		}
	}
	if n, left := changesLeft(t, anna); n != 3 || len(left) != 0 {
		t.Fatalf("before the first change: %d left, %v", n, left)
	}

	// ----- the first change -----
	mustMove(t, anna, "anna.new@a.test", client.ChangeOptions{})
	w.clk.Advance(2 * time.Hour)
	if n, left := changesLeft(t, anna); n != 2 || !slices.Equal(left, []dearpost.LeftAddress{{Address: "anna@a.test", Show: true}}) {
		t.Fatalf("after it: %d left, %v", n, left)
	}
	// The Mac hears of it at once and has her letters still.
	if n := takeNotices(t, mac); len(n) != 1 || n[0].Changed == nil || mac.Device.Address != "anna.new@a.test" {
		t.Fatalf("the Mac: %+v, at %s", n, mac.Device.Address)
	}
	if got := openAll(t, mac); len(got) != 3 || got[0].Letter.To != "anna@a.test" {
		t.Fatalf("letters of the Mac: %d", len(got))
	}
	// Its history check of the new address finds nothing that is not hers.
	for _, c := range []*client.Client{anna, mac} {
		evs, err := c.Monitor(ctx, kt.Owner{KnownDevice: func(id []byte) bool { return bytes.Equal(id, anna.Device.ID) || bytes.Equal(id, mac.Device.ID) }})
		if err != nil || len(evs) != 0 {
			t.Fatalf("history of the new address: %+v %v", evs, err)
		}
	}

	// Bob follows by the pointer, writing to the address he knows; his
	// letter is a reply still, at both post offices.
	env := send1(t, bob, annaOfBob.Address, "Did you move?", client.SendOptions{ExpectedIdentity: &annaOfBob.Identity, Acceptances: annaOfBob.Acceptances})
	if env.To != "anna.new@a.test" {
		t.Fatalf("sealed for %s", env.To)
	}
	if moved, err := bob.FollowContact(ctx, annaOfBob); err != nil || !moved || annaOfBob.Address != "anna.new@a.test" || annaOfBob.Former[0] != "anna@a.test" {
		t.Fatalf("bob follows: %v %v %+v", moved, err, annaOfBob)
	}
	// Carl follows by a letter she writes, Dora by a notice.
	send1(t, anna, "carl@a.test", "From my new address.", client.SendOptions{})
	if got := readLetters(t, carl, annaOfCarl); len(got) != 1 || got[0].Letter.From != "anna.new@a.test" || annaOfCarl.Address != "anna.new@a.test" {
		t.Fatalf("carl: %d letters, contact at %s", len(got), annaOfCarl.Address)
	}
	if _, err := anna.SendMoveNotice(ctx, pinned(dora)); err != nil {
		t.Fatalf("notice: %v", err)
	}
	if got := readLetters(t, dora, annaOfDora); len(got) != 1 || got[0].Letter.Type != dearpost.LetterTypeMove || got[0].Letter.MovedFrom != "anna@a.test" || annaOfDora.Address != "anna.new@a.test" {
		t.Fatalf("dora: %d letters, contact at %s", len(got), annaOfDora.Address)
	}
	for _, c := range []*client.Client{anna, mac} {
		if got := openAll(t, c); len(got) != 1 || got[0].Letter.Body != "Did you move?" {
			t.Fatalf("bob's letter: %d", len(got))
		}
	}

	// ----- back, and on again -----
	mustMove(t, anna, "anna@a.test", client.ChangeOptions{})
	if rec, err := bob.Lookup(ctx, "anna@a.test"); err != nil || rec.Version != 2+1 { // the Mac was version 2
		t.Fatalf("taken back: version %d, %v", rec.Version, err)
	}
	if env := send1(t, bob, annaOfBob.Address, "Back?", client.SendOptions{ExpectedIdentity: &annaOfBob.Identity, Acceptances: annaOfBob.Acceptances}); env.To != "anna@a.test" {
		t.Fatalf("sealed for %s", env.To)
	}
	if moved, err := bob.FollowContact(ctx, annaOfBob); err != nil || !moved || annaOfBob.Address != "anna@a.test" {
		t.Fatalf("bob follows back: %v %v", moved, err)
	}
	mustMove(t, anna, "a.last@a.test", client.ChangeOptions{})
	if n, left := changesLeft(t, anna); n != 1 || len(left) != 2 || !left[0].Show || !left[1].Show {
		t.Fatalf("after two new names and one taken back: %d left, %v", n, left)
	}
	// Both addresses point to the current one, not to each other.
	for _, old := range []string{"anna@a.test", "anna.new@a.test"} {
		var ae *client.APIError
		_, err := bob.Lookup(ctx, old)
		if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressMoved || ae.Move.To != "a.last@a.test" {
			t.Fatalf("%s: %v", old, err)
		}
	}
	// The notices collapse into where she is now.
	if n := takeNotices(t, mac); len(n) != 2 || mac.Device.Address != "a.last@a.test" {
		t.Fatalf("the Mac: %d notices, at %s", len(n), mac.Device.Address)
	}
	if got := readLetters(t, mac, nil); len(got) != 1 {
		t.Fatalf("the Mac has %d letters", len(got))
	}
	readLetters(t, anna, nil)

	// ----- not shown -----
	if err := mac.SetMove(ctx, "anna@a.test", false); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Send(ctx, "anna@a.test", "Where?", client.SendOptions{ExpectedIdentity: &annaOfBob.Identity}); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("letter to an address not shown: %v", err)
	}
	if _, left := changesLeft(t, anna); left[0].Address != "anna@a.test" || left[0].Show || !left[1].Show {
		t.Fatalf("left: %v", left)
	}
	// Her own devices still learn where it leads.
	if _, err := mac.Lookup(ctx, "anna@a.test"); errCode(err) != dearpost.ErrCodeAddressMoved {
		t.Fatalf("own lookup of it: %v", err)
	}
	if err := anna.SetMove(ctx, "anna@a.test", true); err != nil {
		t.Fatal(err)
	}
	if rec, err := bob.Follow(ctx, "anna@a.test", &annaOfBob.Identity); err != nil || rec.Address != "a.last@a.test" {
		t.Fatalf("shown again: %s %v", rec.Address, err)
	}

	// ----- deletion -----
	del, err := anna.DeleteAddress(ctx)
	at := del.At
	if err != nil || at.Sub(w.clk.Now()).Round(time.Minute) != 7*24*time.Hour {
		t.Fatalf("deletion at %v, %v", at, err)
	}
	if n := takeNotices(t, mac); len(n) != 1 || n[0].DeletesAt != uint64(at.Unix()) {
		t.Fatalf("the Mac: %+v", n)
	}
	if _, s, err := mac.Settings(ctx); err != nil || s.DeletesAt != uint64(at.Unix()) {
		t.Fatalf("settings: %+v %v", s, err)
	}
	if _, err := anna.ChangeAddress(ctx, "anna@a.test", client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeChangeLimit && errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("change with a deletion waiting: %v", err)
	}
	if err := mac.CancelDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mac.CancelDeletion(ctx); err != nil {
		t.Fatalf("cancel again: %v", err)
	}
	if n := takeNotices(t, anna); len(n) != 1 || !n[0].Kept {
		t.Fatalf("the phone: %+v", n)
	}
	w.clk.Advance(8 * 24 * time.Hour)
	a.Sweep(ctx)
	if _, err := bob.Lookup(ctx, "a.last@a.test"); err != nil {
		t.Fatalf("deleted after the cancel: %v", err)
	}
	if del, err = anna.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(6 * 24 * time.Hour)
	a.Sweep(ctx)
	if again, err := mac.DeleteAddress(ctx); err != nil || again != del {
		t.Fatalf("asked again: %v, was %v, %v", again, del, err)
	}
	// Until then she writes and gets letters as before.
	for _, c := range []*client.Client{anna, mac} {
		if _, err := c.UploadPrekeys(ctx, 5, true); err != nil {
			t.Fatal(err)
		}
	}
	var waiting [][]byte
	for _, to := range []string{"a.last@a.test", "anna@a.test"} {
		waiting = append(waiting, send1(t, bob, to, "One more.", client.SendOptions{ExpectedIdentity: &annaOfBob.Identity}).EnvelopeID)
	}
	w.clk.Advance(24*time.Hour + time.Minute)
	a.Sweep(ctx)
	b.Sweep(ctx)
	var closed dearpost.ErrorResponse
	for _, address := range []string{"a.last@a.test", "anna@a.test", "anna.new@a.test"} {
		var ae *client.APIError
		_, err := bob.Lookup(ctx, address)
		if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed || ae.Move != nil || ae.Record != nil {
			t.Fatalf("%s after the deletion: %v", address, err)
		}
		if _, err := carl.Send(ctx, address, "Hello?", client.SendOptions{}); errCode(err) != dearpost.ErrCodeAddressClosed {
			t.Fatalf("letter to %s after the deletion: %v", address, err)
		}
		closed = dearpost.ErrorResponse{Error: ae.Code, Message: ae.Message}
	}
	if closed.Message == "" {
		t.Fatal("no answer to compare")
	}
	back := 0
	for _, it := range inboxItems(t, bob) {
		if it.Return != nil && it.Return.Reason == dearpost.ReturnClosed && slices.ContainsFunc(waiting, func(id []byte) bool { return bytes.Equal(id, it.Return.EnvelopeID) }) {
			back++
		}
	}
	if back != 2 {
		t.Fatalf("%d of 2 waiting letters came back as closed", back)
	}
	for _, c := range []*client.Client{anna, mac} {
		if _, err := c.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
			t.Fatalf("a device of the deleted address: %v", err)
		}
	}
	for _, address := range []string{"a.last@a.test", "anna@a.test"} {
		d, _ := dearpost.NewDevice(address, nil, w.clk.Now())
		c := client.New(a.base, d)
		c.Now = w.clk.Now
		if _, err := c.Register(ctx, 1); errCode(err) != dearpost.ErrCodeNameTaken {
			t.Fatalf("%s registered again: %v", address, err)
		}
	}
}
