package office

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// asOwner sends a request signed by the identity key of an address.
func asOwner(t *testing.T, w *world, base, address string, key *dearpost.SigningKey, path string, in any) (int, dearpost.ErrorResponse) {
	t.Helper()
	var body []byte
	if in != nil {
		body = dearpost.MustMarshal(in)
	}
	req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderIdentity, address, key, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var e dearpost.ErrorResponse
	if resp.StatusCode >= 300 {
		dearpost.Unmarshal(data, &e)
	}
	return resp.StatusCode, e
}

// A person moves to an address at another post office: the devices follow,
// take what still waits at the old one for a week, contacts are led to
// the new address, and the identity key still speaks for what was left.
func TestMoveToAnotherPostOffice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test", "c.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	find := func(_ context.Context, domain string) (string, error) {
		if o := w.offices[domain]; o != nil {
			return o.base, nil
		}
		return "", errors.New("no such post office")
	}
	anna := w.user("first@a.test")
	mustMove(t, anna, "anna@a.test", client.ChangeOptions{})
	mac := another(t, w, anna)
	lost := another(t, w, anna) // a device that never comes back
	bob, carl := w.user("bob@c.test"), w.user("carl@a.test")
	anna.Discover, mac.Discover = find, find
	annaOfBob := pinned(anna)
	send1(t, bob, "anna@a.test", "Before the move", client.SendOptions{})

	here, err := anna.RegisterElsewhere(ctx, "anna@b.test", client.RegisterOptions{Prekeys: 5})
	if err != nil {
		t.Fatal(err)
	}
	if rec, err := here.Lookup(ctx, "anna@b.test"); err != nil || rec.Version != 2 || len(rec.Devices) != 3 ||
		!rec.IdentityKey.Equal(anna.Device.Identity.Public()) {
		t.Fatalf("the new record: %d devices, %v", len(rec.Devices), err)
	}
	if err := anna.LeaveFor(ctx, "anna@b.test", client.ChangeOptions{}); err != nil {
		t.Fatal(err)
	}
	// A lost answer: the same is said again, and changes nothing.
	body := dearpost.MustMarshal(dearpost.AddressChange{})
	if status, _ := postSigned(t, anna, dearpost.PathAddressChange, body); status != http.StatusGone {
		t.Fatalf("another change after leaving: %d", status)
	}

	// The Mac hears of it, goes there with the same device, and still takes
	// its letter at the old post office.
	items := inboxItems(t, mac)
	if len(items) != 2 || items[0].Envelope == nil || items[1].Address == nil || items[1].Address.Away == nil {
		t.Fatalf("the Mac: %d items", len(items))
	}
	macHere, err := mac.TakeNotice(ctx, *items[1].Address)
	if err != nil || macHere == nil || macHere.Base != w.offices["b.test"].base || macHere.Device.Address != "anna@b.test" {
		t.Fatalf("the Mac follows: %v", err)
	}
	if sl, err := mac.Device.Open(*items[0].Envelope); err != nil || sl.Letter.Body != "Before the move" {
		t.Fatalf("its letter: %v", err)
	}
	if err := mac.Ack(ctx, items...); err != nil {
		t.Fatal(err)
	}
	if _, err := macHere.UploadPrekeys(ctx, 5, true); err != nil {
		t.Fatalf("prekeys of the Mac at the new post office: %v", err)
	}

	// Everything else they are told to do at the new address.
	if _, err := anna.Send(ctx, "carl@a.test", "x", client.SendOptions{}); !errors.Is(err, client.ErrAddressLeft) {
		t.Fatalf("a letter from the address left: %v", err)
	}
	if _, err := anna.UploadPrekeys(ctx, 1, false); errCode(err) != dearpost.ErrCodeAddressMoved {
		t.Fatalf("prekeys for the address left: %v", err)
	}
	if _, err := anna.ChangeAddress(ctx, "back@a.test", client.ChangeOptions{}); err == nil {
		t.Fatal("changed again at the post office they left")
	}

	// Contacts are led there, from either post office and from each of
	// the addresses left.
	for _, c := range []*client.Client{bob, carl} {
		for _, to := range []string{"anna@a.test", "first@a.test"} {
			if env := send1(t, c, to, "After the move", client.SendOptions{ExpectedIdentity: &annaOfBob.Identity}); env.To != "anna@b.test" {
				t.Fatalf("%s to %s: sealed for %s", c.Device.Address, to, env.To)
			}
		}
	}
	if got := openAll(t, here); len(got) != 4 {
		t.Fatalf("%d letters at the new post office", len(got))
	}
	if got := readLetters(t, macHere, nil); len(got) != 4 {
		t.Fatalf("%d letters of the Mac there", len(got))
	}
	if moved, err := bob.FollowContact(ctx, annaOfBob); err != nil || !moved || annaOfBob.Address != "anna@b.test" {
		t.Fatalf("bob follows: %v %v", moved, err)
	}

	// After a week the old post office forgets the devices. The letter no
	// other device of hers took counts as delivered: two did.
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	a.Sweep(ctx)
	for _, c := range []*client.Client{anna, mac, lost} {
		if _, err := c.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
			t.Fatalf("a device the old post office forgot: %v", err)
		}
	}
	if _, err := carl.Follow(ctx, "first@a.test", nil); err != nil {
		t.Fatalf("the pointer afterwards: %v", err)
	}
	key := anna.Device.Identity
	hide := func(show bool) int {
		t.Helper()
		m, err := dearpost.NewMovePointer(key, "anna@a.test", "anna@b.test", w.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		status, _ := asOwner(t, w, a.base, "anna@a.test", key, dearpost.PathMove, dearpost.MoveRequest{Move: m, Show: show})
		return status
	}
	if s := hide(false); s != http.StatusNoContent {
		t.Fatalf("show off with the identity key: %d", s)
	}
	if _, err := carl.Lookup(ctx, "anna@a.test"); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("not shown: %v", err)
	}
	if s := hide(true); s != http.StatusNoContent {
		t.Fatalf("show on: %d", s)
	}
	// Another key, or the key for an address in use, opens nothing.
	other, _ := dearpost.NewSigningKey()
	if s, _ := asOwner(t, w, a.base, "anna@a.test", other, dearpost.PathAddressDelete, nil); s != http.StatusUnauthorized {
		t.Fatalf("another key: %d", s)
	}
	if s, _ := asOwner(t, w, a.base, "carl@a.test", carl.Device.Identity, dearpost.PathDeletionCancel, nil); s != http.StatusUnauthorized {
		t.Fatalf("the identity key of an address in use: %d", s)
	}

	// What is left there goes with the identity key too; the new address
	// stays.
	del, err := dearpost.NewAddressDeletion(key, "anna@a.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if s, e := asOwner(t, w, a.base, "anna@a.test", key, dearpost.PathAddressDelete, del); s != http.StatusAccepted {
		t.Fatalf("deletion: %d %+v", s, e)
	}
	if s, _ := asOwner(t, w, a.base, "anna@a.test", key, dearpost.PathDeletionCancel, nil); s != http.StatusNoContent {
		t.Fatalf("cancel: %d", s)
	}
	if s, _ := asOwner(t, w, a.base, "anna@a.test", key, dearpost.PathAddressDelete, del); s != http.StatusAccepted {
		t.Fatalf("deletion again: %d", s)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	for _, address := range []string{"anna@a.test", "first@a.test"} {
		var ae *client.APIError
		if _, err := carl.Lookup(ctx, address); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed || ae.Move != nil {
			t.Fatalf("%s after the deletion: %v", address, err)
		}
	}
	if _, err := bob.Lookup(ctx, "anna@b.test"); err != nil {
		t.Fatalf("the address at the other post office: %v", err)
	}
}

// Moving away is possible with no changes left, and a letter that waits for
// a person who never comes for it goes back.
func TestMoveAwayWithoutChangesLeft(t *testing.T) {
	w := newWorldCfg(t, func(c *Config) { c.MaxAddressChanges = 1 }, "a.test", "b.test")
	ctx := context.Background()
	anna, bob := w.user("first@a.test"), w.user("bob@b.test")
	anna.Discover = func(_ context.Context, domain string) (string, error) { return w.offices[domain].base, nil }
	mustMove(t, anna, "anna@a.test", client.ChangeOptions{})
	env := send1(t, bob, "anna@a.test", "Nobody takes it", client.SendOptions{})
	if _, err := anna.RegisterElsewhere(ctx, "anna@b.test", client.RegisterOptions{Prekeys: 2}); err != nil {
		t.Fatal(err)
	}
	if err := anna.LeaveFor(ctx, "anna@b.test", client.ChangeOptions{Hide: true}); err != nil {
		t.Fatalf("without changes left: %v", err)
	}
	if _, err := bob.Lookup(ctx, "anna@a.test"); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("left without a trace: %v", err)
	}
	w.clk.Advance(dearpost.EnvelopeTTL + time.Minute)
	w.offices["a.test"].Sweep(ctx)
	w.offices["b.test"].Sweep(ctx)
	back := 0
	for _, it := range inboxItems(t, bob) {
		if it.Return != nil && bytes.Equal(it.Return.EnvelopeID, env.EnvelopeID) {
			back++
		}
	}
	if back != 1 {
		t.Fatalf("%d returns of the letter nobody took", back)
	}
}
