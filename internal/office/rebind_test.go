package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

func inboxItems(t *testing.T, c *client.Client) []dearpost.InboxItem {
	t.Helper()
	items, err := c.Inbox(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func letterBodies(t *testing.T, c *client.Client, items []dearpost.InboxItem) []string {
	t.Helper()
	var out []string
	for _, it := range items {
		if it.Envelope == nil {
			continue
		}
		sl, err := c.Device.Open(*it.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, sl.Letter.Body)
	}
	return out
}

func TestRebindAfterLosingEverything(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test")
	ctx := context.Background()
	alice, err := w.register("alice@a.test", p.ios(w.clk, "alice-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := w.register("bob@b.test", p.android(w.clk, "bob-google", "bob-phone"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Send(ctx, "alice@a.test", "hello 1", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	items := inboxItems(t, alice)
	if got := letterBodies(t, alice, items); len(got) != 1 || got[0] != "hello 1" {
		t.Fatalf("before the rebind: %v", got)
	}
	alice.Ack(ctx, items...)

	// Someone else's account cannot rebind the address.
	thief := w.newClient("alice@a.test")
	if _, err := thief.Rebind(ctx, p.ios(w.clk, "thief-apple"), 5); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("rebind by another account: %v", err)
	}

	// Alice lost every device. On a new phone she signs in with the same
	// Apple account and rebinds the address to a new identity.
	newAlice := w.newClient("alice@a.test")
	rec, err := newAlice.Rebind(ctx, p.ios(w.clk, "alice-apple"), 10)
	if err != nil {
		t.Fatalf("rebind: %v", err)
	}
	if rec.Rebind == nil || rec.Version != 2 || !rec.IdentityKey.Equal(newAlice.Device.Identity.Public()) {
		t.Fatalf("rebind record: %+v", rec)
	}
	start := w.clk.Now()
	if rec.Rebind.ActiveFrom < uint64(start.Add(dearpost.RebindHold).Unix()) {
		t.Fatal("the hold is shorter than 7 days")
	}

	// The old device hears about it at once.
	items = inboxItems(t, alice)
	if len(items) != 1 || items[0].Rebind == nil ||
		!bytes.Equal(items[0].Rebind.IdentityFingerprint, newAlice.Device.Identity.Public().Fingerprint()) ||
		items[0].Rebind.ActiveFrom != rec.Rebind.ActiveFrom {
		t.Fatalf("alert: %+v", items)
	}
	if err := alice.Ack(ctx, items...); err != nil {
		t.Fatal(err)
	}

	// One rebind at a time.
	if _, err := w.newClient("alice@a.test").Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("second rebind on hold: %v", err)
	}
	// The record cannot change during the hold, except by a cancel.
	if err := alice.UpdateRecord(ctx, rec); errCode(err) != dearpost.ErrCodeBadRequest {
		t.Fatalf("upload of a rebind record: %v", err)
	}

	// The new device waits: it may prepare, not act.
	if items := inboxItems(t, newAlice); len(items) != 0 {
		t.Fatalf("new device got items on hold: %v", items)
	}
	if _, err := newAlice.UploadPrekeys(ctx, 5, false); err != nil {
		t.Fatalf("prekeys on hold: %v", err)
	}
	if _, err := newAlice.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("own record on hold: %v", err)
	}
	// A letter written now waits on the phone until the hold ends.
	var we *client.WaitingError
	if _, err := newAlice.Send(ctx, "bob@b.test", "too early", client.SendOptions{}); !errors.As(err, &we) ||
		we.ActiveFrom.Unix() != int64(rec.Rebind.ActiveFrom) || len(newAlice.Waiting) != 1 {
		t.Fatalf("send on hold: %v, waiting %d", err, len(newAlice.Waiting))
	}
	if _, err := newAlice.Lookup(ctx, "bob@b.test"); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("lookup on hold: %v", err)
	}

	// Letters during the hold still go to the old device.
	if _, err := bob.Send(ctx, "alice@a.test", "hello 2", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	items = inboxItems(t, alice)
	if got := letterBodies(t, alice, items); len(got) != 1 || got[0] != "hello 2" {
		t.Fatalf("during the hold: %v", got)
	}
	alice.Ack(ctx, items...)
	if _, err := alice.Send(ctx, "bob@b.test", "still me", client.SendOptions{}); err != nil {
		t.Fatalf("old device sends during the hold: %v", err)
	}
	// A letter nobody picks up before the hold ends goes back to Bob; the
	// new identity never sees it.
	w.clk.Advance(3 * 24 * time.Hour)
	late, err := bob.Send(ctx, "alice@a.test", "hello 3", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	openAll(t, bob)
	// Bob seals a letter for the old devices now and sends it only after
	// the hold.
	oldBundle, err := bob.Claim(ctx, "alice@a.test")
	if err != nil {
		t.Fatal(err)
	}
	stale, err := dearpost.Seal(dearpost.SealOptions{
		Letter:     dearpost.Letter{Type: dearpost.LetterTypeLetter, From: "bob@b.test", To: "alice@a.test", Written: uint64(w.clk.Now().Unix()), Body: "sealed early"},
		SenderCert: bob.Device.Cert, SenderKey: bob.Device.Key,
		Recipient: oldBundle.Record, Prekeys: oldBundle.Prekeys, Now: w.clk.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}

	w.clk.Advance(4*24*time.Hour + time.Minute)
	w.offices["a.test"].Sweep(ctx)

	var returned bool
	for _, it := range inboxItems(t, bob) {
		if it.Return != nil && bytes.Equal(it.Return.EnvelopeID, late.EnvelopeID) {
			returned = true
		}
	}
	if !returned {
		t.Fatal("the letter waiting for the old device was not returned")
	}
	if _, err := alice.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
		t.Fatalf("old device after the hold: %v", err)
	}
	// The letter sealed for the old devices cannot be opened by the new
	// one: it is refused, and Bob's app seals it again for the new record.
	if err := bob.Post(ctx, stale); errCode(err) != dearpost.ErrCodeStaleRecord {
		t.Fatalf("envelope for retired devices: %v", err)
	}
	if got := letterBodies(t, newAlice, inboxItems(t, newAlice)); len(got) != 0 {
		t.Fatalf("new identity got letters sealed to the old one: %v", got)
	}

	// The new identity is now the address.
	if _, err := newAlice.Send(ctx, "bob@b.test", "it is me, new phone", client.SendOptions{}); err != nil {
		t.Fatalf("send after the hold: %v", err)
	}
	clean, err := newAlice.CompleteRebind(ctx)
	if err != nil || clean.Rebind != nil || clean.Version != 3 {
		t.Fatalf("clean record: %+v %v", clean, err)
	}
	if _, err := bob.Send(ctx, "alice@a.test", "hello 4", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := letterBodies(t, newAlice, inboxItems(t, newAlice)); len(got) != 1 || got[0] != "hello 4" {
		t.Fatalf("after the rebind: %v", got)
	}
}

func TestRebindCancel(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	alice, err := w.register("alice@a.test", p.ios(w.clk, "alice-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	phone := tcpStream(t, w.offices["a.test"], alice)
	if v := nextRecord(t, phone); v != 1 {
		t.Fatalf("alice's record is version %d", v)
	}
	if _, _, err := phone.Read(ctx); err != nil { // inbox-sent
		t.Fatal(err)
	}
	// Someone who took over Alice's Apple account starts a rebind.
	thief := w.newClient("alice@a.test")
	if _, err := thief.Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); err != nil {
		t.Fatal(err)
	}
	// An open stream tells the change of the record, as any other; the
	// device on hold hears the version when it opens its own.
	if v := nextRecord(t, phone); v != 2 {
		t.Fatalf("alice's stream told version %d of the rebind, want 2", v)
	}
	if v := nextRecord(t, tcpStream(t, w.offices["a.test"], thief)); v != 2 {
		t.Fatalf("the device on hold heard of version %d, want 2", v)
	}
	// The thief's device cannot cancel or change anything.
	cur, err := thief.Lookup(ctx, "alice@a.test")
	if err != nil {
		t.Fatal(err)
	}
	forged, _ := dearpost.NewRecord(thief.Device.Identity, "alice@a.test", cur.Version+1, cur.Devices, nil)
	if st := signedPost(t, thief, "/v0/rebind/cancel", forged); st != http.StatusForbidden {
		t.Fatalf("cancel by the new identity: %d", st)
	}
	if err := thief.UpdateRecord(ctx, forged); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("record update on hold: %v", err)
	}
	// Alice's phone still works and cancels at once.
	rec, err := alice.CancelRebind(ctx)
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if rec.Rebind != nil || rec.Version != 3 || !rec.IdentityKey.Equal(alice.Device.Identity.Public()) {
		t.Fatalf("cancel record: %+v", rec)
	}
	if v := nextRecord(t, phone); v != 3 {
		t.Fatalf("alice's stream told version %d of the cancel, want 3", v)
	}
	if _, err := thief.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
		t.Fatalf("thief's device after the cancel: %v", err)
	}
	// The thief cannot start again right away.
	if _, err := w.newClient("alice@a.test").Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); errCode(err) != dearpost.ErrCodeRateLimited {
		t.Fatalf("rebind after a cancel: %v", err)
	}
	// Alice keeps working normally.
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Send(ctx, "alice@a.test", "still yours", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := letterBodies(t, alice, inboxItems(t, alice)); len(got) != 1 {
		t.Fatalf("after the cancel: %v", got)
	}
	// After the cooldown a rebind may be asked again, and the sweep
	// finishing an old cancelled rebind changes nothing.
	w.clk.Advance(dearpost.RebindHold + time.Second)
	w.offices["a.test"].Sweep(ctx)
	if _, err := alice.Inbox(ctx); err != nil {
		t.Fatalf("sweep touched a cancelled rebind: %v", err)
	}
	if _, err := w.newClient("alice@a.test").Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); err != nil {
		t.Fatalf("rebind after the cooldown: %v", err)
	}
}

// TestRebindRefusedBeforeProviders: rebinds the office can refuse on its
// own never cost a call to Google.
func TestRebindRefusedBeforeProviders(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	app := func() *androidApp { return p.android(w.clk, "alice-google", "pixel-A") }
	alice, err := w.register("alice@a.test", app(), nil)
	if err != nil {
		t.Fatal(err)
	}
	decodes := p.play.Decodes()
	if _, err := alice.Rebind(ctx, app(), 5); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("rebind to the same identity: %v", err)
	}
	if p.play.Decodes() != decodes {
		t.Fatal("Google asked about a rebind to the same identity")
	}
	if _, err := w.newClient("alice@a.test").Rebind(ctx, app(), 5); err != nil {
		t.Fatal(err)
	}
	decodes = p.play.Decodes()
	if _, err := w.newClient("alice@a.test").Rebind(ctx, app(), 5); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("second rebind on hold: %v", err)
	}
	if _, err := alice.CancelRebind(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := w.newClient("alice@a.test").Rebind(ctx, app(), 5); errCode(err) != dearpost.ErrCodeRateLimited {
		t.Fatalf("rebind in the cooldown: %v", err)
	}
	if p.play.Decodes() != decodes {
		t.Fatalf("Google asked %d times about rebinds refused here", p.play.Decodes()-decodes)
	}
}

// TestRebindAlertHasRoom: a cache area full of envelopes still takes the
// alert of a rebind. Alerts are inline items, outside the area and never
// refused for room, so the owner always learns of a rebind.
func TestRebindAlertHasRoom(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	alice, err := w.register("alice@a.test", p.ios(w.clk, "alice-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1 << 20, 64 << 10, 4 << 10} {
		for {
			err := o.store.PutItem(ctx, store.Item{
				Kind: store.KindEnvelope, ID: dearpost.RandomBytes(16), Address: "bob@a.test", Sender: "filler@x.test",
				Expires: w.clk.Now().Add(time.Hour).Unix(), Data: dearpost.RandomBytes(size),
			}, [][]byte{bob.Device.ID}, store.Quota{Exempt: true})
			if errors.Is(err, store.ErrCacheFull) || errors.Is(err, store.ErrTooLarge) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := bob.Send(ctx, "alice@a.test", "hi", client.SendOptions{}); errCode(err) != dearpost.ErrCodeCacheFull {
		t.Fatalf("envelope into a full cache: %v", err)
	}
	if _, err := w.newClient("alice@a.test").Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); err != nil {
		t.Fatalf("rebind with a cache full of envelopes: %v", err)
	}
	items, err := alice.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.Rebind != nil {
			return
		}
	}
	t.Fatal("no rebind alert for the old device")
}

// TestRebindNoAddressOracle: rebinds tell nobody but the account an
// address was registered with whether it exists or what state it is in,
// and refused rebinds cost no call to Google.
func TestRebindNoAddressOracle(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	anna, err := w.register("anna@a.test", p.ios(w.clk, "anna-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	o.cfg.Registration = RegistrationOpen
	w.user("old@a.test") // registered without an account
	o.cfg.Registration = RegistrationAttested
	// A rebind of Anna's on hold, then cancelled: states only she may learn.
	if _, err := w.newClient("anna@a.test").Rebind(ctx, p.ios(w.clk, "anna-apple"), 5); err != nil {
		t.Fatal(err)
	}
	answer := func(err error) string {
		var ae *client.APIError
		if !errors.As(err, &ae) {
			return fmt.Sprint(err)
		}
		return fmt.Sprintf("%d %s %q %v", ae.Status, ae.Code, ae.Message, ae.RetryAfter)
	}
	// Without a valid challenge every address gets the same answer.
	bare := func(addr string) string {
		k, _ := dearpost.NewSigningKey()
		body := dearpost.MustMarshal(dearpost.RebindRequest{Address: addr, IdentityKey: k.Public(), Challenge: []byte("x")})
		resp, err := http.Post(o.base+"/v0/rebind", dearpost.ContentType, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %x", resp.StatusCode, data)
	}
	if a, b := bare("anna@a.test"), bare("absent@a.test"); a != b {
		t.Fatalf("without a challenge: existing %s, missing %s", a, b)
	}
	// With a valid challenge and their own account, Mallory learns nothing
	// either: not whether the address exists, has an account, is on hold.
	decodes := p.play.Decodes()
	mallory := func(addr string) string {
		_, err := w.newClient(addr).Rebind(ctx, p.android(w.clk, "mallory-google", "pixel-M"), 5)
		return answer(err)
	}
	want := mallory("absent@a.test")
	for _, addr := range []string{"anna@a.test", "old@a.test"} {
		if got := mallory(addr); got != want {
			t.Fatalf("rebind of %s by another account: %s; of a missing address: %s", addr, got, want)
		}
	}
	if _, err := anna.CancelRebind(ctx); err != nil {
		t.Fatal(err)
	}
	if got := mallory("anna@a.test"); got != want {
		t.Fatalf("cancelled rebind told to another account: %s", got)
	}
	if p.play.Decodes() != decodes {
		t.Fatal("Google asked about rebinds refused here")
	}
	// The account the address was registered with learns the state.
	if _, err := w.newClient("anna@a.test").Rebind(ctx, p.ios(w.clk, "anna-apple"), 5); errCode(err) != dearpost.ErrCodeRateLimited {
		t.Fatalf("rebind in the cooldown by the owner's account: %v", err)
	}
}

// TestRebindLimitPerSite: rebinds from many /64s of one /48 share one
// budget, so a site cannot spread a flood over its /64s.
func TestRebindLimitPerSite(t *testing.T) {
	w, _ := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	o.rebindLimit = newRebindLimit() // the world relaxes the limits
	allowed := 0
	for i := range 256 {
		a := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, byte(i), 15: 1})
		for range 10 {
			if ok, _ := o.rebindLimit.allow(a, w.clk.Now()); ok {
				allowed++
			}
		}
	}
	if allowed > 30 {
		t.Fatalf("%d rebinds at once from one /48", allowed)
	}
}

func TestRebindTicketIsBinding(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	if _, err := w.register("alice@a.test", p.ios(w.clk, "alice-apple"), nil); err != nil {
		t.Fatal(err)
	}
	base := w.offices["a.test"].base
	post := func(path string, in any, out any) int {
		resp, err := http.Post(base+path, dearpost.ContentType, bytes.NewReader(dearpost.MustMarshal(in)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		if out != nil && resp.StatusCode == http.StatusOK {
			if err := dearpost.Unmarshal(data, out); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode
	}
	c := w.newClient("alice@a.test")
	ch, err := c.Challenge(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req := dearpost.RebindRequest{Address: "alice@a.test", IdentityKey: c.Device.Identity.Public(), Challenge: ch.Challenge}
	req.Attestation, _ = p.ios(w.clk, "alice-apple").Attest(ctx, req.Binding())
	var ticket dearpost.RebindTicket
	if st := post("/v0/rebind", req, &ticket); st != http.StatusOK {
		t.Fatalf("rebind: %d", st)
	}
	keys, _ := c.Device.MakePrekeys(2, true, w.clk.Now())
	// A shorter hold than the ticket's is refused.
	short := ticket
	short.ActiveFrom -= 6 * 24 * 3600
	c.Device.SetActiveFrom(short.ActiveFrom)
	rec, err := dearpost.NewRebindRecord(short, c.Device.Identity, []dearpost.DeviceCertificate{c.Device.Cert})
	if err != nil {
		t.Fatal(err)
	}
	if st := post("/v0/rebind/commit", dearpost.RebindCommit{Ticket: ticket.Ticket, Record: rec, Prekeys: keys}, nil); st != http.StatusForbidden {
		t.Fatalf("shorter hold: %d", st)
	}
	// Another identity than the one the account proved is refused.
	other := w.newClient("alice@a.test")
	other.Device.SetActiveFrom(ticket.ActiveFrom)
	rec, _ = dearpost.NewRebindRecord(ticket, other.Device.Identity, []dearpost.DeviceCertificate{other.Device.Cert})
	okeys, _ := other.Device.MakePrekeys(2, true, w.clk.Now())
	if st := post("/v0/rebind/commit", dearpost.RebindCommit{Ticket: ticket.Ticket, Record: rec, Prekeys: okeys}, nil); st != http.StatusForbidden {
		t.Fatalf("other identity: %d", st)
	}
	// The ticket expires.
	c.Device.SetActiveFrom(ticket.ActiveFrom)
	rec, _ = dearpost.NewRebindRecord(ticket, c.Device.Identity, []dearpost.DeviceCertificate{c.Device.Cert})
	w.clk.Advance(ticketTTL + time.Second)
	if st := post("/v0/rebind/commit", dearpost.RebindCommit{Ticket: ticket.Ticket, Record: rec, Prekeys: keys}, nil); st != http.StatusForbidden {
		t.Fatalf("expired ticket: %d", st)
	}
	// The challenge served one rebind request only.
	if st := post("/v0/rebind", req, nil); st != http.StatusForbidden {
		t.Fatalf("replayed rebind request: %d", st)
	}
}

// TestRebindCommitReplayLate: a commit whose answer was lost, sent again
// after its ticket expired, gets the same answer, not a refusal that would
// make the app drop the keys of a rebind the office made.
func TestRebindCommitReplayLate(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	if _, err := w.register("anna@a.test", p.ios(w.clk, "anna-apple"), nil); err != nil {
		t.Fatal(err)
	}
	var body []byte
	c := w.newClient("anna@a.test")
	c.HTTP = &http.Client{Transport: recordBody{path: "/v0/rebind/commit", body: &body}}
	rec, err := c.Rebind(ctx, p.ios(w.clk, "anna-apple"), 5)
	if err != nil {
		t.Fatal(err)
	}
	replay := func(b []byte) (int, []byte) {
		resp, err := http.Post(o.base+"/v0/rebind/commit", dearpost.ContentType, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, data
	}
	for _, after := range []time.Duration{0, ticketTTL + time.Minute} {
		w.clk.Advance(after)
		st, data := replay(body)
		var lr dearpost.LookupResponse
		if st != http.StatusOK || dearpost.Unmarshal(data, &lr) != nil || !bytes.Equal(dearpost.MustMarshal(lr.Record), dearpost.MustMarshal(rec)) {
			t.Fatalf("commit repeated after %v: %d %x", after, st, data)
		}
	}
	// Another record under the expired ticket is still refused.
	var commit dearpost.RebindCommit
	if err := dearpost.Unmarshal(body, &commit); err != nil {
		t.Fatal(err)
	}
	other := w.newClient("anna@a.test")
	other.Device.SetActiveFrom(commit.Record.Rebind.ActiveFrom)
	ticket := dearpost.RebindTicket{Ticket: commit.Ticket, Record: commit.Record.Rebind.Previous, ActiveFrom: commit.Record.Rebind.ActiveFrom}
	commit.Record, err = dearpost.NewRebindRecord(ticket, other.Device.Identity, []dearpost.DeviceCertificate{other.Device.Cert})
	if err != nil {
		t.Fatal(err)
	}
	commit.Prekeys, _ = other.Device.MakePrekeys(2, true, w.clk.Now())
	if st, _ := replay(dearpost.MustMarshal(commit)); st != http.StatusForbidden {
		t.Fatalf("another record under an expired ticket: %d", st)
	}
}

// TestRebindCommitNoExistenceOracle: a rebind commit with no valid ticket
// gets the same answer whether its address exists or not, so commits
// cannot be used to find out which addresses exist.
func TestRebindCommitNoExistenceOracle(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	if _, err := w.register("anna@a.test", p.ios(w.clk, "anna-apple"), nil); err != nil {
		t.Fatal(err)
	}
	commit := func(addr string) (int, string) {
		prevDev := w.newClient(addr) // a made-up previous record
		prev, err := dearpost.NewRecord(prevDev.Device.Identity, addr, 1, []dearpost.DeviceCertificate{prevDev.Device.Cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		af := uint64(w.clk.Now().Add(8 * 24 * time.Hour).Unix())
		nd := w.newClient(addr)
		nd.Device.SetActiveFrom(af)
		rec, err := dearpost.NewRebindRecord(dearpost.RebindTicket{Ticket: []byte("bogus"), Record: prev, ActiveFrom: af}, nd.Device.Identity, []dearpost.DeviceCertificate{nd.Device.Cert})
		if err != nil {
			t.Fatal(err)
		}
		body := dearpost.MustMarshal(dearpost.RebindCommit{Ticket: []byte("bogus"), Record: rec})
		resp, err := http.Post(o.base+"/v0/rebind/commit", dearpost.ContentType, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data)
	}
	se, de := commit("anna@a.test")
	sm, dm := commit("absent@a.test")
	if se != http.StatusForbidden || se != sm || de != dm {
		t.Fatalf("existing address: %d %q; missing address: %d %q", se, de, sm, dm)
	}
}

// TestRebindOnClosedOffice: closing registration during a spam wave does
// not lock out owners who lost everything.
func TestRebindOnClosedOffice(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	if _, err := w.register("alice@a.test", p.ios(w.clk, "alice-apple"), nil); err != nil {
		t.Fatal(err)
	}
	w.offices["a.test"].cfg.Registration = RegistrationClosed
	if _, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("registration on a closed office: %v", err)
	}
	newAlice := w.newClient("alice@a.test")
	rec, err := newAlice.Rebind(ctx, p.ios(w.clk, "alice-apple"), 5)
	if err != nil {
		t.Fatalf("rebind on a closed office: %v", err)
	}
	if rec.Rebind == nil {
		t.Fatalf("record %+v", rec)
	}
}

// TestRebindNotBlockedByRegistrationFlood: a flood of registrations from
// the owner's /24 or /48 uses up the registration limits, not the
// challenges and rebinds of someone who lost everything.
func TestRebindNotBlockedByRegistrationFlood(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	if _, err := w.register("alice@a.test", p.ios(w.clk, "alice-apple"), nil); err != nil {
		t.Fatal(err)
	}
	o := w.offices["a.test"]
	o.registerLimit = newNetLimiter(1, 1, 1, 1, 1000)
	o.challengeLimit = newNarrowLimiter(1e6, 1000, 1000)
	o.rebindLimit = newNetLimiter(1e6, 1000, 1e6, 1000, 1000)
	if _, err := w.register("flood1@a.test", p.ios(w.clk, "flood-apple"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.register("flood2@a.test", p.ios(w.clk, "flood-apple"), nil); errCode(err) != dearpost.ErrCodeRateLimited {
		t.Fatalf("registration over the limit: %v", err)
	}
	if _, err := w.newClient("alice@a.test").Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); err != nil {
		t.Fatalf("rebind during a registration flood: %v", err)
	}
}

// TestNoActiveDevice: an address whose devices are not active yet asks
// senders to wait, as for missing prekeys, instead of sealing again.
func TestNoActiveDevice(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test")
	ctx := context.Background()
	alice, err := w.register("alice@a.test", p.ios(w.clk, "alice-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := w.register("bob@b.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bob.Claim(ctx, "alice@a.test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter:     dearpost.Letter{Type: dearpost.LetterTypeLetter, From: "bob@b.test", To: "alice@a.test", Written: uint64(w.clk.Now().Unix()), Body: "hello"},
		SenderCert: bob.Device.Cert, SenderKey: bob.Device.Key, Recipient: b.Record, Prekeys: b.Prekeys, Now: w.clk.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Alice's only device gives way to one that becomes active tomorrow.
	o := w.offices["a.test"]
	next, _ := dearpost.NewDevice("alice@a.test", alice.Device.Identity, w.clk.Now().Add(24*time.Hour))
	rec, err := dearpost.NewRecord(alice.Device.Identity, "alice@a.test", b.Record.Version+1, []dearpost.DeviceCertificate{next.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.store.UpdateRecord(ctx, "alice@a.test", b.Record.Version, rec.Version, dearpost.MustMarshal(rec), [][]byte{next.ID}, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	var ae *client.APIError
	if err := bob.Post(ctx, env); !errors.As(err, &ae) || ae.Status != http.StatusServiceUnavailable || ae.Code != dearpost.ErrCodeNoPrekeys || ae.RetryAfter <= 0 {
		t.Fatalf("envelope for an address without an active device: %v", err)
	}
	if _, err := bob.Claim(ctx, "alice@a.test"); errCode(err) != dearpost.ErrCodeNoPrekeys {
		t.Fatalf("claim: %v", err)
	}
}

func TestRebindNeedsAttestedOffice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	w.user("alice@a.test")
	c := w.newClient("alice@a.test")
	if _, err := c.Rebind(ctx, attesterFunc(func(context.Context, []byte) (dearpost.Attestation, error) {
		return dearpost.Attestation{Kind: dearpost.AttestNone}, nil
	}), 5); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("rebind on an office without sign-in and app checks: %v", err)
	}
}

// signedPost sends a device-signed request and returns the status.
func signedPost(t *testing.T, c *client.Client, path string, in any) int {
	t.Helper()
	body := dearpost.MustMarshal(in)
	req, _ := http.NewRequest(http.MethodPost, c.Base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

type attesterFunc func(context.Context, []byte) (dearpost.Attestation, error)

func (f attesterFunc) Attest(ctx context.Context, b []byte) (dearpost.Attestation, error) {
	return f(ctx, b)
}
