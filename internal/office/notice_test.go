package office

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/coder/websocket"
)

// withNotices registers the push token of an app that carries the texts of
// the notices.
func (pw *pushWorld) withNotices(c *client.Client) []byte {
	pw.t.Helper()
	tok := randomToken(32)
	if _, err := c.RegisterPush(context.Background(), pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: tok, App: pushIOSApp, Notice: true}); err != nil {
		pw.t.Fatal(err)
	}
	return tok
}

// shown lists what Apple was given for a device, in order.
func (pw *pushWorld) shown(tok []byte) []string {
	out := []string{}
	for _, p := range pw.apns.Pushes() {
		if p.Token == hex.EncodeToString(tok) {
			out = append(out, p.Notice)
		}
	}
	return out
}

func (pw *pushWorld) wantShown(what string, tok []byte, want ...string) {
	pw.t.Helper()
	if got := pw.shown(tok); !slices.Equal(got, want) {
		pw.t.Fatalf("%s: Apple was given %q, want %q", what, got, want)
	}
}

// after moves the clock and lets the push senders do what is due.
func (pw *pushWorld) after(d time.Duration) {
	pw.t.Helper()
	pw.clk.Advance(d)
	for name := range pw.offices {
		pw.flush(name)
	}
}

const letters, security = dearpost.NoticeLetters, dearpost.NoticeSecurity

// The whole way: a letter waits a day while every app of the person is
// closed. Each device that has the texts shows one notice, an app of an
// earlier version and an Android phone are woken once more. The sender
// learns nothing: the letter comes back on day 7 as any other.
func TestLetterWaitedADay(t *testing.T) {
	pw := newPushWorld(t, "a.test", "b.test")
	alice := pw.stocked("alice@a.test")
	bob := pw.stocked("bob@b.test")
	tok := pw.withNotices(bob)
	carl, oldTok := pw.iphone("carl@b.test")
	_, androidTok := pw.android("dora@b.test")
	for _, to := range []string{"bob@b.test", "carl@b.test", "dora@b.test"} {
		send(t, alice, to, "Dear friend.")
	}
	pw.after(0)
	pw.wantShown("at once", tok, "")
	pw.after(23*time.Hour + 59*time.Minute)
	pw.wantShown("before the day is over", tok, "")
	pw.after(time.Minute + time.Second) // whole seconds, rounded up
	pw.wantShown("after a day", tok, "", letters)
	pw.wantShown("an app without the texts", oldTok, "", "")
	if p := pw.fcm.Pushes(); len(p) != 2 || p[1].Token != androidTok || p[1].High {
		t.Fatalf("Android: %+v", p)
	}
	for range 5 {
		pw.after(20 * time.Hour)
	}
	pw.wantShown("the days after", tok, "", letters)
	if got := openAll(t, carl); len(got) != 1 {
		t.Fatalf("the letter was there: %d", len(got))
	}
	if items := inboxItems(t, alice); len(items) != 0 {
		t.Fatalf("the sender got %+v", items)
	}
}

// People with an address on a domain of their own get the notices of the
// post office that hosts it: it signs for the domain with its own key, the
// one the directory lists, although the directory does not name the domain.
func TestNoticeOnAHostedDomain(t *testing.T) {
	pw := newPushWorld(t, "a.test", "b.test")
	ctx := context.Background()
	owner := pw.stocked("holder@a.test")
	st, err := owner.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	pw.dns.set(st)
	if st, err = owner.VerifyDomain(ctx, testHostedName); err != nil || st.State != dearpost.DomainActive {
		t.Fatalf("%+v: %v", st, err)
	}
	g, err := owner.GrantAddress(ctx, "carol@"+testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := pw.register("carol@"+testHostedName, nil, g.Grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := carol.UploadPrekeys(ctx, 40, false); err != nil {
		t.Fatal(err)
	}
	tok := pw.withNotices(carol)
	send(t, pw.stocked("bob@b.test"), "carol@"+testHostedName, "Dear Carol.")
	pw.after(0)
	pw.after(24*time.Hour + time.Second)
	pw.wantShown("after a day", tok, "", letters)
	// The gateway was asked in the name of the hosted domain.
	pw.descMu.Lock()
	defer pw.descMu.Unlock()
	if !slices.ContainsFunc(pw.calls, func(h http.Header) bool { return h.Get(dearpost.HeaderOffice) == testHostedName }) {
		t.Fatal("no request signed for the hosted domain")
	}
}

// A stranger cannot make a phone show more than the one notice, whoever
// else writes; nor can somebody the person blocked, once they did.
func TestStrangersAndNotices(t *testing.T) {
	pw := newPushWorld(t, "a.test", "b.test")
	bob := pw.stocked("bob@b.test")
	tok := pw.withNotices(bob)
	ctx := context.Background()
	bad := pw.stocked("bad@a.test")
	send(t, bad, "bob@b.test", "You do not know me.")
	pw.after(0)
	// Blocked after the letter was accepted, from a device that did not
	// acknowledge it.
	if err := bob.Block(ctx, "bad@a.test"); err != nil {
		t.Fatal(err)
	}
	pw.after(25 * time.Hour)
	pw.wantShown("blocked", tok, "")

	for i := range 6 {
		s := pw.stocked(fmt.Sprintf("stranger%d@a.test", i))
		send(t, s, "bob@b.test", "You do not know me either.")
		pw.after(6 * time.Hour)
	}
	pw.after(24 * time.Hour)
	n := 0
	for _, s := range pw.shown(tok) {
		if s == letters {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d notices: %q", n, pw.shown(tok))
	}
}

// A letter that wakes the phone minutes before the notice is due closes the
// gateway's window. The notice waits for its end and still comes, once; if
// the letters are fetched meanwhile, it does not.
func TestNoticeWithinThePushWindow(t *testing.T) {
	for _, fetched := range []bool{false, true} {
		pw := newPushWorld(t, "a.test", "b.test")
		alice := pw.stocked("alice@a.test")
		bob := pw.stocked("bob@b.test")
		tok := pw.withNotices(bob)
		send(t, alice, "bob@b.test", "One.")
		pw.after(0)
		pw.after(23*time.Hour + 50*time.Minute)
		send(t, alice, "bob@b.test", "Two.")
		pw.after(0)
		pw.after(10 * time.Minute)
		pw.wantShown("within the window", tok, "", "")
		if fetched {
			if got := openAll(t, bob); len(got) != 2 {
				t.Fatalf("%d letters", len(got))
			}
		}
		pw.after(11 * time.Minute)
		if fetched {
			pw.wantShown("fetched meanwhile", tok, "", "")
			continue
		}
		pw.wantShown("after the window", tok, "", "", letters)
		pw.after(20 * time.Hour)
		pw.wantShown("hours later", tok, "", "", letters)
	}
}

// A device adds itself, with the identity key a thief got from an unlocked
// phone. Every device that was active is woken at once; each that has not
// fetched the item within 25 minutes shows a warning. The new device gets
// neither.
func TestWarningOfAnAddedDevice(t *testing.T) {
	pw := newPushWorld(t, "b.test")
	bob := pw.stocked("bob@b.test")
	tok := pw.withNotices(bob)
	mac := selfAdd(t, pw.world, bob)
	confirm(t, pw.world, bob, mac.Device)
	pw.after(0)
	if items := inboxItems(t, bob); len(items) != 0 {
		t.Fatalf("confirmed, and still: %+v", items)
	}
	pw.after(time.Hour)
	macTok := pw.withNotices(mac)
	had := pw.shown(tok)

	thief := selfAdd(t, pw.world, bob)
	thiefTok := pw.withNotices(thief)
	pw.after(0)
	pw.wantShown("at once", tok, append(had, "")...)
	pw.wantShown("at once", macTok, "")
	items := inboxItems(t, mac)
	rec, err := bob.Lookup(context.Background(), "bob@b.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Kind != dearpost.ItemDevice || items[0].Device == nil || !bytes.Equal(items[0].Device.ID, thief.Device.ID) || items[0].Device.Version != rec.Version {
		t.Fatalf("the item: %+v", items)
	}
	if err := mac.Ack(context.Background(), items...); err != nil {
		t.Fatal(err)
	}
	pw.after(24 * time.Minute)
	pw.wantShown("24 minutes", tok, append(had, "")...)
	pw.after(time.Minute + time.Second)
	pw.wantShown("25 minutes", tok, append(had, "", security)...)
	pw.wantShown("the one that has it", macTok, "")
	pw.after(20 * time.Hour)
	pw.wantShown("once", tok, append(had, "", security)...)
	pw.wantShown("the added device", thiefTok)
	if items := inboxItems(t, thief); len(items) != 0 {
		t.Fatalf("the added device got %+v", items)
	}
	// Four hours later the added device becomes active. The item waits for
	// the phone all the same.
	pw.after(5 * time.Hour)
	if items := inboxItems(t, bob); len(items) != 1 || items[0].Kind != dearpost.ItemDevice {
		t.Fatalf("the phone finds %+v", items)
	}
	// The person revokes it on the Mac: the item goes.
	closeEpochOf(t, pw.world, bob)
	if rec, err = mac.Lookup(context.Background(), "bob@b.test"); err != nil {
		t.Fatal(err)
	}
	next, err := dearpost.NewRecord(bob.Device.Identity, rec.Address, rec.Version+1, rec.Devices, append(rec.Revoked, thief.Device.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := mac.UpdateRecord(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	if items := inboxItems(t, bob); len(items) != 0 {
		t.Fatalf("revoked, and still: %+v", items)
	}
}

// A phone in the wrong hands asks for the deletion of the address. The
// owner's other device, its app swiped away, shows a warning after 25
// minutes. Taken back in time, nobody is alarmed. A change of the address
// is told, but it has happened: no warning.
func TestWarningOfADeletion(t *testing.T) {
	pw := newPushWorld(t, "b.test")
	ctx := context.Background()
	bob := pw.stocked("bob@b.test")
	mac := selfAdd(t, pw.world, bob)
	confirm(t, pw.world, bob, mac.Device)
	pw.after(time.Hour)
	tok, macTok := pw.withNotices(bob), pw.withNotices(mac)

	if _, err := bob.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	pw.after(0)
	pw.wantShown("at once", macTok, "")
	pw.after(26 * time.Minute)
	pw.wantShown("25 minutes", macTok, "", security)
	if err := mac.CancelDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	pw.after(time.Hour)
	pw.wantShown("the one that asked hears that it is kept", tok, "")

	if _, err := bob.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	pw.after(20 * time.Minute)
	if err := bob.CancelDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	pw.after(time.Hour)
	pw.after(time.Hour)
	if got := pw.shown(macTok); slices.Contains(got[2:], security) {
		t.Fatalf("a late alarm: %q", got)
	}
	mustMove(t, bob, "robert@b.test", client.ChangeOptions{})
	pw.after(time.Hour)
	pw.after(time.Hour)
	if got := pw.shown(macTok); slices.Contains(got[2:], security) {
		t.Fatalf("a change gave a warning: %q", got)
	}
}

// releasedItem is an inbox item as the apps released before the kind
// "device" read it.
type releasedItem struct {
	Kind     string                  `cbor:"kind"`
	Envelope *dearpost.Envelope      `cbor:"envelope,omitempty"`
	Return   *dearpost.ReturnNotice  `cbor:"return,omitempty"`
	Rebind   *dearpost.RebindAlert   `cbor:"rebind,omitempty"`
	Domain   *dearpost.DomainAlert   `cbor:"domain,omitempty"`
	Address  *dearpost.AddressNotice `cbor:"address,omitempty"`
}

// An app released before the kind "device" skips the item and never
// acknowledges it. What waits behind the item reaches it all the same, by
// request and on the stream, and so does the end of the inbox, on which the
// hidden copies of sent letters depend.
func TestReleasedAppsSkipTheDeviceItem(t *testing.T) {
	pw := newPushWorld(t, "a.test", "b.test")
	alice := pw.stocked("alice@a.test")
	bob := pw.stocked("bob@b.test")
	selfAdd(t, pw.world, bob)
	for i := range 3 {
		send(t, alice, "bob@b.test", fmt.Sprintf("Letter %d.", i))
	}
	ctx := context.Background()

	ws := dialStream(t, bob, func() net.Conn {
		conn, err := net.Dial("tcp", strings.TrimPrefix(bob.Base, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	})
	var kinds []string
	for len(kinds) < 4 {
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		_, data, err := ws.Read(rctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			T    string        `cbor:"t"`
			Item *releasedItem `cbor:"item,omitempty"`
		}
		if err := dearpost.Unmarshal(data, &m); err != nil {
			t.Fatalf("a released app cannot read %x: %v", data, err)
		}
		if m.Item != nil {
			kinds = append(kinds, m.Item.Kind)
		}
	}
	if !slices.Equal(kinds, []string{"device", "envelope", "envelope", "envelope"}) {
		t.Fatalf("on the stream: %q", kinds)
	}
	ws.Close(websocket.StatusNormalClosure, "")

	// By request, until a page says that nothing follows it.
	n, end := 0, false
	for range 5 {
		var page struct {
			Items []releasedItem `cbor:"items"`
			More  bool           `cbor:"more,omitempty"`
		}
		if err := getInbox(bob, &page); err != nil {
			t.Fatal(err)
		}
		var acks []dearpost.InboxItem
		for _, it := range page.Items {
			if it.Envelope != nil {
				acks = append(acks, dearpost.InboxItem{Kind: it.Kind, Envelope: it.Envelope})
			}
		}
		n += len(acks)
		if len(acks) > 0 {
			if err := bob.Ack(ctx, acks...); err != nil {
				t.Fatal(err)
			}
		}
		if !page.More {
			end = true
			break
		}
	}
	if n != 3 || !end {
		t.Fatalf("%d letters, end %v", n, end)
	}
	// The current client reads to the end too, and gets the item.
	var got []string
	if err := bob.ReadInbox(ctx, func(it dearpost.InboxItem) (bool, error) {
		got = append(got, it.Kind)
		return true, nil
	}); err != nil || !slices.Equal(got, []string{"device"}) {
		t.Fatalf("%q %v", got, err)
	}
	if items := inboxItems(t, bob); len(items) != 0 {
		t.Fatalf("acknowledged, and still %+v", items)
	}
}

func getInbox(c *client.Client, out any) error {
	req, _ := http.NewRequest(http.MethodGet, c.Base+"/v0/inbox", nil)
	if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("inbox: %d", resp.StatusCode)
	}
	return dearpost.Unmarshal(body, out)
}
