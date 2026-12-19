package office

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// postSigned sends bytes signed by a device and returns the status and body.
func postSigned(t *testing.T, c *client.Client, path string, body []byte) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, c.Base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(resp.Body)
	return resp.StatusCode, b.Bytes()
}

// changeBody builds the request the client would send.
func changeBody(t *testing.T, c *client.Client, to string, version uint64, edit func(*dearpost.AddressChange)) []byte {
	t.Helper()
	cur, err := c.Lookup(context.Background(), c.Device.Address)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := dearpost.ChangeRecord(c.Device.Identity, cur, to, version)
	if err != nil {
		t.Fatal(err)
	}
	m, err := dearpost.NewMovePointer(c.Device.Identity, cur.Address, to, c.Now())
	if err != nil {
		t.Fatal(err)
	}
	ch := dearpost.AddressChange{Move: m, Show: true, Record: &rec}
	if edit != nil {
		edit(&ch)
	}
	return dearpost.MustMarshal(ch)
}

func TestChangeRefusals(t *testing.T) {
	w := newWorldGroups(t, 64<<20, []string{"a.test", "a2.test"}, []string{"b.test"})
	ctx := context.Background()
	anna := w.user("anna@a.test")
	w.user("taken@a.test")
	w.user("looklike@a2.test")
	for to, code := range map[string]string{
		"taken@a.test":         dearpost.ErrCodeNameTaken,
		"looklike@a2.test":     dearpost.ErrCodeNameTaken,
		"l00klike@a2.test":     dearpost.ErrCodeNameTaken, // looks alike
		"support@a.test":       dearpost.ErrCodeNameReserved,
		"somebody@b.test":      dearpost.ErrCodeBadRequest, // another post office, with a record
		"somebody@nowhere.org": dearpost.ErrCodeBadRequest,
	} {
		w.clk.Advance(5 * time.Minute) // a person tries a few names an hour
		_, err := anna.ChangeAddress(ctx, to, client.ChangeOptions{})
		if errCode(err) != code {
			t.Errorf("change to %s: %v, want %s", to, err, code)
		}
	}
	if _, err := anna.ChangeAddress(ctx, "anna@a.test", client.ChangeOptions{}); err == nil {
		t.Error("change to the address in use")
	}
	if n, left := changesLeft(t, anna); n != 3 || len(left) != 0 {
		t.Fatalf("refusals counted as changes: %d %v", n, left)
	}

	// The record must be the current one under the new address.
	other, err := dearpost.NewDevice("anna@a.test", anna.Device.Identity, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*dearpost.AddressChange){
		"another device in the record": func(c *dearpost.AddressChange) {
			r, err := dearpost.NewRecord(anna.Device.Identity, c.Record.Address, 1, append(c.Record.Devices, other.Cert), nil)
			if err != nil {
				t.Fatal(err)
			}
			c.Record = &r
		},
		"a record without the devices": func(c *dearpost.AddressChange) {
			r, err := dearpost.NewRecord(anna.Device.Identity, c.Record.Address, 1, []dearpost.DeviceCertificate{other.Cert}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.Record = &r
		},
		"a version that skips": func(c *dearpost.AddressChange) {
			r, err := dearpost.NewRecord(anna.Device.Identity, c.Record.Address, 2, c.Record.Devices, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.Record = &r
		},
		"a pointer from the future": func(c *dearpost.AddressChange) {
			c.Move, _ = dearpost.NewMovePointer(anna.Device.Identity, "anna@a.test", c.Move.To, w.clk.Now().Add(time.Hour))
		},
		"a pointer from another address": func(c *dearpost.AddressChange) {
			c.Move, _ = dearpost.NewMovePointer(anna.Device.Identity, "taken@a.test", c.Move.To, w.clk.Now())
		},
		"the address in use": func(c *dearpost.AddressChange) {
			c.Move.To = "anna@a.test"
		},
		"a pointer elsewhere": func(c *dearpost.AddressChange) {
			c.Move, _ = dearpost.NewMovePointer(anna.Device.Identity, "anna@a.test", "other@a.test", w.clk.Now())
		},
		"a pointer signed by another key": func(c *dearpost.AddressChange) {
			k, _ := dearpost.NewSigningKey()
			c.Move, _ = dearpost.NewMovePointer(k, "anna@a.test", c.Move.To, w.clk.Now())
		},
		"settings of another address": func(c *dearpost.AddressChange) {
			s := dearpost.AddressSettings{Address: "anna@a.test", Version: 1, Language: "en"}
			if err := s.Sign(anna.Device.ID, anna.Device.Key); err != nil {
				t.Fatal(err)
			}
			c.Settings = &s
		},
	} {
		w.clk.Advance(5 * time.Minute)
		if status, _ := postSigned(t, anna, dearpost.PathAddressChange, changeBody(t, anna, "fresh@a.test", 1, edit)); status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, status)
		}
	}

	// A device added a moment ago changes and deletes nothing.
	tablet := client.New(anna.Base, addDevice(t, anna, w.clk.Now()))
	tablet.Now = w.clk.Now
	w.clk.Advance(time.Minute)
	pendingDevice, err := dearpost.NewDevice("anna@a.test", anna.Device.Identity, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := pendingDevice.SetActiveFrom(uint64(w.clk.Now().Add(24 * time.Hour).Unix())); err != nil {
		t.Fatal(err)
	}
	cur, err := anna.Lookup(ctx, "anna@a.test")
	if err != nil {
		t.Fatal(err)
	}
	next, err := dearpost.NewRecord(anna.Device.Identity, cur.Address, cur.Version+1, append(cur.Devices, pendingDevice.Cert), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := anna.UpdateRecord(ctx, next); err != nil {
		t.Fatal(err)
	}
	young := client.New(anna.Base, pendingDevice)
	young.Now = w.clk.Now
	if _, err := young.ChangeAddress(ctx, "fresh@a.test", client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeDeviceWaiting {
		t.Errorf("change by a device not active yet: %v", err)
	}
	if _, err := young.DeleteAddress(ctx); errCode(err) != dearpost.ErrCodeDeviceWaiting {
		t.Errorf("deletion by a device not active yet: %v", err)
	}
	// It hears about a change by another device, also before it is active.
	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	if n := takeNotices(t, tablet); len(n) != 1 || tablet.Device.Address != "fresh@a.test" {
		t.Errorf("the other device: %+v", n)
	}
	if n, err := young.Inbox(ctx); err != nil || len(n) != 1 || n[0].Address == nil {
		t.Errorf("the device not active yet: %+v %v", n, err)
	}

	// Nobody gets a name of somebody else's past, and one's own is free
	// to oneself only.
	stranger := w.user("stranger@a.test")
	if _, err := stranger.ChangeAddress(ctx, "anna@a.test", client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Errorf("change to an address somebody left: %v", err)
	}
	// Across domains of the post office the mailbox stays the same too.
	mustMove(t, anna, "anna@a2.test", client.ChangeOptions{})
	bob := w.user("bob@b.test")
	if env := send1(t, bob, "anna@a.test", "Hello", client.SendOptions{}); env.To != "anna@a2.test" {
		t.Errorf("a stranger is led to %s", env.To)
	}
}

// A closed post office gives out no names, by a change neither.
func TestChangeWithClosedRegistration(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	anna := w.user("anna@a.test")
	w.restart("a.test", func(c *Config) { c.Registration = RegistrationClosed })
	if _, err := anna.ChangeAddress(context.Background(), "fresh@a.test", client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("change: %v", err)
	}
}

// The limit counts for the registration account and survives a restart;
// an operator can set another one, or none.
func TestChangeLimitPerAccount(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	app := p.ios(w.clk, "anna-apple")
	first, err := w.register("anna@a.test", app, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := w.register("private@a.test", app, nil)
	if err != nil {
		t.Fatal(err)
	}
	mustMove(t, first, "anna.one@a.test", client.ChangeOptions{})
	mustMove(t, second, "anna.two@a.test", client.ChangeOptions{})
	if n, _ := changesLeft(t, first); n != 1 {
		t.Fatalf("%d left of the account", n)
	}
	mustMove(t, second, "private@a.test", client.ChangeOptions{}) // back: not counted
	if n, _ := changesLeft(t, second); n != 1 {
		t.Fatalf("%d left after taking an address back", n)
	}
	mustMove(t, second, "private.two@a.test", client.ChangeOptions{})
	w.restart("a.test", nil)
	for _, c := range []*client.Client{first, second} {
		if n, _ := changesLeft(t, c); n != 0 {
			t.Fatalf("%d left after a restart", n)
		}
		// The limit is told before anything about the name.
		for _, to := range []string{"anna.three@a.test", "anna.one@a.test", "admin@a.test"} {
			if to == c.Device.Address {
				continue
			}
			if _, err := c.ChangeAddress(ctx, to, client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeChangeLimit {
				t.Fatalf("over the limit to %s: %v", to, err)
			}
		}
	}
	// A third address of the account: it has no changes either.
	third, err := w.register("third@a.test", app, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := changesLeft(t, third); n != 0 {
		t.Fatalf("a new address brings %d changes", n)
	}
	w.restart("a.test", func(c *Config) { c.MaxAddressChanges = 4 })
	if n, _ := changesLeft(t, first); n != 1 {
		t.Fatalf("%d left of 4", n)
	}
	w.restart("a.test", func(c *Config) { c.MaxAddressChanges = -1 })
	if _, s, err := first.Settings(ctx); err != nil || s.ChangesLeft != nil {
		t.Fatalf("without a limit: %+v %v", s, err)
	}
	mustMove(t, first, "anna.four@a.test", client.ChangeOptions{})
}

// TestTakingBackDoesNotCount: taking back an address the person left uses
// up no name and does not count against the limit, also once the limit is
// reached, so a change can always be undone (section 6.8).
func TestTakingBackDoesNotCount(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	anna := w.user("anna@a.test")
	for _, to := range []string{"anna.one@a.test", "anna.two@a.test", "anna.three@a.test"} {
		w.clk.Advance(10 * time.Minute)
		mustMove(t, anna, to, client.ChangeOptions{})
	}
	if n, _ := changesLeft(t, anna); n != 0 {
		t.Fatalf("%d changes left after three", n)
	}
	if _, err := anna.ChangeAddress(ctx, "anna.four@a.test", client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeChangeLimit {
		t.Fatalf("a fourth name: %v", err)
	}
	for _, to := range []string{"anna@a.test", "anna.two@a.test"} {
		w.clk.Advance(10 * time.Minute)
		mustMove(t, anna, to, client.ChangeOptions{})
	}
	if n, err := w.offices["a.test"].store.ChangesMade(ctx, "anna@a.test"); err != nil || n != 3 {
		t.Fatalf("%d changes counted, %v", n, err)
	}
	if n, left := changesLeft(t, anna); n != 0 || len(left) != 3 {
		t.Fatalf("%d changes left, %v", n, left)
	}
	if _, err := anna.ChangeAddress(ctx, "anna.four@a.test", client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeChangeLimit {
		t.Fatalf("a fourth name after taking back: %v", err)
	}
}

// The answer to a change may be lost: the same bytes get it again, after a
// restart too, and change nothing twice.
func TestChangeSentAgain(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	anna := w.user("anna@a.test")
	body := changeBody(t, anna, "fresh@a.test", 1, nil)
	status, first := postSigned(t, anna, dearpost.PathAddressChange, body)
	if status != http.StatusCreated {
		t.Fatalf("change: %d", status)
	}
	w.restart("a.test", nil)
	status, again := postSigned(t, anna, dearpost.PathAddressChange, body)
	if status != http.StatusCreated {
		t.Fatalf("again: %d", status)
	}
	var a, b dearpost.LookupResponse
	if dearpost.Unmarshal(first, &a) != nil || dearpost.Unmarshal(again, &b) != nil ||
		!bytes.Equal(dearpost.MustMarshal(a.Record), dearpost.MustMarshal(b.Record)) || a.Record.Address != "fresh@a.test" {
		t.Fatalf("other answer: %+v", b.Record)
	}
	// The client finds out by asking again, too.
	anna.PendingChange = body
	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	if n, left := changesLeft(t, anna); n != 2 || len(left) != 1 {
		t.Fatalf("%d left, %v", n, left)
	}
	// Once another change was made, the old bytes are nobody's change.
	mustMove(t, anna, "fresher@a.test", client.ChangeOptions{})
	if status, _ := postSigned(t, anna, dearpost.PathAddressChange, body); status != http.StatusBadRequest {
		t.Fatalf("bytes of an earlier change: %d", status)
	}
	// The same twice at once is one change.
	body = changeBody(t, anna, "freshest@a.test", 1, nil)
	var wg sync.WaitGroup
	var codes [4]int
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i], _ = postSigned(t, anna, dearpost.PathAddressChange, body)
		}()
	}
	wg.Wait()
	for _, c := range codes {
		if c != http.StatusCreated {
			t.Fatalf("at once: %v", codes)
		}
	}
	if n, _ := w.offices["a.test"].store.ChangesMade(context.Background(), "anna@a.test"); n != 3 {
		t.Fatalf("%d changes", n)
	}
}

// Requests of other people and other devices meet a change halfway. Every
// one of them happens before it or after it.
func TestChangeRaces(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	bob := w.user("bob@b.test")
	for i := range 6 {
		n := strconv.Itoa(i)
		anna := w.user("anna" + n + "x@a.test")
		old, to := anna.Device.Address, "fresh"+n+"y@a.test"
		mac := another(t, w, anna)
		rival, err := dearpost.NewDevice(to, nil, w.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		reg := client.New(anna.Base, rival)
		reg.Now = w.clk.Now
		cur, err := mac.Lookup(ctx, old)
		if err != nil {
			t.Fatal(err)
		}
		extra, err := dearpost.NewDevice(old, anna.Device.Identity, w.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		next, err := dearpost.NewRecord(anna.Device.Identity, old, cur.Version+1, append(cur.Devices, extra.Cert), nil)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var change, change2, taken, update, letter error
		var env dearpost.Envelope
		for _, f := range []func(){
			func() { _, change = anna.ChangeAddress(ctx, to, client.ChangeOptions{}) },
			func() { _, change2 = mac.ChangeAddress(ctx, "other"+n+"z@a.test", client.ChangeOptions{}) },
			func() { _, taken = reg.Register(ctx, 2) },
			func() { update = mac.UpdateRecord(ctx, next) },
			func() { env, letter = bob.Send(ctx, old, "letter "+n, client.SendOptions{}) },
		} {
			wg.Add(1)
			go func() { defer wg.Done(); f() }()
		}
		wg.Wait()
		// The same name once: to Anna or to the other.
		if (change == nil) == (taken == nil) && change == nil {
			t.Fatalf("round %d: both have %s", i, to)
		}
		if change == nil && change2 == nil {
			t.Fatalf("round %d: two changes from one record", i)
		}
		for _, err := range []error{change, change2, taken, update} {
			switch code := errCode(err); {
			case err == nil, code == dearpost.ErrCodeConflict, code == dearpost.ErrCodeNameTaken,
				code == dearpost.ErrCodeAddressMoved, code == dearpost.ErrCodeBadRequest:
			default:
				t.Fatalf("round %d: %v", i, err)
			}
		}
		if letter != nil {
			t.Fatalf("round %d: the letter: %v", i, letter)
		}
		// Whoever won, the letter is there for a device that still exists.
		found := 0
		for _, c := range []*client.Client{anna, mac} {
			for _, it := range inboxItems(t, c) {
				if it.Envelope != nil && bytes.Equal(it.Envelope.EnvelopeID, env.EnvelopeID) {
					found++
				}
			}
		}
		if found != 2 {
			t.Fatalf("round %d: the letter reached %d of 2 devices", i, found)
		}
		// The office knows one current address.
		if cur, err := w.offices["a.test"].store.CurrentAddress(ctx, old); err != nil || (change == nil) != (cur == to) {
			t.Fatalf("round %d: at %s, change %v, %v", i, cur, change, err)
		}
	}
}

// While a rebind of the address is on hold neither a change nor a deletion
// is possible, and after it the old holder's addresses stay theirs.
func TestChangeAndRebind(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test")
	ctx := context.Background()
	anna, err := w.register("anna@a.test", p.ios(w.clk, "anna-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := w.register("bob@b.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	// The address left cannot be rebound: it belongs to the mailbox.
	if _, err := w.newClient("anna@a.test").Rebind(ctx, p.ios(w.clk, "anna-apple"), 2); errCode(err) != dearpost.ErrCodeAddressMoved {
		t.Fatalf("rebind of the address left: %v", err)
	}
	before := changeBody(t, anna, "another@a.test", 1, nil)
	phone := w.newClient("fresh@a.test")
	if _, err := phone.Rebind(ctx, p.ios(w.clk, "anna-apple"), 5); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	if status, _ := postSigned(t, anna, dearpost.PathAddressChange, before); status != http.StatusConflict {
		t.Fatalf("change on hold: %d", status)
	}
	if _, err := anna.DeleteAddress(ctx); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("deletion on hold: %v", err)
	}
	if err := anna.CancelDeletion(ctx); err != nil {
		t.Fatalf("cancel on hold: %v", err)
	}
	if err := anna.SetMove(ctx, "anna@a.test", false); err != nil {
		t.Fatalf("show off on hold: %v", err)
	}
	if err := anna.SetMove(ctx, "anna@a.test", true); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.RebindHold + time.Minute)
	w.offices["a.test"].Sweep(ctx)
	if _, err := phone.CompleteRebind(ctx); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if _, err := anna.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
		t.Fatalf("the old device: %v", err)
	}
	// The new identity changes the address; it cannot take back one that
	// was left under the old identity.
	body := changeBody(t, phone, "anna@a.test", 2, nil)
	if status, _ := postSigned(t, phone, dearpost.PathAddressChange, body); status != http.StatusConflict {
		t.Fatalf("back to an address of the old identity: %d", status)
	}
	mustMove(t, phone, "another@a.test", client.ChangeOptions{})
	// Whoever pinned the old key is not led to the new one silently.
	old := anna.Device.Identity.Public()
	if _, err := bob.Follow(ctx, "anna@a.test", &old); !errors.Is(err, dearpost.ErrMovedKeyChanged) {
		t.Fatalf("a contact who pinned the old key: %v", err)
	}
	if err := phone.SetMove(ctx, "anna@a.test", true); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("pointer of the old identity's address under the new key: %v", err)
	}
	if _, err := phone.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	if err := phone.CancelDeletion(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestTakeBackFollowsTheLastRecord: the record of an address taken back
// follows its last record by the rules for device ids (section 6.4), also
// when the record of the address in use lost a device on the way.
func TestTakeBackFollowsTheLastRecord(t *testing.T) {
	w := newWorldGroups(t, 64<<20, []string{"a.test"})
	ctx := context.Background()
	anna := w.user("anna@a.test")
	mac := another(t, w, anna)
	mustMove(t, anna, "anna.new@a.test", client.ChangeOptions{})
	office := w.offices["a.test"].Office
	left, err := office.store.Address(ctx, "anna@a.test")
	if err != nil {
		t.Fatal(err)
	}
	cur, err := anna.Lookup(ctx, "anna.new@a.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cur.Device(mac.Device.ID); !ok {
		t.Fatal("the Mac did not come along")
	}
	// A record of the address in use without the Mac, which is not revoked
	// either, put in place behind the post office's checks.
	var devices []dearpost.DeviceCertificate
	for _, d := range cur.Devices {
		if !bytes.Equal(d.DeviceID, mac.Device.ID) {
			devices = append(devices, d)
		}
	}
	lost, err := dearpost.NewRecord(anna.Device.Identity, cur.Address, cur.Version+1, devices, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := office.store.UpdateRecord(ctx, cur.Address, cur.Version, lost.Version, dearpost.MustMarshal(lost), [][]byte{anna.Device.ID}, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	back, err := dearpost.ChangeRecord(anna.Device.Identity, lost, "anna@a.test", left.Version+1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := dearpost.NewMovePointer(anna.Device.Identity, cur.Address, "anna@a.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	body := dearpost.MustMarshal(dearpost.AddressChange{Move: m, Show: true, Record: &back})
	if status, answer := postSigned(t, anna, dearpost.PathAddressChange, body); status != http.StatusForbidden {
		t.Fatalf("taken back without the Mac: %d %s", status, answer)
	}
}
