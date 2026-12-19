package office

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// signedAs sends a request signed by the device of c, with body, and
// returns the status and the error answer, if any.
func signedAs(t *testing.T, c *client.Client, method, path string, body []byte) (int, dearpost.ErrorResponse) {
	t.Helper()
	req, _ := http.NewRequest(method, c.Base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var er dearpost.ErrorResponse
	if resp.StatusCode/100 != 2 {
		_ = dearpost.Unmarshal(data, &er)
	}
	return resp.StatusCode, er
}

// selfAdd adds a device of the person of owner that adds itself, without
// a confirmation, so it waits 24 hours and a minute.
func selfAdd(t *testing.T, w *world, owner *client.Client) *client.Client {
	t.Helper()
	ctx := context.Background()
	closeEpochOf(t, w, owner)
	c := deviceClient(t, w, owner.Base, owner.Device.Address, owner.Device.Identity, w.clk.Now().Add(24*time.Hour+time.Minute))
	cur, err := owner.Lookup(ctx, owner.Device.Address)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := dearpost.NewRecord(owner.Device.Identity, cur.Address, cur.Version+1, append(cur.Devices, c.Device.Cert), cur.Revoked)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateRecord(ctx, rec); err != nil {
		t.Fatalf("a device that adds itself: %v", err)
	}
	return c
}

// closeEpochOf closes an epoch of the key transparency log of c's post
// office, so that the next version of c's record is not held back.
func closeEpochOf(t *testing.T, w *world, c *client.Client) {
	t.Helper()
	_, domain := dearpost.SplitAddress(c.Device.Address)
	if err := w.offices[domain].kt.closeEpoch(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// confirm makes a waiting device active now, as a confirmation on an
// active device of the person does (section 6.5).
func confirm(t *testing.T, w *world, by *client.Client, d *dearpost.Device) {
	t.Helper()
	ctx := context.Background()
	closeEpochOf(t, w, by)
	cur, err := by.Lookup(ctx, by.Device.Address)
	if err != nil {
		t.Fatal(err)
	}
	devices := append([]dearpost.DeviceCertificate(nil), cur.Devices...)
	for i := range devices {
		if bytes.Equal(devices[i].DeviceID, d.ID) {
			devices[i].ActiveFrom = uint64(w.clk.Now().Unix())
			if err := devices[i].Sign(by.Device.Identity); err != nil {
				t.Fatal(err)
			}
		}
	}
	rec, err := dearpost.NewRecord(by.Device.Identity, cur.Address, cur.Version+1, devices, cur.Revoked)
	if err != nil {
		t.Fatal(err)
	}
	if err := by.UpdateRecord(ctx, rec); err != nil {
		t.Fatalf("confirming: %v", err)
	}
}

// openChecked opens every letter in c's inbox as the app does, with the
// checks of section 7.3, and acknowledges the items.
func openChecked(t *testing.T, c *client.Client) []dearpost.SignedLetter {
	t.Helper()
	ctx := context.Background()
	items, err := c.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []dearpost.SignedLetter
	for _, it := range items {
		if it.Envelope == nil {
			continue
		}
		sl, _, err := c.OpenLetter(it, nil)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		out = append(out, sl)
	}
	if len(items) > 0 {
		if err := c.Ack(ctx, items...); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestWaitingDevice: a device that added itself without a confirmation
// sends nothing in the person's name until its active_from, however it
// tries, and is told when it may (device-waiting with active_from). It may
// prepare itself meanwhile. The letters written on it wait on it and leave
// by themselves once another device confirms it, or once its time comes.
func TestWaitingDevice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	anna := w.user("anna@a.test")
	bob := w.user("bob@b.test")
	carl := w.user("carl@a.test")
	send1(t, anna, "bob@b.test", "Hello Bob", client.SendOptions{})
	openChecked(t, bob)

	tablet := selfAdd(t, w, anna)
	activeFrom := tablet.Device.Cert.ActiveFrom
	waiting := func(what string, status int, er dearpost.ErrorResponse) {
		t.Helper()
		if status != http.StatusForbidden || er.Error != dearpost.ErrCodeDeviceWaiting || er.ActiveFrom != activeFrom {
			t.Errorf("%s: %d %+v", what, status, er)
		}
	}

	// The attack: the device sends at once. The client keeps the letter.
	_, err := tablet.Send(ctx, "bob@b.test", "It is me, Anna", client.SendOptions{})
	var we *client.WaitingError
	if !errors.As(err, &we) || we.ActiveFrom.Unix() != int64(activeFrom) || len(tablet.Waiting) != 1 {
		t.Fatalf("send from a waiting device: %v, waiting %d", err, len(tablet.Waiting))
	}
	// A letter sealed elsewhere, with prekeys an active device claimed,
	// is refused in one request and by upload.
	b, err := anna.Claim(ctx, "bob@b.test")
	if err != nil {
		t.Fatal(err)
	}
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter:     dearpost.Letter{Type: dearpost.LetterTypeLetter, From: "anna@a.test", To: "bob@b.test", Written: uint64(w.clk.Now().Unix()) / 60 * 60, Body: "It is me, Anna"},
		SenderCert: tablet.Device.Cert, SenderKey: tablet.Device.Key, Recipient: b.Record, Prekeys: b.Prekeys, Now: w.clk.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tablet.Post(ctx, env); !client.IsCode(err, dearpost.ErrCodeDeviceWaiting) {
		t.Errorf("post: %v", err)
	}
	if _, err := tablet.StartUpload(ctx, env, client.UploadOptions{}); !client.IsCode(err, dearpost.ErrCodeDeviceWaiting) {
		t.Errorf("upload: %v", err)
	}

	// Everything else that acts in the person's name is refused too.
	settings := dearpost.MustMarshal(dearpost.AddressSettings{Address: "anna@a.test", Version: 1, Language: "en"})
	for _, r := range []struct {
		method, path string
		body         []byte
	}{
		{"POST", "/v0/envelopes", dearpost.MustMarshal(env)},
		{"POST", "/v0/uploads", nil},
		{"POST", "/v0/address/" + url.PathEscape("bob@b.test") + "/prekeys", nil},
		{"POST", "/v0/address/" + url.PathEscape("carl@a.test") + "/prekeys", nil},
		{"GET", "/v0/address/" + url.PathEscape("bob@b.test"), nil},
		{"GET", "/v0/address/" + url.PathEscape("carl@a.test"), nil},
		{"POST", "/v0/blocks", dearpost.MustMarshal(dearpost.BlockRequest{Address: "bob@b.test"})},
		{"POST", "/v0/blocks/remove", dearpost.MustMarshal(dearpost.BlockRequest{Address: "bob@b.test"})},
		{"POST", "/v0/reports", nil},
		{"GET", "/v0/settings", nil},
		{"PUT", "/v0/settings", settings},
		{"POST", "/v0/domains", nil},
		{"GET", "/v0/domains", nil},
		{"POST", "/v0/domains/" + url.PathEscape("anna.test") + "/grants", nil},
		{"POST", dearpost.PathAddressChange, nil},
		{"POST", dearpost.PathAddressDelete, nil},
		{"POST", dearpost.PathDeletionCancel, nil},
		{"POST", "/v0/move", nil},
		{"POST", "/v0/rebind/cancel", nil},
	} {
		status, er := signedAs(t, tablet, r.method, r.path, r.body)
		waiting(r.method+" "+r.path, status, er)
	}
	// Its own record it cannot change either: not make itself active, not
	// revoke the owner's phone.
	cur, err := anna.Lookup(ctx, "anna@a.test")
	if err != nil {
		t.Fatal(err)
	}
	self := tablet.Device.Cert
	self.ActiveFrom = uint64(w.clk.Now().Unix())
	if err := self.Sign(anna.Device.Identity); err != nil {
		t.Fatal(err)
	}
	for name, rec := range map[string][2][]dearpost.DeviceCertificate{
		"made active":     {{cur.Devices[0], self}, nil},
		"phone revoked":   {{cur.Devices[0], tablet.Device.Cert}, {anna.Device.Cert}},
		"nothing changed": {cur.Devices, nil},
	} {
		var revoked [][]byte
		for _, c := range rec[1] {
			revoked = append(revoked, c.DeviceID)
		}
		next, err := dearpost.NewRecord(anna.Device.Identity, cur.Address, cur.Version+1, rec[0], revoked)
		if err != nil {
			t.Fatal(err)
		}
		err = tablet.UpdateRecord(ctx, next)
		var ae *client.APIError
		if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeDeviceWaiting || ae.ActiveFrom.Unix() != int64(activeFrom) {
			t.Errorf("record %s: %v", name, err)
		}
	}
	// The client's own refusals carry the time as well.
	if _, err := tablet.ChangeAddress(ctx, "anna2@a.test", client.ChangeOptions{}); !client.IsCode(err, dearpost.ErrCodeDeviceWaiting) {
		t.Errorf("change: %v", err)
	}
	if _, err := tablet.DeleteAddress(ctx); !client.IsCode(err, dearpost.ErrCodeDeviceWaiting) {
		t.Errorf("delete: %v", err)
	}
	if err := tablet.Block(ctx, "bob@b.test"); !client.IsCode(err, dearpost.ErrCodeDeviceWaiting) {
		t.Errorf("block: %v", err)
	}

	// It may prepare itself: prekeys, its own record, its inbox.
	if _, err := tablet.UploadPrekeys(ctx, 5, true); err != nil {
		t.Errorf("prekeys: %v", err)
	}
	if _, err := tablet.ReplacePrekeys(ctx, 5); err != nil {
		t.Errorf("replacing prekeys: %v", err)
	}
	if _, err := tablet.Lookup(ctx, "anna@a.test"); err != nil {
		t.Errorf("its own record: %v", err)
	}
	if items, err := tablet.Inbox(ctx); err != nil || len(items) != 0 {
		t.Errorf("inbox: %d %v", len(items), err)
	}
	// Nothing reached Bob, and Carl at the same office gets nothing either.
	if items, err := bob.Inbox(ctx); err != nil || len(items) != 0 {
		t.Fatalf("Bob got %d items: %v", len(items), err)
	}
	_, err = tablet.Send(ctx, "carl@a.test", "Hi Carl", client.SendOptions{})
	if !errors.As(err, &we) || len(tablet.Waiting) != 2 {
		t.Fatalf("second letter: %v", err)
	}
	if items, err := carl.Inbox(ctx); err != nil || len(items) != 0 {
		t.Fatalf("Carl got %d items: %v", len(items), err)
	}
	// Sending the waiting letters before the time changes nothing.
	if res, err := tablet.SendWaiting(ctx); err != nil || len(res) != 0 || len(tablet.Waiting) != 2 {
		t.Fatalf("too early: %+v %v", res, err)
	}

	// The owner confirms it on the phone: the letters leave by themselves,
	// with the confirmed certificate, and open.
	confirm(t, w, anna, tablet.Device)
	wake := make(chan struct{}, 1)
	wake <- struct{}{}
	run, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	res, err := tablet.RunWaiting(run, wake)
	if err != nil || len(res) != 2 || len(tablet.Waiting) != 0 {
		t.Fatalf("after the confirmation: %+v %v", res, err)
	}
	for _, r := range res {
		if r.Err != nil {
			t.Fatalf("%s: %v", r.Letter.To, r.Err)
		}
	}
	if tablet.Device.Cert.ActiveFrom > uint64(w.clk.Now().Unix()) {
		t.Fatal("the device kept its old certificate")
	}
	if got := openChecked(t, bob); len(got) != 1 || got[0].Letter.Body != "It is me, Anna" {
		t.Fatalf("Bob: %+v", got)
	}
	if got := openChecked(t, carl); len(got) != 1 || got[0].Letter.Body != "Hi Carl" {
		t.Fatalf("Carl: %+v", got)
	}

	// Without a confirmation the letters leave once the device's time has
	// come.
	laptop := selfAdd(t, w, anna)
	if _, err := laptop.Send(ctx, "bob@b.test", "From the laptop", client.SendOptions{}); !errors.As(err, &we) {
		t.Fatalf("laptop: %v", err)
	}
	// The post office allows MaxClockSkew for the device's clock.
	w.clk.Advance(24*time.Hour + time.Minute - dearpost.MaxClockSkew - time.Minute)
	if res, err := laptop.SendWaiting(ctx); err != nil || len(res) != 0 {
		t.Fatalf("early: %+v %v", res, err)
	}
	if status, er := signedAs(t, laptop, "POST", "/v0/address/"+url.PathEscape("bob@b.test")+"/prekeys", nil); status != http.StatusForbidden || er.Error != dearpost.ErrCodeDeviceWaiting {
		t.Fatalf("a claim early: %d %+v", status, er)
	}
	w.clk.Advance(2 * time.Minute)
	if res, err := laptop.SendWaiting(ctx); err != nil || len(res) != 1 || res[0].Err != nil || len(laptop.Waiting) != 0 {
		t.Fatalf("at the time: %+v %v", res, err)
	}
	if got := openChecked(t, bob); len(got) != 1 || got[0].Letter.Body != "From the laptop" {
		t.Fatalf("Bob: %+v", got)
	}

	// A device revoked while it waits sends nothing ever.
	phoneB := selfAdd(t, w, anna)
	if _, err := phoneB.Send(ctx, "bob@b.test", "Never", client.SendOptions{}); !errors.As(err, &we) {
		t.Fatal(err)
	}
	closeEpochOf(t, w, anna)
	cur, err = anna.Lookup(ctx, "anna@a.test")
	if err != nil {
		t.Fatal(err)
	}
	next, err := dearpost.NewRecord(anna.Device.Identity, cur.Address, cur.Version+1, cur.Devices, append(cur.Revoked, phoneB.Device.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := anna.UpdateRecord(ctx, next); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(25 * time.Hour)
	if res, _ := phoneB.SendWaiting(ctx); len(res) == 1 && res[0].Err == nil {
		t.Fatal("a revoked device sent its letter")
	}
	if items, err := bob.Inbox(ctx); err != nil || len(items) != 0 {
		t.Fatalf("Bob got %d items from a revoked device: %v", len(items), err)
	}
}

// TestLettersCarryAcceptedTime: every letter's item tells when the
// recipient's post office took it, by its clock, for the check of section
// 7.3; a letter from another post office too.
func TestLettersCarryAcceptedTime(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	anna := w.user("anna@a.test")
	bob := w.user("bob@b.test")
	carl := w.user("carl@a.test")
	at := uint64(w.clk.Now().Unix())
	send1(t, anna, "bob@b.test", "Hello", client.SendOptions{})
	send1(t, anna, "carl@a.test", "Hello", client.SendOptions{})
	w.clk.Advance(time.Hour)
	for _, c := range []*client.Client{bob, carl} {
		items, err := c.Inbox(ctx)
		if err != nil || len(items) != 1 {
			t.Fatalf("%s: %d %v", c.Device.Address, len(items), err)
		}
		if items[0].Accepted != at {
			t.Fatalf("%s: accepted %d, sent at %d", c.Device.Address, items[0].Accepted, at)
		}
	}
}

// failOwnLookup fails a device's lookups of its own address, as a network
// blip, a 503 or a proof that does not verify yet would.
type failOwnLookup struct {
	base http.RoundTripper
	path string
	n    *int
}

func (f failOwnLookup) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && r.URL.Path == f.path {
		*f.n++
		return nil, errors.New("the own lookup did not get through")
	}
	return f.base.RoundTrip(r)
}

// TestConfirmedDeviceWaitsForItsRecord: another device has just confirmed
// a waiting device, which still holds its certificate from before. If it
// cannot read its own record, it does not seal a letter with that
// certificate, which the post office would take (its record says the
// device is active) and the recipient discard: the letter waits on the
// device and leaves with the confirmed certificate once the record can be
// read (section 6.5).
func TestConfirmedDeviceWaitsForItsRecord(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	anna := w.user("anna@a.test")
	bob := w.user("bob@b.test")
	tablet := selfAdd(t, w, anna)
	confirm(t, w, anna, tablet.Device)

	fails := 0
	working := tablet.HTTP
	base := http.DefaultTransport
	if working.Transport != nil {
		base = working.Transport
	}
	tablet.HTTP = &http.Client{Transport: failOwnLookup{base: base, path: "/v0/address/anna@a.test", n: &fails}}
	_, err := tablet.Send(ctx, "bob@b.test", "Hello from the tablet", client.SendOptions{})
	var we *client.WaitingError
	if !errors.As(err, &we) || we.Err == nil || fails == 0 {
		t.Fatalf("send while the own record cannot be read: %v (lookups failed: %d)", err, fails)
	}
	if len(tablet.Waiting) != 1 {
		t.Fatalf("%d letters wait", len(tablet.Waiting))
	}
	if items, err := bob.Inbox(ctx); err != nil || len(items) != 0 {
		t.Fatalf("bob: %d items, %v", len(items), err)
	}
	// Still unreadable: nothing leaves, and the error says why.
	if res, err := tablet.SendWaiting(ctx); err == nil || len(res) != 0 || len(tablet.Waiting) != 1 {
		t.Fatalf("send waiting: %d sent, %v", len(res), err)
	}
	tablet.HTTP = working
	res, err := tablet.SendWaiting(ctx)
	if err != nil || len(res) != 1 || res[0].Err != nil {
		t.Fatalf("send waiting: %+v %v", res, err)
	}
	if tablet.Device.Cert.ActiveFrom > uint64(w.clk.Now().Unix()) {
		t.Fatal("the tablet still holds its certificate from before the confirmation")
	}
	got := openChecked(t, bob)
	if len(got) != 1 || got[0].Letter.Body != "Hello from the tablet" {
		t.Fatalf("bob: %+v", got)
	}
}
