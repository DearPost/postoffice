package office

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// A device id stands for one device for ever (PROTOCOL.md, section 6.4).
// These tests try to get around the 24 hours an unconfirmed device waits
// by giving the id of an active device to another key.

// certAs makes a certificate for a device id with another device key, as
// the holder of the identity key can.
func certAs(t *testing.T, identity, key *dearpost.SigningKey, like dearpost.DeviceCertificate, change func(*dearpost.DeviceCertificate)) dearpost.DeviceCertificate {
	t.Helper()
	c := like
	if key != nil {
		c.DeviceKey = key.Public()
	}
	if change != nil {
		change(&c)
	}
	if err := c.Sign(identity); err != nil {
		t.Fatal(err)
	}
	return c
}

// deviceClient makes a client for a new device of addr that waits until
// activeFrom.
func deviceClient(t *testing.T, w *world, base, addr string, identity *dearpost.SigningKey, activeFrom time.Time) *client.Client {
	t.Helper()
	d, err := dearpost.NewDevice(addr, identity, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetActiveFrom(uint64(activeFrom.Unix())); err != nil {
		t.Fatal(err)
	}
	c := client.New(base, d)
	c.Now = w.clk.Now
	return c
}

// TestWaitingDeviceCannotTakeOver runs the attack of someone who holds the
// identity key: a device that adds itself gives the id of the owner's
// active phone to a key of its own, acts as the phone, makes itself active
// at once and revokes the owner's devices.
func TestWaitingDeviceCannotTakeOver(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	const addr = "alice@a.test"
	base := w.offices["a.test"].base
	phone := w.user(addr)
	identity := phone.Device.Identity
	cur, err := phone.Lookup(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	thief := deviceClient(t, w, base, addr, identity, w.clk.Now().Add(24*time.Hour+time.Minute))

	// The thief's device adds itself and takes the phone's id along.
	taken := certAs(t, identity, thief.Device.Key, phone.Device.Cert, nil)
	rec, err := dearpost.NewRecord(identity, addr, cur.Version+1, []dearpost.DeviceCertificate{taken, thief.Device.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := thief.UpdateRecord(ctx, rec); !client.IsCode(err, dearpost.ErrCodeForbidden) {
		t.Fatalf("a device that adds itself took the id of the phone: %v", err)
	}

	// Added as the rules allow, it waits. A request in the phone's name with
	// the thief's key is not the phone's.
	rec, _ = dearpost.NewRecord(identity, addr, cur.Version+1, []dearpost.DeviceCertificate{cur.Devices[0], thief.Device.Cert}, nil)
	if err := thief.UpdateRecord(ctx, rec); err != nil {
		t.Fatalf("a device that adds itself: %v", err)
	}
	fake := deviceClient(t, w, base, addr, identity, w.clk.Now())
	fake.Device.Key, fake.Device.ID, fake.Device.Cert = thief.Device.Key, phone.Device.ID, taken
	active := certAs(t, identity, nil, thief.Device.Cert, func(c *dearpost.DeviceCertificate) { c.ActiveFrom = uint64(w.clk.Now().Unix()) })
	next, _ := dearpost.NewRecord(identity, addr, rec.Version+1, []dearpost.DeviceCertificate{taken, active}, nil)
	if err := fake.UpdateRecord(ctx, next); !client.IsCode(err, dearpost.ErrCodeUnauthorized) {
		t.Fatalf("a request in the phone's name: %v", err)
	}

	// A second device it adds cannot do it for the first one either: not
	// with another key, not by confirming it, not by revoking the phone.
	second := deviceClient(t, w, base, addr, identity, w.clk.Now().Add(24*time.Hour+time.Minute))
	later := func(c *dearpost.DeviceCertificate) { c.ActiveFrom++ }
	for name, x := range map[string]struct {
		devices []dearpost.DeviceCertificate
		revoked [][]byte
	}{
		"another key for the phone":  {[]dearpost.DeviceCertificate{taken, thief.Device.Cert, second.Device.Cert}, nil},
		"the first device confirmed": {[]dearpost.DeviceCertificate{cur.Devices[0], active, second.Device.Cert}, nil},
		"the phone later active":     {[]dearpost.DeviceCertificate{certAs(t, identity, nil, cur.Devices[0], later), thief.Device.Cert, second.Device.Cert}, nil},
		"the phone signed again":     {[]dearpost.DeviceCertificate{certAs(t, identity, nil, cur.Devices[0], nil), thief.Device.Cert, second.Device.Cert}, nil},
		"the phone revoked":          {[]dearpost.DeviceCertificate{cur.Devices[0], thief.Device.Cert, second.Device.Cert}, [][]byte{phone.Device.ID}},
		"the phone replaced":         {[]dearpost.DeviceCertificate{thief.Device.Cert, second.Device.Cert}, [][]byte{phone.Device.ID}},
	} {
		next, err := dearpost.NewRecord(identity, addr, rec.Version+1, x.devices, x.revoked)
		if err != nil {
			t.Fatal(err)
		}
		if err := second.UpdateRecord(ctx, next); !client.IsCode(err, dearpost.ErrCodeForbidden) {
			t.Errorf("a device that adds itself with %s: %v", name, err)
		}
	}
	if err := second.UpdateRecord(ctx, next); !client.IsCode(err, dearpost.ErrCodeUnauthorized) {
		t.Fatalf("a device in no record: %v", err)
	}

	// The owner still acts for the address and revokes the thief's device.
	if next, err = dearpost.NewRecord(identity, addr, rec.Version+1, rec.Devices, [][]byte{thief.Device.ID}); err != nil {
		t.Fatal(err)
	}
	if err := phone.UpdateRecord(ctx, next); err != nil {
		t.Fatalf("the phone revokes the device: %v", err)
	}
	// Adding another device with the list of revoked ones exchanged would
	// bring the revoked one back.
	swapped, _ := dearpost.NewRecord(identity, addr, next.Version+1, append(next.Devices, second.Device.Cert), [][]byte{phone.Device.ID})
	if err := second.UpdateRecord(ctx, swapped); !client.IsCode(err, dearpost.ErrCodeForbidden) {
		t.Fatalf("a device that adds itself exchanged the revoked ones: %v", err)
	}
	// Nor does the revoked device come back by adding itself again.
	again, _ := dearpost.NewRecord(identity, addr, next.Version+1, next.Devices, nil)
	if err := thief.UpdateRecord(ctx, again); !client.IsCode(err, dearpost.ErrCodeForbidden) {
		t.Fatalf("a revoked device came back: %v", err)
	}
}

// TestDeviceIDsKeepTheirDevice checks what an active device may change: it
// confirms, adds and revokes devices, and nothing else.
func TestDeviceIDsKeepTheirDevice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	const addr = "alice@a.test"
	base := w.offices["a.test"].base
	phone := w.user(addr)
	identity := phone.Device.Identity
	stranger := w.user("bob@a.test")
	laptop := deviceClient(t, w, base, addr, identity, w.clk.Now().Add(24*time.Hour+time.Minute))
	tablet := deviceClient(t, w, base, addr, identity, w.clk.Now())
	first, err := phone.Lookup(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := dearpost.NewRecord(identity, addr, 2, []dearpost.DeviceCertificate{phone.Device.Cert, laptop.Device.Cert, tablet.Device.Cert}, nil)
	if err := phone.UpdateRecord(ctx, cur); err != nil {
		t.Fatal(err)
	}
	other, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	p, l, tb := phone.Device.Cert, laptop.Device.Cert, tablet.Device.Cert
	confirmed := certAs(t, identity, nil, l, func(c *dearpost.DeviceCertificate) { c.ActiveFrom = uint64(w.clk.Now().Unix()) })
	refused := func(name string, devices []dearpost.DeviceCertificate, revoked [][]byte) {
		t.Helper()
		next, err := dearpost.NewRecord(identity, addr, cur.Version+1, devices, revoked)
		if err != nil {
			t.Fatal(err)
		}
		if err := phone.UpdateRecord(ctx, next); !client.IsCode(err, dearpost.ErrCodeForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	accepted := func(name string, devices []dearpost.DeviceCertificate, revoked [][]byte) {
		t.Helper()
		next, err := dearpost.NewRecord(identity, addr, cur.Version+1, devices, revoked)
		if err != nil {
			t.Fatal(err)
		}
		if err := phone.UpdateRecord(ctx, next); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cur = next
	}
	refused("another device key", []dearpost.DeviceCertificate{p, certAs(t, identity, other, l, nil), tb}, nil)
	refused("another device key for the sender", []dearpost.DeviceCertificate{certAs(t, identity, other, p, nil), l, tb}, nil)
	refused("another created", []dearpost.DeviceCertificate{p, certAs(t, identity, nil, l, func(c *dearpost.DeviceCertificate) { c.Created-- }), tb}, nil)
	refused("a later active_from", []dearpost.DeviceCertificate{p, l, certAs(t, identity, nil, tb, func(c *dearpost.DeviceCertificate) { c.ActiveFrom++ })}, nil)
	refused("a device gone without being revoked", []dearpost.DeviceCertificate{p, l}, nil)

	// A waiting device does not confirm itself; the phone confirms it.
	self, _ := dearpost.NewRecord(identity, addr, cur.Version+1, []dearpost.DeviceCertificate{p, confirmed, tb}, nil)
	if err := laptop.UpdateRecord(ctx, self); !client.IsCode(err, dearpost.ErrCodeDeviceWaiting) {
		t.Fatalf("a waiting device confirmed itself: %v", err)
	}
	accepted("confirm the laptop", []dearpost.DeviceCertificate{p, confirmed, tb}, nil)
	if _, err := laptop.Inbox(ctx); err != nil {
		t.Fatal(err)
	}
	l = confirmed

	// A revoked device may leave the list of devices, never the list of
	// revoked ones, and its id never becomes a device again.
	accepted("revoke the tablet", []dearpost.DeviceCertificate{p, l}, [][]byte{tablet.Device.ID})
	refused("a revoked device forgotten", []dearpost.DeviceCertificate{p, l}, nil)
	refused("a revoked device back", []dearpost.DeviceCertificate{p, l, tb}, nil)
	refused("a revoked id with a new certificate", []dearpost.DeviceCertificate{p, l, certAs(t, identity, other, tb, nil)}, [][]byte{tablet.Device.ID})

	// The id of a device of another address is not for this one. The log
	// publishes first: an address has a few versions waiting at most.
	w.clk.Advance(time.Hour)
	if err := w.offices["a.test"].kt.closeEpoch(ctx); err != nil {
		t.Fatal(err)
	}
	theirs := certAs(t, identity, other, l, func(c *dearpost.DeviceCertificate) { c.DeviceID = stranger.Device.ID })
	next, _ := dearpost.NewRecord(identity, addr, cur.Version+1, []dearpost.DeviceCertificate{p, l, theirs}, cur.Revoked)
	if err := phone.UpdateRecord(ctx, next); !client.IsCode(err, dearpost.ErrCodeConflict) {
		t.Fatalf("the device id of another address: %v", err)
	}
	if _, err := stranger.Inbox(ctx); err != nil {
		t.Fatalf("the other address after that: %v", err)
	}
	// Going back to the first record is no way out either.
	refused("the first record again", first.Devices, nil)
}

// TestRebindKeepsDeviceIDs checks the two records of a rebind (PROTOCOL.md,
// section 6.7): the new identity takes no device id of the old one, and a
// cancel restores the old devices byte for byte, so that a device that
// still waits does not become active by cancelling a rebind. Such a device
// cancels with the identity key: signed by its device key, the cancel is
// refused like everything that acts for the address (section 6.5).
func TestRebindKeepsDeviceIDs(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	const addr = "alice@a.test"
	alice, err := w.register(addr, p.ios(w.clk, "alice-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	identity := alice.Device.Identity
	waiting := deviceClient(t, w, alice.Base, addr, identity, w.clk.Now().Add(24*time.Hour+time.Minute))
	rec, _ := dearpost.NewRecord(identity, addr, 2, []dearpost.DeviceCertificate{alice.Device.Cert, waiting.Device.Cert}, nil)
	if err := waiting.UpdateRecord(ctx, rec); err != nil {
		t.Fatal(err)
	}

	// The new identity's device with the id of the old phone.
	thief := w.newClient(addr)
	thief.Device.ID = bytes.Clone(alice.Device.ID)
	thief.Device.Cert.DeviceID = thief.Device.ID
	if _, err := thief.Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); !client.IsCode(err, dearpost.ErrCodeBadRequest) {
		t.Fatalf("a rebind to a used device id: %v", err)
	}
	thief = w.newClient(addr)
	if _, err := thief.Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); err != nil {
		t.Fatal(err)
	}

	held, err := waiting.Lookup(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	good, err := dearpost.CancelRebindRecord(held, identity)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(w.clk.Now().Unix())
	active := certAs(t, identity, nil, waiting.Device.Cert, func(c *dearpost.DeviceCertificate) { c.ActiveFrom = now })
	for name, devices := range map[string][]dearpost.DeviceCertificate{
		"itself active":             {alice.Device.Cert, active},
		"its key for the phone":     {certAs(t, identity, waiting.Device.Key, alice.Device.Cert, nil), waiting.Device.Cert},
		"a certificate signed anew": {certAs(t, identity, nil, alice.Device.Cert, nil), waiting.Device.Cert},
		"a device less":             {waiting.Device.Cert},
	} {
		forged, err := dearpost.NewRecord(identity, addr, good.Version, devices, nil)
		if err != nil {
			t.Fatal(err)
		}
		if st := signedPost(t, waiting, "/v0/rebind/cancel", forged); st != http.StatusForbidden {
			t.Errorf("cancel with %s by a device that waits: %d", name, st)
		}
		if st := signedPost(t, alice, "/v0/rebind/cancel", forged); st != http.StatusBadRequest {
			t.Errorf("cancel with %s by an active device: %d", name, st)
		}
		body := dearpost.MustMarshal(forged)
		req, err := http.NewRequest(http.MethodPost, alice.Base+"/v0/rebind/cancel", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", dearpost.ContentType)
		if err := dearpost.SignRequest(req, body, dearpost.HeaderIdentity, addr, identity, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		if a := ownAnswerOf(t, req); a.status != http.StatusBadRequest {
			t.Errorf("cancel with %s by the identity key: %d", name, a.status)
		}
	}
	restored, err := waiting.CancelRebind(ctx)
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if !restored.SameDevices(rec) {
		t.Fatal("the cancel changed the devices")
	}
}
