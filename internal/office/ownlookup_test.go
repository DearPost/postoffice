package office

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// ownAnswer is what a client sees of an answer: its status, its body and
// its headers but the office's time, which changes from one answer to the
// next.
type ownAnswer struct {
	status int
	body   []byte
	header http.Header
}

func (a ownAnswer) same(b ownAnswer) bool {
	if a.status != b.status || !bytes.Equal(a.body, b.body) || len(a.header) != len(b.header) {
		return false
	}
	for k, v := range a.header {
		if w := b.header.Values(k); len(w) != len(v) || len(v) > 0 && v[0] != w[0] {
			return false
		}
	}
	return true
}

// getOwnAnswer sends GET /v0/address/{address} to base, signed by sign if it
// is not nil, and returns the answer.
func getOwnAnswer(t *testing.T, base, address string, sign func(*http.Request)) ownAnswer {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+"/v0/address/"+url.PathEscape(address), nil)
	if err != nil {
		t.Fatal(err)
	}
	if sign != nil {
		sign(req)
	}
	return ownAnswerOf(t, req)
}

// ownAnswerOf sends req and returns the answer.
func ownAnswerOf(t *testing.T, req *http.Request) ownAnswer {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	h := resp.Header.Clone()
	h.Del("Date")
	h.Del(dearpost.HeaderTime)
	return ownAnswer{resp.StatusCode, body, h}
}

// asIdentity signs a request as the identity key of signer.
func asIdentity(t *testing.T, signer string, key *dearpost.SigningKey, now time.Time) func(*http.Request) {
	return func(req *http.Request) {
		if err := dearpost.SignRequest(req, nil, dearpost.HeaderIdentity, signer, key, now); err != nil {
			t.Fatal(err)
		}
	}
}

// A person who lost every device and kept only the identity key, as in the
// recovery code, looks the address up with that key, joins as a new
// device and gets letters once the device is active, 24 hours later
// (PROTOCOL.md, sections 6.5, 9.3 and 9.7).
func TestRestoreWithIdentityKeyOnly(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	const addr = "alice@a.test"
	lost := w.user(addr)
	bob := w.user("bob@b.test")

	// Every device is lost; the identity key comes back from the code.
	identity, err := dearpost.SigningKeyFromSeed(lost.Device.Identity.Seed())
	if err != nil {
		t.Fatal(err)
	}
	lostID := lost.Device.ID
	now := w.clk.Now()
	dev, err := dearpost.NewDevice(addr, identity, now)
	if err != nil {
		t.Fatal(err)
	}
	dev.Cert.ActiveFrom = uint64(now.Add(24*time.Hour + time.Minute).Unix())
	if err := dev.Cert.Sign(identity); err != nil {
		t.Fatal(err)
	}
	c := client.New(w.offices["a.test"].base, dev)
	c.Now = w.clk.Now

	// The new device signs nothing the office knows yet.
	if _, err := c.Lookup(ctx, addr); !client.IsCode(err, dearpost.ErrCodeUnauthorized) {
		t.Fatalf("lookup by a device in no record: %v", err)
	}
	rec, err := c.LookupOwn(ctx)
	if err != nil {
		t.Fatalf("lookup with the identity key: %v", err)
	}
	if rec.Version != 1 || len(rec.Devices) != 1 || !bytes.Equal(rec.Devices[0].DeviceID, lostID) {
		t.Fatalf("record %+v", rec)
	}

	// It joins as a device that becomes active 24 hours later, and
	// prepares its prekeys meanwhile.
	joined, err := dearpost.NewRecord(identity, addr, rec.Version+1, append(rec.Devices, dev.Cert), rec.Revoked)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateRecord(ctx, joined); err != nil {
		t.Fatalf("join: %v", err)
	}
	if _, err := c.UploadPrekeys(ctx, 10, true); err != nil {
		t.Fatal(err)
	}

	// Until it is active it changes nothing: it can neither make itself
	// active early nor revoke the lost device.
	early := dev.Cert
	early.ActiveFrom = uint64(now.Unix())
	if err := early.Sign(identity); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]struct {
		devices []dearpost.DeviceCertificate
		revoked [][]byte
	}{
		"active at once":      {[]dearpost.DeviceCertificate{rec.Devices[0], early}, nil},
		"revoke the lost one": {joined.Devices, [][]byte{lostID}},
	} {
		next, err := dearpost.NewRecord(identity, addr, joined.Version+1, r.devices, r.revoked)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.UpdateRecord(ctx, next); !client.IsCode(err, dearpost.ErrCodeDeviceWaiting) {
			t.Fatalf("%s before the device is active: %v", name, err)
		}
	}

	// A letter written now is sealed for the active devices only: the lost
	// one, not the new one.
	waiting, err := bob.Send(ctx, addr, "Are you there?", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if items, err := c.Inbox(ctx); err != nil || len(items) != 0 {
		t.Fatalf("the new device got %d items before it was active: %v", len(items), err)
	}

	// From its active_from on, it receives letters and acts for the
	// address: it revokes the lost device.
	w.clk.Advance(24*time.Hour + 2*time.Minute)
	if _, err := bob.Send(ctx, addr, "Welcome back.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if l := openAll(t, c); len(l) != 1 || l[0].Letter.Body != "Welcome back." {
		t.Fatalf("the new device got %+v", l)
	}
	revoked, err := dearpost.NewRecord(identity, addr, joined.Version+1, joined.Devices, [][]byte{lostID})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateRecord(ctx, revoked); err != nil {
		t.Fatalf("revoke the lost device: %v", err)
	}
	b, err := bob.Claim(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Prekeys) != 1 || !bytes.Equal(b.Prekeys[0].DeviceID, dev.ID) {
		t.Fatalf("prekeys of %d devices after the revocation", len(b.Prekeys))
	}
	// The letter that waited for the lost device only comes back to its
	// sender, who can send it again.
	w.offices["a.test"].Sweep(ctx)
	w.offices["b.test"].Sweep(ctx)
	returned := false
	for _, it := range inboxItems(t, bob) {
		if it.Return != nil && bytes.Equal(it.Return.EnvelopeID, waiting.EnvelopeID) {
			returned = true
		}
	}
	if !returned {
		t.Fatal("the letter sealed for the lost device did not come back")
	}
}

// A lookup signed by an identity key that is not the address's, for an
// address that does not exist, or that is not served here, gets exactly the
// answer of an unsigned or badly signed lookup, so it tells nothing about
// which addresses exist.
func TestOwnLookupAnswersLikeUnsigned(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	base := w.offices["a.test"].base
	now := w.clk.Now()
	stranger, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}

	want := getOwnAnswer(t, base, "alice@a.test", nil)
	if want.status != http.StatusUnauthorized {
		t.Fatalf("unsigned lookup: %d", want.status)
	}
	forged := func(req *http.Request) {
		// Alice's device named, another key signing.
		if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(alice.Device.ID), stranger, now); err != nil {
			t.Fatal(err)
		}
	}
	valid := asIdentity(t, "alice@a.test", alice.Device.Identity, now)
	for name, c := range map[string]struct {
		address string
		sign    func(*http.Request)
	}{
		"badly signed by a device":     {"alice@a.test", forged},
		"another identity key":         {"alice@a.test", asIdentity(t, "alice@a.test", stranger, now)},
		"no such address":              {"absent@a.test", asIdentity(t, "absent@a.test", stranger, now)},
		"no such address, her key":     {"absent@a.test", asIdentity(t, "absent@a.test", alice.Device.Identity, now)},
		"another signer":               {"alice@a.test", asIdentity(t, "absent@a.test", alice.Device.Identity, now)},
		"an address of another office": {"bob@b.test", asIdentity(t, "bob@b.test", stranger, now)},
		"too old":                      {"alice@a.test", asIdentity(t, "alice@a.test", alice.Device.Identity, now.Add(-time.Hour))},
		"not a valid address":          {"al@a.test", asIdentity(t, "al@a.test", stranger, now)},
	} {
		if got := getOwnAnswer(t, base, c.address, c.sign); !got.same(want) {
			t.Errorf("%s: %d %x %v, want %d %x %v", name, got.status, got.body, got.header, want.status, want.body, want.header)
		}
	}

	// Signed by her identity key, the lookup answers her record and its
	// proof, as a lookup by a device does; the same request again is a
	// replay.
	req, err := http.NewRequest(http.MethodGet, base+"/v0/address/alice@a.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	valid(req)
	first := getOwnAnswer(t, base, "alice@a.test", func(r *http.Request) { r.Header = req.Header.Clone() })
	if first.status != http.StatusOK {
		t.Fatalf("own lookup: %d %x", first.status, first.body)
	}
	var lr dearpost.LookupResponse
	if err := dearpost.Unmarshal(first.body, &lr); err != nil || lr.Record.Address != "alice@a.test" || lr.KTProof == nil {
		t.Fatalf("own lookup answered %+v, %v", lr, err)
	}
	byDevice, err := alice.Lookup(ctx, "alice@a.test")
	if err != nil || !bytes.Equal(dearpost.MustMarshal(byDevice), dearpost.MustMarshal(lr.Record)) {
		t.Fatalf("the record differs from a device's lookup: %v", err)
	}
	if again := getOwnAnswer(t, base, "alice@a.test", func(r *http.Request) { r.Header = req.Header.Clone() }); !again.same(want) {
		t.Fatalf("replayed own lookup: %d", again.status)
	}
}

// Own lookups that fail are limited per network, those that pass per
// address; failures never keep the owner from her record.
func TestOwnLookupLimits(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	carol := w.user("carol@a.test")
	base := w.offices["a.test"].base
	stranger, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	for i := range identityFailuresBurst {
		if got := getOwnAnswer(t, base, "alice@a.test", asIdentity(t, "alice@a.test", stranger, w.clk.Now())); got.status != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i, got.status)
		}
	}
	if got := getOwnAnswer(t, base, "alice@a.test", asIdentity(t, "alice@a.test", stranger, w.clk.Now())); got.status != http.StatusTooManyRequests || got.header.Get("Retry-After") == "" {
		t.Fatalf("failures past the network's budget: %d", got.status)
	}
	// The owner, from the same network, still gets her record, up to the
	// budget of her address.
	own := client.New(base, alice.Device)
	own.Now = w.clk.Now
	for i := range ownLookupsBurst {
		if _, err := own.LookupOwn(ctx); err != nil {
			t.Fatalf("own lookup %d: %v", i, err)
		}
	}
	if _, err := own.LookupOwn(ctx); !client.IsCode(err, dearpost.ErrCodeRateLimited) {
		t.Fatalf("own lookups past the address's budget: %v", err)
	}
	// Another address has a budget of its own.
	if _, err := carol.LookupOwn(ctx); err != nil {
		t.Fatalf("another address: %v", err)
	}
	// Budgets refill with time.
	w.clk.Advance(time.Hour)
	if _, err := own.LookupOwn(ctx); err != nil {
		t.Fatalf("an hour later: %v", err)
	}
}

// The descriptor says how the post office registers new addresses, under
// its signature (PROTOCOL.md, section 5.1).
func TestDescriptorStatesRegistration(t *testing.T) {
	open := newWorld(t, 64<<20, "a.test")
	closed := newWorldCfg(t, func(c *Config) { c.Registration = RegistrationClosed }, "a.test")
	attested, _ := newAttestedWorld(t, 0, "a.test")
	for want, w := range map[string]*world{RegistrationOpen: open, RegistrationClosed: closed, RegistrationAttested: attested} {
		resp, err := http.Get(w.offices["a.test"].base + "/.well-known/dearpost?domain=a.test")
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		var d dearpost.OfficeDescriptor
		if err := dearpost.Unmarshal(data, &d); err != nil {
			t.Fatal(err)
		}
		if d.Registration != want || d.Verify(w.clk.Now()) != nil {
			t.Errorf("descriptor of a %s office says %q, verify %v", want, d.Registration, d.Verify(w.clk.Now()))
		}
	}
}

// A person who lost every device and kept only the identity key cancels a
// rebind that someone with the registration account started: the own
// lookup with the identity key the rebind replaces shows the rebind, and
// a cancel signed by that key restores the old identity (PROTOCOL.md,
// sections 6.7 and 9.2). Then a new device joins as in section 6.5.
func TestRebindCancelWithIdentityKeyOnly(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	const addr = "alice@a.test"
	lost, err := w.register(addr, p.ios(w.clk, "alice-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	base := lost.Base
	identity, err := dearpost.SigningKeyFromSeed(lost.Device.Identity.Seed())
	if err != nil {
		t.Fatal(err)
	}
	lostID := lost.Device.ID

	// Someone who took over the Apple account starts a rebind.
	thief := w.newClient(addr)
	if _, err := thief.Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); err != nil {
		t.Fatal(err)
	}
	held, err := thief.Lookup(ctx, addr)
	if err != nil || held.Rebind == nil {
		t.Fatalf("record on hold: %+v, %v", held, err)
	}

	// The owner, on a new device, with only the code.
	dev, err := dearpost.NewDevice(addr, identity, w.clk.Now().Add(24*time.Hour+time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	c := client.New(base, dev)
	c.Now = w.clk.Now
	rec, err := c.LookupOwn(ctx)
	if err != nil {
		t.Fatalf("own lookup with the replaced identity key: %v", err)
	}
	if rec.Rebind == nil || !rec.Rebind.Previous.IdentityKey.Equal(identity.Public()) || rec.Version != held.Version {
		t.Fatalf("own lookup on hold: %+v", rec)
	}
	// The new identity's key does not sign for the address while the
	// rebind is on hold; its device reads the record as a device.
	if _, err := client.New(base, thief.Device).LookupOwn(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
		t.Fatalf("own lookup with the new identity key on hold: %v", err)
	}

	// A cancel that does not prove the replaced key gets the answer of a
	// cancel without a signature.
	cancel, err := dearpost.CancelRebindRecord(rec, identity)
	if err != nil {
		t.Fatal(err)
	}
	body := dearpost.MustMarshal(cancel)
	post := func(sign func(*http.Request, []byte)) ownAnswer {
		req, err := http.NewRequest(http.MethodPost, base+"/v0/rebind/cancel", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", dearpost.ContentType)
		if sign != nil {
			sign(req, body)
		}
		return ownAnswerOf(t, req)
	}
	as := func(signer string, key *dearpost.SigningKey) func(*http.Request, []byte) {
		return func(req *http.Request, b []byte) {
			if err := dearpost.SignRequest(req, b, dearpost.HeaderIdentity, signer, key, w.clk.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	stranger, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	want := post(nil)
	if want.status != http.StatusUnauthorized {
		t.Fatalf("unsigned cancel: %d", want.status)
	}
	for name, sign := range map[string]func(*http.Request, []byte){
		"another key":            as(addr, stranger),
		"the new identity key":   as(addr, thief.Device.Identity),
		"no such address":        as("absent@a.test", identity),
		"an address in capitals": as("Alice@a.test", identity),
		"no body hash": func(req *http.Request, b []byte) {
			as(addr, identity)(req, b)
			req.Header.Del(dearpost.HeaderBodySHA256)
		},
	} {
		if got := post(sign); !got.same(want) {
			t.Errorf("cancel by %s: %d %x, want %d %x", name, got.status, got.body, want.status, want.body)
		}
	}

	// Signed by the replaced key, the cancel restores the old identity
	// and removes the rebind's device at once.
	restored, err := c.CancelRebindOwn(ctx)
	if err != nil {
		t.Fatalf("cancel with the identity key: %v", err)
	}
	if restored.Rebind != nil || restored.Version != held.Version+1 || !restored.IdentityKey.Equal(identity.Public()) ||
		len(restored.Devices) != 1 || !bytes.Equal(restored.Devices[0].DeviceID, lostID) {
		t.Fatalf("record after the cancel: %+v", restored)
	}
	if _, err := thief.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
		t.Fatalf("the rebind's device after the cancel: %v", err)
	}
	if again, err := c.LookupOwn(ctx); err != nil || again.Version != restored.Version || again.Rebind != nil {
		t.Fatalf("own lookup after the cancel: %+v, %v", again, err)
	}
	// The same cancel sent again after a lost answer gets the same record.
	body = dearpost.MustMarshal(restored)
	if got := post(as(addr, identity)); got.status != http.StatusOK {
		t.Fatalf("the cancel sent again: %d %x", got.status, got.body)
	}

	// The owner's device then joins the restored record, active in 24
	// hours, and the thief cannot start again at once.
	joined, err := dearpost.NewRecord(identity, addr, restored.Version+1, append(restored.Devices, dev.Cert), restored.Revoked)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateRecord(ctx, joined); err != nil {
		t.Fatalf("join after the cancel: %v", err)
	}
	if _, err := w.newClient(addr).Rebind(ctx, p.ios(w.clk, "alice-apple"), 5); errCode(err) != dearpost.ErrCodeRateLimited {
		t.Fatalf("rebind after a cancel: %v", err)
	}
}
