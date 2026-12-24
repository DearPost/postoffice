package office

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// No limit is a dead end (PROTOCOL.md, sections 5.3, 6.8 and 9.1): every
// refusal says when it passes, or that something the person can do now
// passes it, and it does pass then.

const day = 24 * time.Hour

// untilOf returns when a refusal says it passes, the zero time if it does
// not say.
func untilOf(err error) time.Time {
	var e *client.APIError
	if errors.As(err, &e) {
		return e.Until
	}
	return time.Time{}
}

func settingsOf(t *testing.T, c *client.Client) dearpost.SettingsResponse {
	t.Helper()
	_, s, err := c.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// left is a place count of the settings, -1 if it is absent.
func left(n *uint64) int {
	if n == nil {
		return -1
	}
	return int(*n)
}

// TestPlaceOfADeletedAddress: whoever deleted an address has its place back
// at the time the answer to the deletion says.
func TestPlaceOfADeletedAddress(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	app := p.ios(w.clk, "vera-apple")
	var cs []*client.Client
	for i, name := range []string{"vera", "vera.work", "vera.garden"} {
		c, err := w.register(name+"@a.test", app, nil)
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
		if s := settingsOf(t, c); left(s.AddressesLeft) != 2-i || s.AddressesNext != 0 || left(s.OwnDomainAddressesLeft) != 10 || s.OwnDomainAddressesNext != 0 {
			t.Fatalf("after %d addresses: %+v", i+1, s)
		}
	}
	// All places are held by addresses in use: nothing comes back by
	// itself, so the refusal names no time.
	_, err := w.register("vera.sea@a.test", app, nil)
	if errCode(err) != dearpost.ErrCodeAccountLimit || !untilOf(err).IsZero() {
		t.Fatalf("a fourth address: %v, until %v", err, untilOf(err))
	}
	del, err := cs[2].DeleteAddress(ctx)
	if err != nil || !del.PlaceAt.Equal(del.At) || del.At.Sub(w.clk.Now()).Round(time.Minute) != 7*day {
		t.Fatalf("deletion %+v, %v", del, err)
	}
	_, err = w.register("vera.sea@a.test", app, nil)
	if errCode(err) != dearpost.ErrCodeAccountLimit || !untilOf(err).Equal(del.PlaceAt) {
		t.Fatalf("while the deletion waits: %v, until %v, not %v", err, untilOf(err), del.PlaceAt)
	}
	if s := settingsOf(t, cs[0]); left(s.AddressesLeft) != 0 || s.AddressesNext != uint64(del.PlaceAt.Unix()) {
		t.Fatalf("settings while it waits: %+v", s)
	}
	w.clk.Advance(del.PlaceAt.Sub(w.clk.Now()) + time.Second)
	a.Sweep(ctx)
	if s := settingsOf(t, cs[0]); left(s.AddressesLeft) != 1 || s.AddressesNext != 0 {
		t.Fatalf("settings at the time named: %+v", s)
	}
	if _, err = w.register("vera.sea@a.test", app, nil); err != nil {
		t.Fatalf("at the time the refusal named: %v", err)
	}
	// The name itself goes to nobody again, not even to its last owner.
	if _, err := w.register("vera.garden@a.test", p.ios(w.clk, "other-apple"), nil); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("the deleted name: %v", err)
	}
}

// TestChangesOfAddressComeBack: a person out of changes is told when there
// are more, in the refusal and in the settings.
func TestChangesOfAddressComeBack(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	c := w.user("vera@a.test")
	name := 0
	change := func() error {
		name++
		_, err := c.ChangeAddress(ctx, fmt.Sprintf("vera.%d@a.test", name), client.ChangeOptions{Hide: true})
		w.clk.Advance(2 * time.Hour)
		return err
	}
	for _, wait := range []time.Duration{7 * day, 30 * day, 365 * day} {
		var last time.Time
		for range 3 {
			last = w.clk.Now()
			if err := change(); err != nil {
				t.Fatal(err)
			}
		}
		err := change()
		if errCode(err) != dearpost.ErrCodeChangeLimit || untilOf(err).Sub(last).Round(time.Minute) != wait {
			t.Fatalf("a change too many: %v, %v after the last, not %v", err, untilOf(err).Sub(last), wait)
		}
		if s := settingsOf(t, c); left(s.ChangesLeft) != 0 || s.ChangesNext != uint64(untilOf(err).Unix()) || left(s.AddressesLeft) != -1 {
			t.Fatalf("settings: %+v", s)
		}
		w.clk.Advance(untilOf(err).Sub(w.clk.Now()))
		if s := settingsOf(t, c); left(s.ChangesLeft) != 3 || s.ChangesNext != 0 {
			t.Fatalf("settings at the time named: %+v", s)
		}
	}
	if err := change(); err != nil {
		t.Fatal(err)
	}
}

// TestDeviceLimitSaysWhen: the refusal of a phone that registered as many
// addresses as it may names a time at which it may register again.
func TestDeviceLimitSaysWhen(t *testing.T) {
	w, p := newAttestedWorld(t, 2, "a.test")
	app := func(sub string) *iosApp {
		a := p.ios(w.clk, sub)
		a.deviceToken = []byte("dc-one-phone")
		return a
	}
	for _, x := range []string{"one", "two"} {
		if _, err := w.register(x+"@a.test", app(x+"-apple"), nil); err != nil {
			t.Fatal(err)
		}
	}
	_, err := w.register("three@a.test", app("three-apple"), nil)
	until := untilOf(err)
	if errCode(err) != dearpost.ErrCodeDeviceLimit || !until.After(w.clk.Now()) || until.Sub(w.clk.Now()) > 31*day {
		t.Fatalf("a third registration on the phone: %v, until %v at %v", err, until, w.clk.Now())
	}
	w.clk.Advance(until.Sub(w.clk.Now()) - time.Minute)
	if _, err := w.register("three@a.test", app("three-apple"), nil); errCode(err) != dearpost.ErrCodeDeviceLimit {
		t.Fatalf("a minute before: %v", err)
	}
	w.clk.Advance(time.Minute)
	if _, err := w.register("three@a.test", app("three-apple"), nil); err != nil {
		t.Fatalf("at the time the refusal named: %v", err)
	}
}

// TestOwnDomainAddresses: the addresses somebody registers on a domain they
// host here use neither the places of their account nor the allowance of
// the phone, and have 10 places of their own. Anybody else's there count as
// anywhere.
func TestOwnDomainAddresses(t *testing.T) {
	w, p := newAttestedWorld(t, 3, "a.test")
	ctx := context.Background()
	app := p.ios(w.clk, "owner-apple")
	owner, err := w.register("holder@a.test", app, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := owner.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(st)
	if st, err = owner.VerifyDomain(ctx, testHostedName); err != nil || st.State != dearpost.DomainActive {
		t.Fatalf("verify: %+v %v", st, err)
	}
	on := func(name string, a client.Attester) (*client.Client, error) {
		t.Helper()
		g, err := owner.GrantAddress(ctx, name+"@"+testHostedName)
		if err != nil {
			t.Fatal(err)
		}
		return w.register(name+"@"+testHostedName, a, g.Grant)
	}
	var last *client.Client
	for i := range 10 {
		if last, err = on(fmt.Sprintf("own%d", i), app); err != nil {
			t.Fatalf("address %d on the own domain: %v", i+1, err)
		}
	}
	if s := settingsOf(t, owner); left(s.AddressesLeft) != 2 || left(s.OwnDomainAddressesLeft) != 0 {
		t.Fatalf("settings: %+v", s)
	}
	if _, err := on("own10", app); errCode(err) != dearpost.ErrCodeAccountLimit || !untilOf(err).IsZero() {
		t.Fatalf("an eleventh address: %v", err)
	}
	del, err := last.DeleteAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := on("own10", app); errCode(err) != dearpost.ErrCodeAccountLimit || !untilOf(err).Equal(del.PlaceAt) {
		t.Fatalf("while one is being deleted: %v, until %v", err, untilOf(err))
	}
	if s := settingsOf(t, owner); s.OwnDomainAddressesNext != uint64(del.PlaceAt.Unix()) || s.AddressesNext != 0 {
		t.Fatalf("settings while one is being deleted: %+v", s)
	}
	// The phone may still register the two other addresses of the account.
	for _, name := range []string{"holder.two@a.test", "holder.three@a.test"} {
		if _, err := w.register(name, app, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Somebody else's address there uses a place of theirs.
	guest := p.ios(w.clk, "guest-apple")
	c, err := on("guest", guest)
	if err != nil {
		t.Fatal(err)
	}
	if s := settingsOf(t, c); left(s.AddressesLeft) != 2 || left(s.OwnDomainAddressesLeft) != 10 {
		t.Fatalf("settings of a guest: %+v", s)
	}
}

// TestGrantBeyondLimits: a registration with the operator's grant "beyond
// limits" passes the limits of the account and the phone, and uses neither.
// Any other grant does not.
func TestGrantBeyondLimits(t *testing.T) {
	w, p := newAttestedWorld(t, 3, "a.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	app := p.ios(w.clk, "vera-apple")
	var first *client.Client
	for i := range 3 {
		c, err := w.register(fmt.Sprintf("vera%d@a.test", i), app, nil)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = c
		}
	}
	grant := func(name string, beyond bool) []byte {
		t.Helper()
		code, err := GrantName(ctx, a.cfg.DataDir, name, beyond, w.clk.Now().Add(day))
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	if _, err := w.register("vera.x@a.test", app, grant("vera.x@a.test", false)); errCode(err) != dearpost.ErrCodeAccountLimit {
		t.Fatalf("with a grant of the name only: %v", err)
	}
	beyond := grant("vera.y@a.test", true)
	if _, err := w.register("vera.z@a.test", app, beyond); errCode(err) != dearpost.ErrCodeAccountLimit {
		t.Fatalf("with the grant of another name: %v", err)
	}
	// It stands in for no attestation.
	if got := postRegisterGrant(t, w, "vera.y@a.test", true, nil, beyond); got.code() == "" {
		t.Fatal("a grant stood in for the attestation")
	}
	if _, err := w.register("vera.y@a.test", app, beyond); err != nil {
		t.Fatalf("with the grant beyond the limits: %v", err)
	}
	if s := settingsOf(t, first); left(s.AddressesLeft) != 0 || s.AddressesNext != 0 {
		t.Fatalf("settings: %+v", s)
	}
	// Another account on the same phone, which registered 3 this month.
	other := p.ios(w.clk, "other-apple")
	other.deviceToken = app.deviceToken
	if _, err := w.register("other@a.test", other, nil); errCode(err) != dearpost.ErrCodeDeviceLimit {
		t.Fatalf("a full phone: %v", err)
	}
	if _, err := w.register("other@a.test", other, grant("other@a.test", true)); err != nil {
		t.Fatalf("a full phone, with the grant: %v", err)
	}
	c, err := w.register("other.two@a.test", p.ios(w.clk, "other-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := settingsOf(t, c); left(s.AddressesLeft) != 2 {
		t.Fatalf("the granted address uses a place: %+v", s)
	}
}
