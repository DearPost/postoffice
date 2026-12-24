package office

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Rebinds of an address whose hosted domain is suspended or passes to
// another owner meanwhile (PROTOCOL.md, sections 5.3 and 6.7).

// TestCancelARebindWithoutTheDomain: whoever took over the registration
// account of a person does not get their address, nor what it is good for,
// by waiting until its domain is gone. The person learns of the rebind and
// cancels it as on a served domain, with a device or with the identity key.
func TestCancelARebindWithoutTheDomain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		closed bool // the domain passed to another owner; otherwise it is suspended
		key    bool // the identity key signs, not a device
	}{
		{"closed, by a device", true, false},
		{"closed, by the identity key", true, true},
		{"suspended, by a device", false, false},
		{"suspended, by the identity key", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, p, owner, st := hostedWorld(t)
			ctx := context.Background()
			a := w.offices["a.test"]
			carol := onDomain(t, w, p, owner, "carol")
			address := carol.Device.Address
			bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
			if err != nil {
				t.Fatal(err)
			}
			next, err := w.register("next@a.test", p.ios(w.clk, "next-apple"), nil)
			if err != nil {
				t.Fatal(err)
			}
			p.dns.clear(st)
			if tc.closed {
				s, err := next.AddDomain(ctx, testHostedName)
				if err != nil {
					t.Fatal(err)
				}
				p.dns.set(s)
			}
			checkHours(w, a, 48)
			thief := w.newClient(address)
			if _, err := thief.Rebind(ctx, p.ios(w.clk, "carol-apple"), 5); err != nil {
				t.Fatal(err)
			}
			if tc.closed {
				untilPassed(t, w, next)
			} else {
				for range 4 * 24 {
					if a.isHosted(testHostedName) {
						checkHours(w, a, 1)
					}
				}
				if a.isHosted(testHostedName) {
					t.Fatal("still served")
				}
			}

			// Whoever has the identity key only, from the recovery code,
			// knows nothing of the post office yet.
			ask := func() (dearpost.AddressRecord, error) { return carol.Lookup(ctx, address) }
			cancel := carol.CancelRebind
			if tc.key {
				d, err := dearpost.NewDevice(address, carol.Device.Identity, w.clk.Now())
				if err != nil {
					t.Fatal(err)
				}
				code := client.New(a.base, d)
				code.Now = w.clk.Now
				ask = func() (dearpost.AddressRecord, error) { return code.LookupOwn(ctx) }
				cancel = code.CancelRebindOwn
			}
			// own returns the record the person gets for their address.
			own := func() dearpost.AddressRecord {
				t.Helper()
				rec, err := ask()
				if !tc.closed {
					if err != nil {
						t.Fatalf("own lookup: %v", err)
					}
					return rec
				}
				return closedWith(t, err)
			}
			_, stranger := bob.Lookup(ctx, address)
			if rec := own(); !rec.RebindPending(w.clk.Now()) || rec.Version != 2 {
				t.Fatalf("the own record: %+v", rec)
			}
			if tc.closed {
				// Whatever a device asks for, it hears of the rebind: its
				// alert went with what waited for the address.
				_, err := carol.Inbox(ctx)
				if rec := closedWith(t, err); !rec.RebindPending(w.clk.Now()) {
					t.Fatalf("the record of a refused request: %+v", rec)
				}
			} else if n := inboxItems(t, carol); len(n) != 1 || n[0].Rebind == nil {
				t.Fatalf("the alert: %+v", n)
			}

			rec, err := cancel(ctx)
			if err != nil {
				t.Fatalf("cancel: %v", err)
			}
			if rec.Rebind != nil || rec.Version != 3 || !rec.IdentityKey.Equal(carol.Device.Identity.Public()) {
				t.Fatalf("the restored record: %+v", rec)
			}
			if rec := own(); rec.Rebind != nil || rec.Version != 3 {
				t.Fatalf("the own record after the cancel: %+v", rec)
			}
			// Nobody else sees more of the address than before.
			if _, err := bob.Lookup(ctx, address); stranger == nil || errCode(err) != errCode(stranger) {
				t.Fatalf("somebody else's lookup: %v, before the cancel %v", err, stranger)
			}

			// The hold ends, and the thief has nothing of it.
			w.clk.Advance(dearpost.RebindHold + time.Minute)
			a.Sweep(ctx)
			if _, err := thief.CompleteRebind(ctx); err == nil {
				t.Fatal("the thief completed the rebind")
			}
			if _, err := thief.ChangeAddress(ctx, "carol.moved@a.test", client.ChangeOptions{}); err == nil {
				t.Fatal("the thief changed the address")
			}
			if _, err := thief.Inbox(ctx); errCode(err) != dearpost.ErrCodeUnauthorized {
				t.Fatalf("the thief's inbox: %v", err)
			}
			if tc.closed {
				mustMove(t, carol, "carol.new@a.test", client.ChangeOptions{})
				return
			}
			p.dns.set(st)
			checkHours(w, a, 24)
			if !a.isHosted(testHostedName) {
				t.Fatal("not served again")
			}
			send1(t, bob, address, "Hello", client.SendOptions{})
			if got := openAll(t, carol); len(got) != 1 {
				t.Fatalf("%d letters", len(got))
			}
		})
	}
}

// closedWith returns the last record an address-closed answer carries.
func closedWith(t *testing.T, err error) dearpost.AddressRecord {
	t.Helper()
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed || ae.Record == nil {
		t.Fatalf("not address-closed with a record: %v", err)
	}
	return *ae.Record
}

// TestNoRebindOfAClosedAddress: a rebind that was asked for before the
// address was closed is refused after it.
func TestNoRebindOfAClosedAddress(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	a := w.offices["a.test"]
	carol := onDomain(t, w, p, owner, "carol")
	passDomain(t, w, p, st, "next")
	_, err := carol.LookupOwn(ctx)
	last := closedWith(t, err)

	// The ticket as it was given out just before.
	thief := w.newClient(carol.Device.Address)
	from := uint64(w.clk.Now().Add(dearpost.RebindHold).Unix()) + 1
	ticket := dearpost.RebindTicket{Record: last, ActiveFrom: from,
		Ticket: a.secrets.newTicket(last.Address, thief.Device.Identity.Public().Fingerprint(), last.Version, from, w.clk.Now())}
	if err := thief.Device.SetActiveFrom(from); err != nil {
		t.Fatal(err)
	}
	rec, err := dearpost.NewRebindRecord(ticket, thief.Device.Identity, []dearpost.DeviceCertificate{thief.Device.Cert})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := thief.Device.MakePrekeys(5, true, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if e := a.commitRebind(ctx, &dearpost.RebindCommit{Ticket: ticket.Ticket, Record: rec, Prekeys: keys}); e == nil || e.code != dearpost.ErrCodeAddressClosed {
		t.Fatalf("commit: %v", e)
	}
	if _, err := a.store.RebindState(ctx, last.Address); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a rebind is stored: %v", err)
	}
	if _, err := thief.Rebind(ctx, p.ios(w.clk, "carol-apple"), 5); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("a new one: %v", err)
	}
	mustMove(t, carol, "carol.new@a.test", client.ChangeOptions{})
}
