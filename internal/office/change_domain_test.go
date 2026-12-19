package office

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The owner of a hosted domain (PROTOCOL.md, section 5.3) is a person: a
// change of the owner's address, also to one on the domain itself, leaves
// them every right, and a deletion leaves the people on it their addresses.
func TestOwnerOfAHostedDomainChangesAndDeletes(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test", "b.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := w.register("bob@b.test", p.ios(w.clk, "bob-apple"), nil)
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
	if _, err := owner.AddDomain(ctx, "spare.org"); err != nil { // a claim nobody uses
		t.Fatal(err)
	}

	// On a hosted domain a change needs the owner's grant, like a
	// registration; the grant is for that name and used once.
	if _, err := owner.ChangeAddress(ctx, "moritz@"+testHostedName, client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("without a grant: %v", err)
	}
	g, err := owner.GrantAddress(ctx, "moritz@"+testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.ChangeAddress(ctx, "another@"+testHostedName, client.ChangeOptions{Grant: g.Grant}); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("with a grant for another name: %v", err)
	}
	mustMove(t, owner, "moritz@"+testHostedName, client.ChangeOptions{Grant: g.Grant})
	if env := send1(t, bob, "holder@a.test", "Hello", client.SendOptions{}); env.To != "moritz@"+testHostedName {
		t.Fatalf("sealed for %s", env.To)
	}

	// The owner manages the domain from the new address.
	if list, err := owner.Domains(ctx); err != nil || len(list) != 2 {
		t.Fatalf("domains: %+v %v", list, err)
	}
	if again, err := owner.VerifyDomain(ctx, testHostedName); err != nil || again.State != dearpost.DomainActive || again.TXTValue != st.TXTValue {
		t.Fatalf("status: %+v %v", again, err)
	}
	if g, err = owner.GrantAddress(ctx, "carol@"+testHostedName); err != nil {
		t.Fatalf("a grant from the new address: %v", err)
	}
	carol, err := w.register("carol@"+testHostedName, p.ios(w.clk, "carol-apple"), g.Grant)
	if err != nil {
		t.Fatal(err)
	}
	// Another person cannot use it for a change either, once it is used.
	if _, err := bob.ChangeAddress(ctx, "carol@"+testHostedName, client.ChangeOptions{Grant: g.Grant}); err == nil {
		t.Fatal("a used grant at another post office")
	}

	if _, err := owner.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	for _, address := range []string{"moritz@" + testHostedName, "holder@a.test"} {
		if _, err := bob.Lookup(ctx, address); errCode(err) != dearpost.ErrCodeAddressClosed {
			t.Fatalf("%s: %v", address, err)
		}
	}
	// Carol keeps her address, the domain is served on, and nobody gives
	// out addresses on it.
	if _, err := carol.UploadPrekeys(ctx, 5, true); err != nil {
		t.Fatal(err)
	}
	if descriptorStatus(t, a.base, testHostedName) != http.StatusOK || !a.isHosted(testHostedName) {
		t.Fatal("a domain with people on it is not served any more")
	}
	for range 5 {
		w.clk.Advance(24 * time.Hour)
		a.CheckDueDomains(ctx)
	}
	send1(t, bob, "carol@"+testHostedName, "Still there?", client.SendOptions{})
	if got := openAll(t, carol); len(got) != 1 {
		t.Fatalf("%d letters", len(got))
	}
	if list, err := a.store.OwnerDomains(ctx, "holder@a.test"); err != nil || len(list) != 0 {
		t.Fatalf("claims of the deleted person: %+v %v", list, err)
	}
	// Whoever owns the domain now can claim it like any domain, and takes
	// it over by its rules.
	heir, err := w.register("heir@a.test", p.ios(w.clk, "heir-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	next, err := heir.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatalf("a claim of the domain without an owner: %v", err)
	}
	p.dns.set(next)
	if next, err = heir.VerifyDomain(ctx, testHostedName); err != nil || next.State != dearpost.DomainPending || next.Problem != problemInUse {
		t.Fatalf("claimed while it is served: %+v %v", next, err)
	}
	p.dns.clear(st) // the records of the deleted owner go
	p.dns.set(next)
	for i := 0; next.State != dearpost.DomainActive; i++ {
		if i > 10*24 {
			t.Fatalf("the domain does not pass on: %+v", next)
		}
		w.clk.Advance(time.Hour)
		a.CheckDueDomains(ctx)
		if next, err = heir.DomainStatus(ctx, testHostedName); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bob.Lookup(ctx, "carol@"+testHostedName); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("an address of the owner before: %v", err)
	}
}
