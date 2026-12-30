package office

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Hosted domains that pass to somebody with an address on them, and the
// people whose address was closed with a domain (PROTOCOL.md, section 5.3).

// hostedWorld is an attested post office a.test that serves testHostedName
// for holder@a.test, with others beside it.
func hostedWorld(t *testing.T, others ...string) (*world, *providers, *client.Client, dearpost.DomainStatus) {
	t.Helper()
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, append([]string{"a.test"}, others...)...)
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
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
	return w, p, owner, st
}

// onDomain registers name on the hosted domain with a grant of its owner.
func onDomain(t *testing.T, w *world, p *providers, owner *client.Client, name string) *client.Client {
	t.Helper()
	g, err := owner.GrantAddress(context.Background(), name+"@"+testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.register(name+"@"+testHostedName, p.ios(w.clk, name+"-apple"), g.Grant)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// domainAlertsOf returns the alerts about domains in the inbox of a device,
// and acknowledges them.
func domainAlertsOf(t *testing.T, c *client.Client) []dearpost.DomainAlert {
	t.Helper()
	var out []dearpost.DomainAlert
	for _, it := range inboxItems(t, c) {
		if it.Domain == nil {
			continue
		}
		out = append(out, *it.Domain)
		if err := c.Ack(context.Background(), it); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func checkHours(w *world, o *testOffice, n int) {
	for range n {
		w.clk.Advance(time.Hour)
		o.CheckDueDomains(context.Background())
	}
}

func TestHandOverADomain(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	a := w.offices["a.test"]
	carol, dan := onDomain(t, w, p, owner, "carol"), onDomain(t, w, p, owner, "dan")
	mac, carolMac := another(t, w, owner), another(t, w, carol)
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := owner.GrantAddress(ctx, "erin@"+testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	// Carol claimed the domain herself before, which was hopeless.
	if _, err := carol.AddDomain(ctx, testHostedName); err != nil {
		t.Fatal(err)
	}

	for _, x := range []struct {
		what   string
		c      *client.Client
		domain string
		to     string
		code   string
	}{
		{"by somebody else", carol, testHostedName, "dan@" + testHostedName, dearpost.ErrCodeConflict}, // her claim is pending
		{"by a stranger", bob, testHostedName, "dan@" + testHostedName, dearpost.ErrCodeNoSuchDomain},
		{"to an address elsewhere", owner, testHostedName, "bob@a.test", dearpost.ErrCodeBadRequest},
		{"to a name nobody has", owner, testHostedName, "nobody@" + testHostedName, dearpost.ErrCodeConflict},
		{"another domain", owner, "other.example.org", "dan@" + testHostedName, dearpost.ErrCodeNoSuchDomain},
	} {
		if err := x.c.HandOverDomain(ctx, x.domain, x.to); errCode(err) != x.code {
			t.Fatalf("%s: %v", x.what, err)
		}
	}
	// An address about to be deleted would leave the domain without an
	// owner again.
	if _, err := dan.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	if err := owner.HandOverDomain(ctx, testHostedName, "dan@"+testHostedName); errCode(err) != dearpost.ErrCodeConflict {
		t.Fatalf("to an address that waits for its deletion: %v", err)
	}
	if err := dan.CancelDeletion(ctx); err != nil {
		t.Fatal(err)
	}

	for _, c := range []*client.Client{owner, mac, carol, carolMac} {
		domainAlertsOf(t, c)
	}
	if err := owner.HandOverDomain(ctx, testHostedName, "carol@"+testHostedName); err != nil {
		t.Fatal(err)
	}
	if got := domainAlertsOf(t, owner); len(got) != 0 { // it has its answer
		t.Fatalf("the device that asked hears %+v", got)
	}
	for i, c := range []*client.Client{mac, carol, carolMac} {
		got := domainAlertsOf(t, c)
		if len(got) != 1 || got[0].Event != dearpost.DomainEventHandedOver || got[0].Domain != testHostedName || got[0].To != "carol@"+testHostedName || got[0].At != uint64(w.clk.Now().Unix()) {
			t.Fatalf("device %d hears %+v", i, got)
		}
	}
	if err := owner.HandOverDomain(ctx, testHostedName, "carol@"+testHostedName); errCode(err) != dearpost.ErrCodeNoSuchDomain {
		t.Fatalf("handed over twice: %v", err)
	}
	if list, err := owner.Domains(ctx); err != nil || len(list) != 0 {
		t.Fatalf("domains of the last owner: %+v %v", list, err)
	}
	list, err := carol.Domains(ctx)
	if err != nil || len(list) != 1 || list[0].State != dearpost.DomainActive || list[0].TXTValue != st.TXTValue || list[0].SRVTarget != st.SRVTarget {
		t.Fatalf("domains of the new owner: %+v %v", list, err)
	}
	// The records stand as they are, everybody keeps the address, and the
	// grants given out before still open.
	checkHours(w, a, 5*24)
	if s, err := carol.DomainStatus(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("after 5 days of checks: %+v %v", s, err)
	}
	send1(t, bob, "dan@"+testHostedName, "Hello", client.SendOptions{})
	if got := openAll(t, dan); len(got) != 1 {
		t.Fatalf("%d letters", len(got))
	}
	if _, err := w.register("erin@"+testHostedName, p.ios(w.clk, "erin-apple"), grant.Grant); err != nil {
		t.Fatalf("a grant from before: %v", err)
	}
	onDomain(t, w, p, carol, "fay")
	if _, err := owner.GrantAddress(ctx, "gus@"+testHostedName); errCode(err) != dearpost.ErrCodeNoSuchDomain {
		t.Fatalf("a grant of the last owner: %v", err)
	}
	// The last owner goes for good; the domain does not notice.
	if _, err := owner.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	if s, err := carol.DomainStatus(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("after the last owner's deletion: %+v %v", s, err)
	}
}

// TestDomainWithoutAnOwner: once the owner of a domain deleted the address,
// somebody with an address on it gets it after the usual run of checks,
// also if the zone is not signed, and nobody's address is closed.
func TestDomainWithoutAnOwner(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	a := w.offices["a.test"]
	carol, dan := onDomain(t, w, p, owner, "carol"), onDomain(t, w, p, owner, "dan")
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	p.dns.setZones(true, false) // not signed

	add := func(c *client.Client) dearpost.DomainStatus {
		t.Helper()
		s, err := c.AddDomain(ctx, testHostedName)
		if err != nil {
			t.Fatal(err)
		}
		p.dns.set(s)
		return s
	}
	if s := add(bob); s.Problem != problemInUse {
		t.Fatalf("a stranger's claim: %+v", s)
	}
	if s := add(carol); s.State != dearpost.DomainPending || s.Problem != problemTakeoverWait {
		t.Fatalf("the claim of somebody on the domain: %+v", s)
	}
	stored := func(owner string) store.HostedDomain {
		t.Helper()
		hd, err := a.store.Domain(ctx, testHostedName, owner)
		if err != nil {
			t.Fatal(err)
		}
		return hd
	}
	// A check asked for looks nothing up and changes nothing.
	n := p.dns.txtLookups(st.TXTName)
	if s, err := carol.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainPending || p.dns.txtLookups(st.TXTName) != n {
		t.Fatalf("a check asked for: %+v %v", s, err)
	}
	// Answers that are not shown fresh count for nothing.
	p.dns.setFresh(false)
	checkHours(w, a, 4*24)
	if hd := stored("carol@" + testHostedName); hd.State != store.DomainPending || hd.StreakChecks != 0 {
		t.Fatalf("on answers not shown fresh: %+v", hd)
	}
	p.dns.setFresh(true)
	checkHours(w, a, 71)
	if hd := stored("carol@" + testHostedName); hd.State != store.DomainPending || hd.StreakChecks < 10 {
		t.Fatalf("before 72 hours: %+v", hd)
	}
	checkHours(w, a, 30)
	if s, err := carol.DomainStatus(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("after 72 hours of checks: %+v %v", s, err)
	}
	if hd, err := a.store.Domain(ctx, testHostedName, "bob@a.test"); err == nil {
		t.Fatalf("the stranger's claim: %+v", hd)
	}
	for _, c := range []*client.Client{carol, dan} {
		if _, err := bob.Lookup(ctx, c.Device.Address); err != nil {
			t.Fatalf("%s: %v", c.Device.Address, err)
		}
		if _, err := c.UploadPrekeys(ctx, 1, false); err != nil {
			t.Fatalf("%s: %v", c.Device.Address, err)
		}
	}
	if n, err := a.store.HostedAddresses(ctx, testHostedName, "carol@"+testHostedName); err != nil || n != 2 {
		t.Fatalf("addresses of the new owner: %d %v", n, err)
	}
	onDomain(t, w, p, carol, "erin")
}

// TestHeirReplacesTheRecords: whoever takes a domain without an owner may
// replace its old TXT record. The domain is then suspended on the way, and
// the run of checks goes on.
func TestHeirReplacesTheRecords(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	a := w.offices["a.test"]
	carol, dan := onDomain(t, w, p, owner, "carol"), onDomain(t, w, p, owner, "dan")
	if _, err := owner.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	s, err := carol.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.clear(st)
	p.dns.set(s)
	checkHours(w, a, 90)
	if s, err = carol.DomainStatus(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive || !a.isHosted(testHostedName) {
		t.Fatalf("after 90 hours: %+v %v", s, err)
	}
	if _, err := carol.Lookup(ctx, dan.Device.Address); err != nil {
		t.Fatal(err)
	}
}

// TestHeirOfASuspendedDomain: somebody on a domain without an owner can
// claim it also once its records are gone and it is not served any more,
// and it works again for everybody on it.
func TestHeirOfASuspendedDomain(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	a := w.offices["a.test"]
	carol, dan := onDomain(t, w, p, owner, "carol"), onDomain(t, w, p, owner, "dan")
	if _, err := owner.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	p.dns.clear(st)
	p.dns.setZones(true, false) // not signed
	checkHours(w, a, 5*24)
	if !a.isHosted(testHostedName) {
		t.Fatal("suspended on the answers of an unsigned zone")
	}
	p.dns.setZones(false, false)
	checkHours(w, a, 5*24)
	if a.isHosted(testHostedName) {
		t.Fatal("still served")
	}
	p.dns.setZones(true, false)
	s, err := carol.AddDomain(ctx, testHostedName)
	if err != nil || s.Problem != problemTakeoverWait {
		t.Fatalf("a claim of the suspended domain: %+v %v", s, err)
	}
	p.dns.set(s)
	checkHours(w, a, 90)
	if s, err = carol.DomainStatus(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("after 90 hours: %+v %v", s, err)
	}
	if _, err := carol.Lookup(ctx, dan.Device.Address); err != nil {
		t.Fatal(err)
	}
}

// TestOthersOnADomain: the status tells the owner of a domain whether
// somebody else has an address in use on it, and nobody else.
func TestOthersOnADomain(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	a := w.offices["a.test"]
	others := func(want bool, when string) {
		t.Helper()
		s, err := owner.DomainStatus(ctx, testHostedName)
		if err != nil || s.Others != want || s.Ownerless {
			t.Fatalf("%s: %+v %v", when, s, err)
		}
	}
	others(false, "nobody is on the domain")
	carol, dan := onDomain(t, w, p, owner, "carol"), onDomain(t, w, p, owner, "dan")
	others(true, "two people are")
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := bob.AddDomain(ctx, testHostedName); err != nil || s.Others {
		t.Fatalf("a claim that waits: %+v %v", s, err)
	}

	mustMove(t, carol, "carol@a.test", client.ChangeOptions{}) // left her address there
	others(true, "one of them left")
	if _, err := dan.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	others(true, "the other's deletion waits")
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	others(false, "nobody is any more")

	// The owner's own address there is not somebody else's.
	g, err := owner.GrantAddress(ctx, "holder@"+testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	mustMove(t, owner, "holder@"+testHostedName, client.ChangeOptions{Grant: g.Grant})
	others(false, "only the owner is")
	onDomain(t, w, p, owner, "erin")
	p.dns.clear(st)
	checkHours(w, a, 5*24)
	if a.isHosted(testHostedName) {
		t.Fatal("still served")
	}
	others(true, "a suspended domain")
}

// TestOwnerlessStatus: a claim tells somebody with an address on the domain
// that its owner is gone, from the first answer on, and nobody else.
func TestOwnerlessStatus(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	a := w.offices["a.test"]
	carol := onDomain(t, w, p, owner, "carol")
	onDomain(t, w, p, owner, "dan")
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[*client.Client]dearpost.DomainStatus{}
	for _, c := range []*client.Client{carol, bob} {
		if claims[c], err = c.AddDomain(ctx, testHostedName); err != nil || claims[c].Ownerless {
			t.Fatalf("while the domain has an owner: %+v %v", claims[c], err)
		}
	}
	ownerless := func(c *client.Client, want bool, when string) {
		t.Helper()
		s, err := c.DomainStatus(ctx, testHostedName)
		if err != nil || s.State != dearpost.DomainPending || s.Ownerless != want || s.Others {
			t.Fatalf("%s: %+v %v", when, s, err)
		}
	}
	if _, err := owner.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	ownerless(carol, false, "the owner's deletion waits")
	w.clk.Advance(dearpost.DeletionDelay - time.Hour)
	// The claims are made anew: one without records ends after a week.
	for _, c := range []*client.Client{carol, bob} {
		if err := c.RemoveDomain(ctx, testHostedName); err != nil {
			t.Fatal(err)
		}
		if claims[c], err = c.AddDomain(ctx, testHostedName); err != nil {
			t.Fatal(err)
		}
	}
	w.clk.Advance(time.Hour + time.Minute)
	a.Sweep(ctx)
	ownerless(carol, true, "without records of hers")
	ownerless(bob, false, "a stranger")

	// Nothing changes with the checks that find the records, and the
	// stranger is not told with records of theirs either.
	p.dns.set(claims[carol])
	p.dns.set(claims[bob])
	for range 7 {
		checkHours(w, a, 10)
		ownerless(carol, true, "while the checks pass")
		ownerless(bob, false, "a stranger whose records are in place")
	}
	checkHours(w, a, 20)
	if s, err := carol.DomainStatus(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive || s.Ownerless || !s.Others {
		t.Fatalf("once it passed: %+v %v", s, err)
	}

	// A suspended domain that has an owner is not one without.
	p.dns.clear(st)
	p.dns.clear(claims[carol])
	checkHours(w, a, 5*24)
	if a.isHosted(testHostedName) {
		t.Fatal("still served")
	}
	if s, err := bob.AddDomain(ctx, testHostedName); err != nil || s.Problem != problemTakeoverWait || s.Ownerless {
		t.Fatalf("a claim of a domain whose owner is there: %+v %v", s, err)
	}
}

// TestDomainNobodyIsOn: once nobody has an address on a domain without an
// owner, anybody can claim it like a new one.
func TestDomainNobodyIsOn(t *testing.T) {
	w, p, owner, _ := hostedWorld(t)
	ctx := context.Background()
	a := w.offices["a.test"]
	carol := onDomain(t, w, p, owner, "carol")
	for _, c := range []*client.Client{owner, carol} {
		if _, err := c.DeleteAddress(ctx); err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(dearpost.DeletionDelay + time.Minute)
		a.Sweep(ctx)
	}
	a.CheckDueDomains(ctx)
	if a.isHosted(testHostedName) {
		t.Fatal("still served")
	}
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := bob.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(s)
	if s, err = bob.VerifyDomain(ctx, testHostedName); err != nil || s.State != dearpost.DomainActive {
		t.Fatalf("claimed anew: %+v %v", s, err)
	}
}

// passDomain has the domain pass from owner to a new person as one that was
// sold, and returns their client.
func passDomain(t *testing.T, w *world, p *providers, st dearpost.DomainStatus, to string) *client.Client {
	t.Helper()
	next, err := w.register(to+"@a.test", p.ios(w.clk, to+"-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	passOn(t, w, p, st, next)
	return next
}

// passOn has the domain pass to next: its records take the place of those of
// st, the claim that holds it.
func passOn(t *testing.T, w *world, p *providers, st dearpost.DomainStatus, next *client.Client) dearpost.DomainStatus {
	t.Helper()
	s, err := next.AddDomain(context.Background(), testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.clear(st)
	p.dns.set(s)
	return untilPassed(t, w, next)
}

// untilPassed runs the checks until the domain is next's.
func untilPassed(t *testing.T, w *world, next *client.Client) dearpost.DomainStatus {
	t.Helper()
	for range 10 * 24 {
		s, err := next.DomainStatus(context.Background(), testHostedName)
		if err != nil {
			t.Fatal(err)
		}
		if s.State == dearpost.DomainActive {
			return s
		}
		checkHours(w, w.offices["a.test"], 1)
	}
	t.Fatal("the domain does not pass on")
	return dearpost.DomainStatus{}
}

// TestClosedAddressDeleted: the other devices of a closed address hear of
// its deletion, and of its end, like those of any address. Without news
// their inbox answers that the address is closed.
func TestClosedAddressDeleted(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	carol := onDomain(t, w, p, owner, "carol")
	mac := another(t, w, carol)
	a := w.offices["a.test"]
	if err := a.store.SetPushHandleOf(ctx, mac.Device.ID, testHostedName, "https://push.test", []byte("handle"), w.clk.Now().Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	passDomain(t, w, p, st, "next")
	noNews := func(c *client.Client) {
		t.Helper()
		if _, err := c.Inbox(ctx); errCode(err) != dearpost.ErrCodeAddressClosed {
			t.Fatalf("an inbox without news: %v", err)
		}
	}
	noNews(carol)
	noNews(mac)

	d, err := carol.DeleteAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	news := func() dearpost.InboxItem {
		t.Helper()
		noNews(carol)
		items, err := mac.Inbox(ctx)
		if err != nil || len(items) != 1 || items[0].Address == nil {
			t.Fatalf("%+v %v", items, err)
		}
		if err := mac.Ack(ctx, items[0]); err != nil {
			t.Fatal(err)
		}
		noNews(mac)
		return items[0]
	}
	// The app of the other device is closed: it is warned as at any address.
	w.clk.Advance(store.WarningNoticeAfter + time.Second)
	due, err := a.store.DueNotices(ctx, w.clk.Now(), 10)
	due = slices.DeleteFunc(due, func(d store.DueNotice) bool { return d.Address != carol.Device.Address }) // the domain's warning to its owner
	if err != nil || len(due) != 1 || due[0].Kind != store.KindAddress {
		t.Fatalf("due: %+v %v", due, err)
	}
	if err := a.store.RaiseNotices(ctx, due, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if pushes, err := a.store.DuePushes(ctx, w.clk.Now(), 0, 10); err != nil || len(pushes) != 1 || !bytes.Equal(pushes[0].DeviceID, mac.Device.ID) || pushes[0].Notice != security {
		t.Fatalf("pushes: %+v %v", pushes, err)
	}
	if n := news(); n.Address.DeletesAt != uint64(d.At.Unix()) {
		t.Fatalf("%+v, want a deletion at %v", n.Address, d.At)
	}
	if err := carol.CancelDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	if n := news(); !n.Address.Kept {
		t.Fatalf("%+v", n.Address)
	}
}

// TestClosedAddressChanges: somebody whose address was closed with its
// domain takes another one here, which uses neither a change nor a place,
// and stays the person their contacts know.
func TestClosedAddressChanges(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	carol := onDomain(t, w, p, owner, "carol")
	mac := another(t, w, carol)
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	carolOfBob := pinned(carol)
	before := settingsOf(t, carol)
	passDomain(t, w, p, st, "next")

	// The devices learn that the address is closed, and its last record;
	// anybody else only the former.
	var ae *client.APIError
	if _, err := carol.Lookup(ctx, carol.Device.Address); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed || ae.Record == nil {
		t.Fatalf("the own address: %+v", err)
	}
	if _, err := bob.Lookup(ctx, carol.Device.Address); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed || ae.Record != nil {
		t.Fatalf("the address of somebody else: %+v", err)
	}
	if _, _, err := carol.Settings(ctx); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("settings: %v", err)
	}
	// A device that is in no record yet signs with the record it sends, so
	// anybody can: it learns no more than they do, unless the identity key
	// signed that record.
	for _, x := range []struct {
		what  string
		key   *dearpost.SigningKey
		knows bool
	}{{"a stranger", bob.Device.Identity, false}, {"a new device of the person", carol.Device.Identity, true}} {
		d, err := dearpost.NewDevice(carol.Device.Address, x.key, w.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		rec, err := dearpost.NewRecord(x.key, carol.Device.Address, 9, []dearpost.DeviceCertificate{d.Cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := client.New(carol.Base, d)
		c.Now = w.clk.Now
		if err := c.UpdateRecord(ctx, rec); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed || (ae.Record != nil) != x.knows {
			t.Fatalf("the record of %s: %+v", x.what, err)
		}
	}
	if _, err := carol.ChangeAddress(ctx, "holder@a.test", client.ChangeOptions{}); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("a change to a taken name: %v", err)
	}
	mustMove(t, carol, "carol.new@a.test", client.ChangeOptions{})
	if s := settingsOf(t, carol); left(s.ChangesLeft) != 3 || left(s.AddressesLeft) != left(before.AddressesLeft) || !slices.Equal(s.Left, []dearpost.LeftAddress{{Address: "carol@" + testHostedName, Show: true}}) {
		t.Fatalf("settings: %+v, before %+v", s, before)
	}
	if n := takeNotices(t, mac); len(n) != 1 || n[0].Changed == nil || mac.Device.Address != "carol.new@a.test" {
		t.Fatalf("the Mac: %+v", n)
	}
	// Bob, who knows her, finds her at the new address.
	if moved, err := bob.FollowContact(ctx, carolOfBob); err != nil || !moved || carolOfBob.Address != "carol.new@a.test" {
		t.Fatalf("followed to %s, %v", carolOfBob.Address, err)
	}
	send1(t, bob, "carol.new@a.test", "Hello again", client.SendOptions{ExpectedIdentity: &carolOfBob.Identity})
	if got := openAll(t, carol); len(got) != 1 {
		t.Fatalf("%d letters", len(got))
	}
	// From here on she changes like anybody.
	mustMove(t, carol, "carol.newer@a.test", client.ChangeOptions{})
	if s := settingsOf(t, carol); left(s.ChangesLeft) != 2 {
		t.Fatalf("settings: %+v", s)
	}
}

// TestClosedOwnDomainAddressChanges: the addresses somebody had on a domain
// of their own hold none of the places of the account, so a change away
// from them counts: otherwise whoever passes a domain on would get ten
// other names for it.
func TestClosedOwnDomainAddressChanges(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	g, err := owner.GrantAddress(ctx, "own@"+testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	own, err := w.register("own@"+testHostedName, p.ios(w.clk, "owner-apple"), g.Grant)
	if err != nil {
		t.Fatal(err)
	}
	other := onDomain(t, w, p, owner, "other")
	passDomain(t, w, p, st, "next")
	mustMove(t, own, "own.new@a.test", client.ChangeOptions{})
	if s := settingsOf(t, own); left(s.ChangesLeft) != 2 {
		t.Fatalf("settings: %+v", s)
	}
	// A closed address can be deleted too.
	del, err := other.DeleteAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.CancelDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	if del, err = other.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(del.At.Sub(w.clk.Now()) + time.Second)
	w.offices["a.test"].Sweep(ctx)
	if _, err := own.Lookup(ctx, other.Device.Address); errCode(err) != dearpost.ErrCodeAddressClosed {
		t.Fatalf("the deleted address: %v", err)
	}
	if _, err := w.offices["a.test"].store.Address(ctx, other.Device.Address); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("not deleted: %v", err)
	}
}

// TestClosedAddressMovesAway: somebody whose address was closed with its
// domain may also go to another post office, and the closed address leads
// there.
func TestClosedAddressMovesAway(t *testing.T) {
	w, p, owner, st := hostedWorld(t, "b.test")
	ctx := context.Background()
	carol := onDomain(t, w, p, owner, "carol")
	carol.Discover = findIn(w)
	bob, err := w.register("bob@b.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	carolOfBob := pinned(carol)
	passDomain(t, w, p, st, "next")
	there := moveTo(t, carol, "carol@b.test", p.ios(w.clk, "carol-apple"))
	if moved, err := bob.FollowContact(ctx, carolOfBob); err != nil || !moved || carolOfBob.Address != "carol@b.test" {
		t.Fatalf("followed to %s, %v", carolOfBob.Address, err)
	}
	// The name on the domain is not theirs to come back to.
	if _, err := there.RegisterElsewhere(ctx, "carol@"+testHostedName, client.RegisterOptions{Prekeys: 2, Attester: p.ios(w.clk, "carol-apple")}); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("back to the closed address: %v", err)
	}
}

// TestFreeChangeOnceForAClosedAddress: a domain that passes to and fro makes
// no more than one address of the post office out of an address on it.
func TestFreeChangeOnceForAClosedAddress(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	carol := onDomain(t, w, p, owner, "carol")
	closed := carol.Device.Address
	next := passDomain(t, w, p, st, "next")
	mustMove(t, carol, "carol.one@a.test", client.ChangeOptions{})
	if s := settingsOf(t, carol); left(s.ChangesLeft) != 3 {
		t.Fatalf("after the first closure: %+v", s)
	}
	held, err := next.DomainStatus(context.Background(), testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	st = passOn(t, w, p, held, owner)
	mustMove(t, carol, closed, client.ChangeOptions{})
	passOn(t, w, p, st, next)
	mustMove(t, carol, "carol.two@a.test", client.ChangeOptions{})
	if s := settingsOf(t, carol); left(s.ChangesLeft) != 2 {
		t.Fatalf("after the second closure: %+v", s)
	}
}

// TestDomainBackAtItsFirstOwner: the people whose address was closed when
// the domain passed to another owner are served again once it is back,
// whichever way it came.
func TestDomainBackAtItsFirstOwner(t *testing.T) {
	for _, how := range []string{"handed over", "passed on"} {
		t.Run(how, func(t *testing.T) {
			w, p, owner, st := hostedWorld(t)
			ctx := context.Background()
			carol := onDomain(t, w, p, owner, "carol")
			bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
			if err != nil {
				t.Fatal(err)
			}
			next := passDomain(t, w, p, st, "next")
			if err := carol.PublishMove(ctx, "carol@b.test"); err != nil {
				t.Fatal(err)
			}
			if _, err := bob.Lookup(ctx, carol.Device.Address); errCode(err) != dearpost.ErrCodeAddressClosed {
				t.Fatalf("while another has the domain: %v", err)
			}
			if how == "handed over" {
				g, err := next.GrantAddress(ctx, "holder@"+testHostedName)
				if err != nil {
					t.Fatal(err)
				}
				mustMove(t, owner, "holder@"+testHostedName, client.ChangeOptions{Grant: g.Grant})
				if err := next.HandOverDomain(ctx, testHostedName, "holder@"+testHostedName); err != nil {
					t.Fatal(err)
				}
			} else {
				held, err := next.DomainStatus(ctx, testHostedName)
				if err != nil {
					t.Fatal(err)
				}
				passOn(t, w, p, held, owner)
			}
			send1(t, bob, carol.Device.Address, "Hello", client.SendOptions{})
			if got := openAll(t, carol); len(got) != 1 {
				t.Fatalf("%d letters", len(got))
			}
		})
	}
}

// TestLatestPointerOfAClosedAddress: whoever pointed a closed address
// elsewhere and then changed it is found where they are now, or nowhere if
// they do not show it.
func TestLatestPointerOfAClosedAddress(t *testing.T) {
	w, p, owner, st := hostedWorld(t)
	ctx := context.Background()
	carol := onDomain(t, w, p, owner, "carol")
	closed := carol.Device.Address
	bob, err := w.register("bob@a.test", p.ios(w.clk, "bob-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	passDomain(t, w, p, st, "next")
	leadsTo := func() string {
		t.Helper()
		var ae *client.APIError
		if _, err := bob.Lookup(ctx, closed); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressClosed {
			t.Fatalf("a contact's lookup: %v", err)
		}
		if ae.Move == nil {
			return ""
		}
		return ae.Move.To
	}
	if err := carol.PublishMove(ctx, "carol@b.test"); err != nil {
		t.Fatal(err)
	}
	if to := leadsTo(); to != "carol@b.test" {
		t.Fatalf("leads to %q", to)
	}
	w.clk.Advance(time.Hour)
	mustMove(t, carol, "carol.new@a.test", client.ChangeOptions{})
	if to := leadsTo(); to != "carol.new@a.test" {
		t.Fatalf("after the change it leads to %q", to)
	}
	w.clk.Advance(time.Hour)
	if err := carol.SetMove(ctx, closed, false); err != nil {
		t.Fatal(err)
	}
	if to := leadsTo(); to != "" {
		t.Fatalf("not shown, it leads to %q", to)
	}
}

// TestDevicesOfAClosedAddressLeft: a person moves from a closed address to
// another post office, and their other devices follow as from any address.
func TestDevicesOfAClosedAddressLeft(t *testing.T) {
	for _, hide := range []bool{false, true} {
		w, p, owner, st := hostedWorld(t, "b.test")
		ctx := context.Background()
		carol := onDomain(t, w, p, owner, "carol")
		mac := another(t, w, carol)
		carol.Discover, mac.Discover = findIn(w), findIn(w)
		passDomain(t, w, p, st, "next")
		if _, err := carol.RegisterElsewhere(ctx, "carol@b.test", client.RegisterOptions{Prekeys: 5, Attester: p.ios(w.clk, "carol-apple")}); err != nil {
			t.Fatal(err)
		}
		if err := carol.LeaveFor(ctx, "carol@b.test", client.ChangeOptions{Hide: hide}); err != nil {
			t.Fatal(err)
		}
		// What tells a device to look for the notice, whoever signs.
		var ae *client.APIError
		for _, ask := range []func(context.Context) (dearpost.AddressRecord, error){
			func(ctx context.Context) (dearpost.AddressRecord, error) { return mac.Lookup(ctx, mac.Device.Address) }, mac.LookupOwn,
		} {
			if _, err := ask(ctx); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeAddressMoved || ae.Move == nil || ae.Move.To != "carol@b.test" {
				t.Fatalf("hidden %v: the own lookup: %v", hide, err)
			}
		}
		if there := awayNotice(t, mac); there.Device.Address != "carol@b.test" {
			t.Fatalf("hidden %v: the Mac follows to %s", hide, there.Device.Address)
		}
	}
}
