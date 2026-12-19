package office

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// What is counted for a person, held for them or against them, does not
// change with the address (PROTOCOL.md, section 6.8; the list is in
// person.go and store/change.go).

func TestChangeShedsNoCount(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	a := w.offices["a.test"]
	anna := w.user("anna@a.test")
	var people []*client.Client
	for i := 0; i <= baseFirstLetters; i++ {
		people = append(people, w.user("p"+strconv.Itoa(i)+"x@b.test"))
	}
	for i := 0; i < baseFirstLetters; i++ {
		send1(t, anna, people[i].Device.Address, "Hello", client.SendOptions{})
	}
	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	last := people[baseFirstLetters]
	if _, err := anna.Send(ctx, last.Device.Address, "Hello", client.SendOptions{}); errCode(err) != dearpost.ErrCodeFirstLetterLimit {
		t.Fatalf("a first letter over the budget from the new address: %v", err)
	}
	send1(t, anna, people[0].Device.Address, "Again", client.SendOptions{}) // written to today already

	// A report names the address of the letter and counts for the person.
	_, items := inboxLetters(t, people[1])
	reportAll(t, people[1], "anna@a.test", items)
	w.clk.Advance(reportDelayMax + time.Minute)
	w.offices["b.test"].sendReports(ctx)
	if st, err := a.store.SenderStanding(ctx, a.standingKey("anna@a.test"), w.clk.Now()); err != nil || st.Reports != 1 {
		t.Fatalf("the report counts for nobody: %+v %v", st, err)
	}
	if st, _ := a.store.SenderStanding(ctx, a.standingKey("fresh@a.test"), w.clk.Now()); st.Reports != 0 {
		t.Fatalf("a second standing: %+v", st)
	}
}

// A reporter who changed the address reports letters that came to the old
// one, once for each sender.
func TestReportOfALetterToTheOldAddress(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	mallory, anna := w.user("mallory@a.test"), w.user("anna@a.test")
	send1(t, mallory, "anna@a.test", "One", client.SendOptions{})
	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	send1(t, mallory, "anna@a.test", "Two", client.SendOptions{})
	_, items := inboxLetters(t, anna)
	if len(items) != 2 || items[0].Envelope.To == items[1].Envelope.To {
		t.Fatalf("%d letters", len(items))
	}
	reportAll(t, anna, "mallory@a.test", items[:1])
	st, err := o.store.SenderStanding(ctx, o.standingKey("mallory@a.test"), w.clk.Now())
	if err != nil || st.Reports == 0 {
		t.Fatalf("standing %+v %v", st, err)
	}
	reportAll(t, anna, "mallory@a.test", items[1:])
	again, _ := o.store.SenderStanding(ctx, o.standingKey("mallory@a.test"), w.clk.Now())
	if again.Reports != st.Reports {
		t.Fatalf("one person reported twice: %+v, was %+v", again, st)
	}
	// Mallory changes the address and is still reported by the tag of the
	// letters sent before.
	mustMove(t, mallory, "innocent@a.test", client.ChangeOptions{})
	carl := w.user("carl@a.test")
	send1(t, mallory, "carl@a.test", "Three", client.SendOptions{})
	_, items = inboxLetters(t, carl)
	mustMove(t, mallory, "blameless@a.test", client.ChangeOptions{})
	reportAll(t, carl, "innocent@a.test", items)
	if third, _ := o.store.SenderStanding(ctx, o.standingKey("mallory@a.test"), w.clk.Now()); third.Reports <= st.Reports {
		t.Fatalf("a report of a letter from an address left: %+v", third)
	}
}

// A block holds for the person at their post office, whatever address it
// names and whichever they use, and nobody can tell.
func TestBlockHoldsAcrossChanges(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	anna, mallory := w.user("anna@a.test"), w.user("mallory@a.test")
	open := w.user("open@a.test")
	if err := anna.Block(ctx, "mallory@a.test"); err != nil {
		t.Fatal(err)
	}
	inbox := func(c *client.Client) int {
		t.Helper()
		return len(openAll(t, c))
	}
	deliver := func(want int, when string) {
		t.Helper()
		// The answers are the same for the one who blocked and for the one
		// who did not.
		for _, to := range []*client.Client{anna, open} {
			send1(t, mallory, to.Device.Address, "Hello", client.SendOptions{})
		}
		if n := inbox(anna); n != want {
			t.Fatalf("%s: %d letters", when, n)
		}
		if inbox(open) != 1 {
			t.Fatalf("%s: no letter for the other", when)
		}
	}
	deliver(0, "blocked")
	mustMove(t, mallory, "mallory.new@a.test", client.ChangeOptions{})
	deliver(0, "the blocked one changed")
	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	deliver(0, "the one who blocked changed")
	// Nothing in an answer says so: a lookup and a claim look the same too.
	if _, err := mallory.Lookup(ctx, "fresh@a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := mallory.Claim(ctx, "fresh@a.test"); err != nil {
		t.Fatal(err)
	}
	// Unblocking under the address known now ends it for all of them.
	if status, e := signedCall(anna, http.MethodPost, "/v0/blocks/remove", dearpost.BlockRequest{Address: "mallory.new@a.test"}); status != http.StatusNoContent {
		t.Fatalf("unblock: %d %v", status, e)
	}
	deliver(1, "unblocked")
}

// The acceptance of a contact names the addresses of its time and still
// makes the letter a reply at the post office whose people changed theirs.
func TestAcceptancesOutliveChanges(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	anna, bob, carl := w.user("anna@a.test"), w.user("bob@b.test"), w.user("carl@a.test")
	toBob, toCarl := pinned(bob), pinned(carl)
	annaOfBob, annaOfCarl := pinned(anna), pinned(anna)
	for _, x := range []struct {
		c          *client.Client
		mine, hers *client.Contact
	}{{bob, annaOfBob, toBob}, {carl, annaOfCarl, toCarl}} {
		send1(t, x.c, "anna@a.test", "Dear Anna", client.SendOptions{})
		readLetters(t, anna, x.hers)
		send1(t, anna, x.hers.Address, "Dear "+x.hers.Address, client.SendOptions{Acceptances: x.hers.Acceptances})
		readLetters(t, x.c, x.mine)
		if len(x.hers.Acceptances) == 0 || len(x.mine.Acceptances) == 0 {
			t.Fatalf("no acceptances: %+v %+v", x.hers, x.mine)
		}
	}

	// Anna has no first letters left today, and changes the address.
	for i := 0; ; i++ {
		c := w.user("q" + strconv.Itoa(i) + "x@b.test")
		if _, err := anna.Send(ctx, c.Device.Address, "Hi", client.SendOptions{}); errCode(err) == dearpost.ErrCodeFirstLetterLimit {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	mustMove(t, carl, "charles@a.test", client.ChangeOptions{})
	send1(t, anna, "bob@b.test", "From fresh", client.SendOptions{ExpectedIdentity: &toBob.Identity, Acceptances: toBob.Acceptances})
	if env := send1(t, anna, "carl@a.test", "From fresh", client.SendOptions{ExpectedIdentity: &toCarl.Identity, Acceptances: toCarl.Acceptances}); env.To != "charles@a.test" {
		t.Fatalf("sealed for %s", env.To)
	}
	// Writing to the contacts' present addresses with acceptances of their
	// past ones is the reply it was.
	for c, k := range map[*client.Client]*client.Contact{bob: annaOfBob, carl: annaOfCarl} {
		if got := readLetters(t, c, k); len(got) != 1 || k.Address != "fresh@a.test" {
			t.Fatalf("%s: %d letters, contact at %s", c.Device.Address, len(got), k.Address)
		}
	}
	// What an acceptance proves is not for another person.
	stranger := w.user("stranger@b.test")
	if _, err := anna.Send(ctx, stranger.Device.Address, "x", client.SendOptions{Acceptances: toBob.Acceptances}); errCode(err) != dearpost.ErrCodeFirstLetterLimit {
		t.Fatalf("misused acceptance: %v", err)
	}

	mustMove(t, bob, "robert@b.test", client.ChangeOptions{})
	now := w.clk.Now()
	a, b := w.offices["a.test"], w.offices["b.test"]
	a.expectReply(t, "bob@b.test", "fresh@a.test", toBob.Acceptances, now, true)
	a.expectReply(t, "charles@a.test", "fresh@a.test", toCarl.Acceptances, now, true)
	a.expectReply(t, "carl@a.test", "anna@a.test", toCarl.Acceptances, now, true)
	a.expectReply(t, "stranger@b.test", "fresh@a.test", toBob.Acceptances, now, false)
	b.expectReply(t, "fresh@a.test", "robert@b.test", annaOfBob.Acceptances, now, true)
	// A post office knows the former addresses of its own people only: for
	// another's, the first letter after a change counts as one until the
	// contact writes back.
	a.expectReply(t, "robert@b.test", "fresh@a.test", toBob.Acceptances, now, false)
}

// expectReply checks whether an office takes a letter from writer to to for
// a reply, with acceptances that to's side issued.
func (o *testOffice) expectReply(t *testing.T, correspondent, sender string, acc []dearpost.Acceptance, now time.Time, want bool) {
	t.Helper()
	if got := o.accepted(context.Background(), acc, correspondent, sender, now); got != want {
		t.Errorf("%s to %s counts as a reply: %v", sender, correspondent, got)
	}
}
