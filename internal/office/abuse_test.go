package office

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

func isCode(err error, code string) bool {
	var e *client.APIError
	return errors.As(err, &e) && e.Code == code
}

// firstLetters opens Bob's inbox and returns the letters with their items.
func inboxLetters(t *testing.T, c *client.Client) ([]dearpost.SignedLetter, []dearpost.InboxItem) {
	t.Helper()
	ctx := context.Background()
	items, err := c.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var letters []dearpost.SignedLetter
	var kept []dearpost.InboxItem
	for _, it := range items {
		if it.Envelope == nil {
			continue
		}
		sl, err := c.Device.Open(*it.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		letters = append(letters, sl)
		kept = append(kept, it)
	}
	if len(items) > 0 {
		if err := c.Ack(ctx, items...); err != nil {
			t.Fatal(err)
		}
	}
	return letters, kept
}

// heldFrom returns the acceptances a client keeps from the letters of from
// among items (section 13.2).
func heldFrom(c *client.Client, letters []dearpost.SignedLetter, items []dearpost.InboxItem, from string) []dearpost.Acceptance {
	var held []dearpost.Acceptance
	for i, l := range letters {
		if l.Letter.From == from {
			if kept, err := dearpost.KeepAcceptances(held, items[i].Acceptances, from, c.Device.Address, c.Now()); err == nil {
				held = kept
			}
		}
	}
	return held
}

func TestFirstLetterBudget(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	var people []*client.Client
	for i := 0; i <= baseFirstLetters; i++ {
		people = append(people, w.user("p"+strconv.Itoa(i)+"x@b.test"))
	}
	for i := 0; i < baseFirstLetters; i++ {
		if _, err := alice.Send(ctx, people[i].Device.Address, "Hello", client.SendOptions{}); err != nil {
			t.Fatalf("letter %d: %v", i, err)
		}
	}
	_, err := alice.Send(ctx, people[baseFirstLetters].Device.Address, "Hello", client.SendOptions{})
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != dearpost.ErrCodeFirstLetterLimit || apiErr.Status != 429 || apiErr.RetryAfter <= 0 {
		t.Fatalf("21st first letter: %v", err)
	}
	// Writing again to someone already written to today costs nothing.
	if _, err := alice.Send(ctx, people[0].Device.Address, "Again", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	// A reply is never a first letter: p0 answers with Alice's acceptance,
	// and Alice answers p20, who wrote first, with p20's acceptance.
	letters, items := inboxLetters(t, people[0])
	fromAlice := heldFrom(people[0], letters, items, "alice@a.test")
	if len(letters) != 2 || len(fromAlice) != 2 {
		t.Fatalf("letters %+v, acceptances %+v", letters, fromAlice)
	}
	if _, err := people[0].Send(ctx, "alice@a.test", "Reply", client.SendOptions{Acceptances: fromAlice}); err != nil {
		t.Fatal(err)
	}
	if _, err := people[baseFirstLetters].Send(ctx, "alice@a.test", "Hi Alice", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	got, gotItems := inboxLetters(t, alice)
	if len(got) != 2 {
		t.Fatalf("alice got %d letters", len(got))
	}
	acc := heldFrom(alice, got, gotItems, people[baseFirstLetters].Device.Address)
	if _, err := alice.Send(ctx, people[baseFirstLetters].Device.Address, "Hello back", client.SendOptions{Acceptances: acc}); err != nil {
		t.Fatalf("reply with acceptance: %v", err)
	}
	// An acceptance of someone else does not open the door.
	if _, err := alice.Send(ctx, "p1x@b.test", "x", client.SendOptions{Acceptances: acc}); err != nil {
		t.Fatal(err) // p1 is already counted today
	}
	stranger := w.user("stranger@b.test")
	if _, err := alice.Send(ctx, stranger.Device.Address, "x", client.SendOptions{Acceptances: acc}); !isCode(err, dearpost.ErrCodeFirstLetterLimit) {
		t.Fatalf("misused acceptance: %v", err)
	}
	// Replies raise standing; the budget renews after a day.
	a := w.offices["a.test"]
	st, _ := a.store.SenderStanding(ctx, a.standingKey("alice@a.test"), w.clk.Now())
	if st.Accepted != 1 {
		t.Fatalf("standing %+v", st)
	}
	w.clk.Advance(dayWindow + time.Minute)
	if _, err := alice.Send(ctx, stranger.Device.Address, "x", client.SendOptions{}); err != nil {
		t.Fatalf("next day: %v", err)
	}
}

// reportAll reports every item of the list as abuse.
func reportAll(t *testing.T, c *client.Client, sender string, items []dearpost.InboxItem) {
	t.Helper()
	for _, it := range items {
		if err := c.Report(context.Background(), sender, it.Envelope.EnvelopeID, it.ReportTag, dearpost.ReportAbuse); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReports(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	a, b := w.offices["a.test"], w.offices["b.test"]
	alice := w.user("alice@a.test")
	carol := w.user("carol@a.test")
	dave := w.user("dave@a.test")
	var bs []*client.Client
	for i := 0; i < remoteSilenceReports+1; i++ {
		bs = append(bs, w.user("b"+strconv.Itoa(i)+"x@b.test"))
	}
	standing := func(o *testOffice, sender string) store.Standing {
		st, err := o.store.SenderStanding(ctx, o.standingKey(sender), w.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if _, err := alice.Send(ctx, "carol@a.test", "Buy now", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	_, items := inboxLetters(t, carol)
	if len(items) != 1 || len(items[0].ReportTag) != 20 {
		t.Fatalf("local item %+v", items)
	}
	env := items[0].Envelope
	// A wrong tag, or a tag for another sender, proves nothing.
	bad := append([]byte(nil), items[0].ReportTag...)
	bad[10] ^= 1
	if err := carol.Report(ctx, "alice@a.test", env.EnvelopeID, bad, dearpost.ReportUnwanted); !isCode(err, dearpost.ErrCodeForbidden) {
		t.Fatalf("bad tag: %v", err)
	}
	if err := carol.Report(ctx, "bob@a.test", env.EnvelopeID, items[0].ReportTag, dearpost.ReportUnwanted); !isCode(err, dearpost.ErrCodeForbidden) {
		t.Fatalf("other sender: %v", err)
	}
	for i := 0; i < 2; i++ { // the same report twice counts once
		reportAll(t, carol, "alice@a.test", items)
	}
	// Another first letter to the same person, reported again: one
	// reporter counts once per sender.
	if _, err := alice.Send(ctx, "carol@a.test", "Buy now, really", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	_, items = inboxLetters(t, carol)
	reportAll(t, carol, "alice@a.test", items)
	if st := standing(a, "alice@a.test"); st.Reports != 1 {
		t.Fatalf("one reporter: %+v", st)
	}
	if _, err := alice.Send(ctx, "dave@a.test", "Buy now", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	_, items = inboxLetters(t, dave)
	reportAll(t, dave, "alice@a.test", items)
	if st := standing(a, "alice@a.test"); st.Reports != 2 {
		t.Fatalf("two reporters: %+v", st)
	}

	// Letters to another post office: after reports of a few people there,
	// that office refuses her first letters.
	for i := 0; i < remoteSilenceReports; i++ {
		if _, err := alice.Send(ctx, bs[i].Device.Address, "Buy now", client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
		_, items := inboxLetters(t, bs[i])
		if len(items) != 1 || len(items[0].ReportTag) != 40 {
			t.Fatalf("remote item %+v", items)
		}
		reportAll(t, bs[i], "alice@a.test", items)
	}
	if st := standing(b, "alice@a.test"); st.Reports != remoteSilenceReports {
		t.Fatalf("remote sender standing %+v", st)
	}
	if st, _ := b.store.DomainStanding(ctx, "a.test", w.clk.Now()); st.Reports != remoteSilenceReports {
		t.Fatalf("domain standing %+v", st)
	}
	if _, err := alice.Send(ctx, bs[remoteSilenceReports].Device.Address, "Buy now", client.SendOptions{}); !isCode(err, dearpost.ErrCodeFirstLetterLimit) {
		t.Fatalf("after reports: %v", err)
	}
	// The reports wait at least reportDelayMin before they leave, so their
	// arrival does not tell when the letters were read.
	b.sendReports(ctx)
	if st := standing(a, "alice@a.test"); st.Reports != 2 {
		t.Fatalf("reports left at once: %+v", st)
	}
	w.clk.Advance(reportDelayMax + time.Minute)
	b.sendReports(ctx)
	if due, _ := b.store.DueReports(ctx, w.clk.Now(), 10); len(due) != 0 {
		t.Fatalf("%d reports still queued", len(due))
	}
	// One post office adds at most fedReportSlots reports about a sender.
	st := standing(a, "alice@a.test")
	if st.Reports < 3.8 || st.Reports > 2+fedReportSlots { // reports fade a little in two days
		t.Fatalf("standing at the sender's office %+v", st)
	}
	// Alice's own office now limits her too: 20 - 3*4 first letters a day.
	if firstLetterLimit(st) != 8 {
		t.Fatalf("limit %d", firstLetterLimit(st))
	}

	// A post office cannot report envelopes it never received.
	fr := dearpost.FederatedReport{Sender: "carol@a.test", EnvelopeID: make([]byte, 16), Reason: dearpost.ReportAbuse, ReportTag: make([]byte, 20)}
	resp, _, err := b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/reports", "b.test", dearpost.MustMarshal(fr))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged federated report: %v %v", resp, err)
	}
	fr.ReportTag = make([]byte, dearpost.MaxDeliveryTag+1)
	resp, _, err = b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/reports", "b.test", dearpost.MustMarshal(fr))
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized delivery tag: %v %v", resp, err)
	}
}

// Regression: reports used to count on replies, so one person who wrote
// first and reported the replies silenced the person who answered.
func TestRepliesCannotBeReported(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	bob := w.user("bob@a.test")
	mallory := w.user("mallory@a.test")
	remote := w.user("mallory@b.test")
	w.user("newfriend@a.test")
	for _, m := range []*client.Client{mallory, remote} {
		if _, err := m.Send(ctx, "bob@a.test", "hello Bob", client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	letters, items := inboxLetters(t, bob)
	for _, l := range letters {
		for i := 0; i < 5; i++ {
			if _, err := bob.Send(ctx, l.Letter.From, "polite reply", client.SendOptions{Acceptances: heldFrom(bob, letters, items, l.Letter.From)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, m := range []*client.Client{mallory, remote} {
		_, items := inboxLetters(t, m)
		if len(items) != 5 {
			t.Fatalf("%d replies", len(items))
		}
		for _, it := range items {
			if it.ReportTag != nil {
				t.Fatal("a reply carries a report tag")
			}
			if err := m.Report(ctx, "bob@a.test", it.Envelope.EnvelopeID, it.ReportTag, dearpost.ReportAbuse); err == nil {
				t.Fatal("report on a reply accepted")
			}
		}
	}
	a := w.offices["a.test"]
	st, _ := a.store.SenderStanding(ctx, a.standingKey("bob@a.test"), w.clk.Now())
	if st.Reports != 0 || st.Accepted != 2 { // one reply per pair a month
		t.Fatalf("bob's standing %+v", st)
	}
	if _, err := bob.Send(ctx, "newfriend@a.test", "hi, we met yesterday", client.SendOptions{}); err != nil {
		t.Fatalf("bob's first letter: %v", err)
	}
}

// Regression: a delivery tag on a reply must not let the recipient's office
// report it either.
func TestReplyHasNoDeliveryTag(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@b.test")
	if _, err := bob.Send(ctx, "alice@a.test", "hi", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters, items := inboxLetters(t, alice)
	env, err := alice.Send(ctx, "bob@b.test", "hi back", client.SendOptions{Acceptances: heldFrom(alice, letters, items, "bob@b.test")})
	if err != nil {
		t.Fatal(err)
	}
	a, b := w.offices["a.test"], w.offices["b.test"]
	// The tag a would have attached, were the reply a first letter.
	tag := a.fedTag(env.EnvelopeID, "alice@a.test", "b.test", w.clk.Now())
	_, items = inboxLetters(t, bob)
	if len(items) != 1 || items[0].ReportTag != nil {
		t.Fatalf("reply item %+v", items)
	}
	fr := dearpost.FederatedReport{Sender: "alice@a.test", EnvelopeID: env.EnvelopeID, Reason: dearpost.ReportAbuse, ReportTag: tag}
	resp, _, err := b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/reports", "b.test", dearpost.MustMarshal(fr))
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("report: %v %v", resp, err)
	}
	// It verifies (the office holds no record of deliveries), but a reply
	// never carried it, so only a forging office could send it, and such
	// an office adds at most fedReportSlots reports, like any other.
}

// A reporter counts once per sending domain, so one person here cannot
// throttle a whole post office with letters from accounts of their own.
func TestOneReporterPerDomain(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	carol := w.user("carol@a.test")
	for i := 0; i < 5; i++ {
		s := w.user("sock" + strconv.Itoa(i) + "@b.test")
		if _, err := s.Send(ctx, "carol@a.test", "spam", client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
		_, items := inboxLetters(t, carol)
		reportAll(t, carol, s.Device.Address, items)
	}
	a := w.offices["a.test"]
	if st, _ := a.store.DomainStanding(ctx, "b.test", w.clk.Now()); st.Reports != 1 {
		t.Fatalf("domain standing %+v", st)
	}
}

// Two accounts writing to each other count as one reply a month (section
// 13.2), at the sender's and at the recipient's post office.
func TestRepliesCountOncePerPairAMonth(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	x := w.user("xxx@b.test")
	y := w.user("yyy@a.test")
	if _, err := x.Send(ctx, "yyy@a.test", "hi", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters, items := inboxLetters(t, y)
	acc := heldFrom(y, letters, items, "xxx@b.test")
	send := func(n int) {
		for i := 0; i < n; i++ {
			if _, err := y.Send(ctx, "xxx@b.test", "pump", client.SendOptions{Acceptances: acc}); err != nil {
				t.Fatal(err)
			}
		}
		inboxLetters(t, x)
	}
	send(10)
	a, b := w.offices["a.test"], w.offices["b.test"]
	if st, _ := a.store.SenderStanding(ctx, a.standingKey("yyy@a.test"), w.clk.Now()); st.Accepted != 1 {
		t.Fatalf("sender office %+v", st)
	}
	if st, _ := b.store.DomainStanding(ctx, "a.test", w.clk.Now()); st.Accepted != 1 {
		t.Fatalf("recipient office %+v", st)
	}
	w.clk.Advance(dayWindow)
	send(3)
	if st, _ := b.store.DomainStanding(ctx, "a.test", w.clk.Now()); st.Accepted > 1 {
		t.Fatalf("next day %+v", st)
	}
	w.clk.Advance(reportDays * dayWindow)
	x.UploadPrekeys(ctx, 10, true) // devices renew their last-resort prekey weekly
	send(1)
	if st, _ := b.store.DomainStanding(ctx, "a.test", w.clk.Now()); st.Accepted < 1.4 || st.Accepted > 1.5 {
		t.Fatalf("next month %+v", st)
	}
}

func TestSilencedSender(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@a.test")
	a := w.offices["a.test"]
	a.store.AddSenderStanding(ctx, a.standingKey("alice@a.test"), store.Standing{Reports: silenceReports}, w.clk.Now())
	if _, err := alice.Send(ctx, "bob@a.test", "x", client.SendOptions{}); !isCode(err, dearpost.ErrCodeFirstLetterLimit) {
		t.Fatalf("silenced sender: %v", err)
	}
	// Reports fade with a half-life of 30 days.
	w.clk.Advance(store.StandingHalfLife)
	bob.UploadPrekeys(ctx, 10, true) // devices renew their last-resort prekey weekly
	if _, err := alice.Send(ctx, "bob@a.test", "x", client.SendOptions{}); err != nil {
		t.Fatalf("after a half-life: %v", err)
	}
}

// A letter to nobody spends no first-letter budget.
func TestNoBudgetForMissingRecipient(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	env, err := alice.Send(ctx, "bob@b.test", "x", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Letters to missing addresses here are limited like lookups of
	// distinct addresses, and those at another post office like lookups
	// of missing addresses there (section 13.5).
	for i := 0; i < baseFirstLetters+5; i++ {
		to := "absent" + strconv.Itoa(i) + "@a.test"
		e := env
		e.To = to
		e.EnvelopeID = dearpost.RandomBytes(dearpost.EnvelopeIDSize)
		if err := alice.Post(ctx, e); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Fatalf("%s: %v", to, err)
		}
		to = "absent" + strconv.Itoa(i) + "@b.test"
		e.To = to
		want := dearpost.ErrCodeNoSuchAddress
		if i >= writerMissesBurst {
			want = dearpost.ErrCodeRateLimited
		}
		if err := alice.Post(ctx, e); !isCode(err, want) {
			t.Fatalf("%s: %v", to, err)
		}
	}
	// The budget of new recipients is whole. (The writer's misses abroad
	// are spent, so these letters go to people here.)
	for i := 0; i < baseFirstLetters-1; i++ {
		w.user("p" + strconv.Itoa(i) + "x@a.test")
		if _, err := alice.Send(ctx, "p"+strconv.Itoa(i)+"x@a.test", "x", client.SendOptions{}); err != nil {
			t.Fatalf("letter %d: %v", i, err)
		}
	}
	if _, err := alice.Send(ctx, "bob@b.test", "again", client.SendOptions{}); !isCode(err, dearpost.ErrCodeRateLimited) {
		t.Fatalf("while the misses abroad are spent, letters abroad wait: %v", err)
	}
}

func TestClaimGuard(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	w.user("dan@a.test")
	for _, target := range []string{"bob@b.test", "dan@a.test"} {
		for i := 0; i < freeClaims; i++ {
			if _, err := alice.Claim(ctx, target); err != nil {
				t.Fatalf("%s claim %d: %v", target, i, err)
			}
		}
		if _, err := alice.Claim(ctx, target); !isCode(err, dearpost.ErrCodeRateLimited) {
			t.Fatalf("%s: claim without letters: %v", target, err)
		}
		w.clk.Advance(time.Minute + time.Second)
		// A letter sealed to the claimed prekeys resets the pair.
		if _, err := alice.Send(ctx, target, "Finally", client.SendOptions{}); err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		for i := 0; i < freeClaims; i++ {
			if _, err := alice.Claim(ctx, target); err != nil {
				t.Fatalf("%s after a letter: %v", target, err)
			}
		}
	}
	// A claim for nobody is refused without counting.
	if _, err := alice.Claim(ctx, "absent@a.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("claim for nobody: %v", err)
	}
	// A federated claim must name a writer on the signing domain.
	body := dearpost.MustMarshal(dearpost.ClaimRequest{From: "mallory@c.test"})
	resp, _, err := w.offices["a.test"].fed.do(ctx, "b.test", http.MethodPost, "/v0/federation/address/bob@b.test/prekeys", "a.test", body)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign writer: %v %v", resp, err)
	}
	// v0.1 needs the body; without it the answer says so.
	for _, path := range []string{"/v0/federation/address/bob@b.test/prekeys", "/v0/federation/address/bob@b.test"} {
		resp, data, err := w.offices["a.test"].fed.do(ctx, "b.test", http.MethodPost, path, "a.test", nil)
		var e dearpost.ErrorResponse
		dearpost.Unmarshal(data, &e)
		if err != nil || resp.StatusCode != http.StatusBadRequest || e.Error != dearpost.ErrCodeBadRequest || !strings.Contains(e.Message, "writer") {
			t.Fatalf("%s without a body: %v %+v %v", path, resp, e, err)
		}
	}
}

// Regression: any envelope used to settle the claims of its writer, so a
// writer took the whole stock of one-time prekeys by posting junk.
func TestJunkEnvelopeDoesNotSettleClaims(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test")
	ctx := context.Background()
	mallory := w.user("mallory@a.test")
	victim := w.user("victim@a.test")
	for i := 0; i < freeClaims; i++ {
		if _, err := mallory.Claim(ctx, "victim@a.test"); err != nil {
			t.Fatal(err)
		}
	}
	junk := dearpost.Envelope{V: dearpost.Version, Kind: dearpost.EnvelopeKindLetter, EnvelopeID: dearpost.RandomBytes(16), To: "victim@a.test",
		Keys:  []dearpost.SealedKey{{DeviceID: victim.Device.ID, PrekeyID: 999999, Enc: make([]byte, 1120), SealedKey: make([]byte, 48)}},
		Nonce: make([]byte, 12), Ciphertext: []byte("junk")}
	if err := mallory.Post(ctx, junk); err != nil {
		t.Fatalf("junk: %v", err)
	}
	if _, err := mallory.Claim(ctx, "victim@a.test"); !isCode(err, dearpost.ErrCodeRateLimited) {
		t.Fatalf("claim after junk: %v", err)
	}
	n, _ := w.offices["a.test"].store.OneTimeCount(ctx, victim.Device.ID)
	if n < 10-freeClaims {
		t.Fatalf("%d one-time prekeys left", n)
	}
}

// Regression: a letter to a person who blocked the sender returned before
// the claims were settled, so the sender met growing waits and learned of
// the block.
func TestBlockedSenderSeesNoDifference(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	bob := w.user("bob@b.test")
	w.user("dan@b.test")
	if err := bob.Block(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3*freeClaims; i++ {
		for _, to := range []string{"bob@b.test", "dan@b.test"} {
			if _, err := alice.Send(ctx, to, "hi", client.SendOptions{}); err != nil {
				t.Fatalf("letter %d to %s: %v", i, to, err)
			}
		}
	}
	if items, err := bob.Inbox(ctx); err != nil || len(items) != 0 {
		t.Fatalf("blocked letters delivered: %d %v", len(items), err)
	}
}

// fedClaim claims bob@b.test's prekeys as office from names writer and
// returns the kinds of prekeys it got.
func fedClaim(t *testing.T, o *testOffice, from, writer, target string, acc []dearpost.Acceptance) string {
	t.Helper()
	_, domain := dearpost.SplitAddress(target)
	body := dearpost.MustMarshal(dearpost.ClaimRequest{From: writer, Acceptances: acc})
	resp, data, err := o.fed.do(context.Background(), domain, http.MethodPost, "/v0/federation/address/"+target+"/prekeys", from, body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("claim by %s: %v %v", writer, resp, err)
	}
	var pb dearpost.PrekeyBundle
	if err := dearpost.Unmarshal(data, &pb); err != nil || len(pb.Prekeys) != 1 {
		t.Fatalf("bundle %+v %v", pb, err)
	}
	return pb.Prekeys[0].Kind
}

// Regression: one post office that names a new writer for every claim
// took the whole hourly burst of a device, so honest senders of other post
// offices got only its last-resort prekey for a week. Now every requesting
// post office has its own share, strangers never take the last
// historyReserve, and claims of people the device's owner wrote to are
// served from the reserve.
func TestDeviceClaimShares(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test", "c.test", "d.test", "e.test")
	ctx := context.Background()
	bob := w.user("bob@b.test")
	friend := w.user("friend@e.test")
	b := w.offices["b.test"]
	stock := func() int {
		n, _ := b.store.OneTimeCount(ctx, bob.Device.ID)
		return n
	}
	// A stock of what strangers take in one burst and one share more, so
	// that only the reserve stops them.
	if _, err := bob.UploadPrekeys(ctx, historyReserve+strangerBurst+domainShareBurst-stock(), false); err != nil {
		t.Fatal(err)
	}
	// Bob wrote to his friend earlier, so the friend holds his acceptances.
	if _, err := bob.Send(ctx, "friend@e.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters, items := inboxLetters(t, friend)
	fromBob := heldFrom(friend, letters, items, "bob@b.test")
	if len(fromBob) != 2 {
		t.Fatalf("acceptances %+v", fromBob)
	}
	before := stock()
	// A hostile post office inventing writers gets its share and no more.
	hostile := 0
	for i := 0; i < 3*domainShareBurst; i++ {
		if fedClaim(t, w.offices["a.test"], "a.test", "writer"+strconv.Itoa(i)+"@a.test", "bob@b.test", nil) == dearpost.PrekeyOneTime {
			hostile++
		}
	}
	if hostile != domainShareBurst || before-stock() != domainShareBurst {
		t.Fatalf("hostile office got %d one-time prekeys", hostile)
	}
	// An honest sender of another post office still gets a one-time prekey.
	if k := fedClaim(t, w.offices["c.test"], "c.test", "honest@c.test", "bob@b.test", nil); k != dearpost.PrekeyOneTime {
		t.Fatalf("honest sender got %s", k)
	}
	// Strangers stop at the reserve, whatever their shares.
	for _, d := range []string{"c.test", "d.test"} {
		for i := 0; i < domainShareBurst; i++ {
			fedClaim(t, w.offices[d], d, "x"+strconv.Itoa(i)+"x@"+d, "bob@b.test", nil)
		}
	}
	w.clk.Advance(domainShareBurst / domainSharePerHour * time.Hour) // their shares are whole again
	for _, d := range []string{"c.test", "d.test"} {
		for i := 0; i < domainShareBurst; i++ {
			fedClaim(t, w.offices[d], d, "y"+strconv.Itoa(i)+"y@"+d, "bob@b.test", nil)
		}
	}
	if n := stock(); n != historyReserve {
		t.Fatalf("stock %d, want the reserve %d", n, historyReserve)
	}
	if k := fedClaim(t, w.offices["c.test"], "c.test", "late@c.test", "bob@b.test", nil); k != dearpost.PrekeyLastResort {
		t.Fatalf("stranger took from the reserve: %s", k)
	}
	// Someone Bob wrote to is served from the reserve; an acceptance for
	// another writer or a forged one does not count.
	if k := fedClaim(t, w.offices["e.test"], "e.test", "friend@e.test", "bob@b.test", fromBob); k != dearpost.PrekeyOneTime {
		t.Fatalf("friend got %s", k)
	}
	if k := fedClaim(t, w.offices["e.test"], "e.test", "other@e.test", "bob@b.test", fromBob); k != dearpost.PrekeyLastResort {
		t.Fatalf("borrowed acceptance got %s", k)
	}
	forged := append([]dearpost.Acceptance(nil), fromBob...)
	for i := range forged {
		forged[i].Tag = append([]byte(nil), forged[i].Tag...)
		forged[i].Tag[0] ^= 1
	}
	if k := fedClaim(t, w.offices["e.test"], "e.test", "friend@e.test", "bob@b.test", forged); k != dearpost.PrekeyLastResort {
		t.Fatalf("forged acceptance got %s", k)
	}
	// Through the client too.
	if b, err := friend.Claim(ctx, "bob@b.test", fromBob...); err != nil || b.Prekeys[0].Kind != dearpost.PrekeyOneTime {
		t.Fatalf("client claim %+v %v", b, err)
	}
}

// A local writer has its own share of a device too.
// A device silent for weeks has no valid last-resort prekey: a stranger,
// such as a friend who answers an invitation, can still write to it, from
// what is otherwise kept for people its owner wrote to. Strangers stay
// within their limits, and never take the last silentReserve.
func TestSilentDeviceCanBeWrittenTo(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test", "c.test", "d.test", "e.test")
	ctx := context.Background()
	bob := w.user("bob@b.test") // a stock of 10, as it stays
	friend, stranger := w.user("friend@e.test"), w.user("stranger@d.test")
	if _, err := bob.Send(ctx, "friend@e.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters, items := inboxLetters(t, friend)
	fromBob := heldFrom(friend, letters, items, "bob@b.test")
	w.clk.Advance(21 * 24 * time.Hour)
	b := w.offices["b.test"]
	if _, err := b.store.LastResortPrekey(ctx, bob.Device.ID, w.clk.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the last-resort prekey is still valid: %v", err)
	}
	stock := func() int {
		n, _ := b.store.OneTimeCount(ctx, bob.Device.ID)
		return n
	}
	claim := func(from string, i int) string {
		body := dearpost.MustMarshal(dearpost.ClaimRequest{From: "w" + strconv.Itoa(i) + "x@" + from})
		resp, data, err := w.offices[from].fed.do(ctx, "b.test", http.MethodPost, "/v0/federation/address/bob@b.test/prekeys", from, body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == http.StatusOK {
			var pb dearpost.PrekeyBundle
			if err := dearpost.Unmarshal(data, &pb); err != nil || len(pb.Prekeys) != 1 {
				t.Fatalf("bundle %+v %v", pb, err)
			}
			return pb.Prekeys[0].Kind
		}
		var er dearpost.ErrorResponse
		dearpost.Unmarshal(data, &er)
		if resp.Header.Get("Retry-After") == "" {
			t.Fatalf("%d without Retry-After", resp.StatusCode)
		}
		return er.Error
	}
	// One post office gets its share of them, and no more.
	for i := range domainShareBurst + 2 {
		want := dearpost.PrekeyOneTime
		if i >= domainShareBurst {
			want = dearpost.ErrCodeNoPrekeys
		}
		if k := claim("a.test", i); k != want {
			t.Fatalf("claim %d of one post office: %s, want %s", i, k, want)
		}
	}
	for i := 0; stock() > historyReserve-1; i++ {
		claim("c.test", i)
	}
	// The stock is in the reserve. A letter from a stranger still goes out
	// and waits for Bob.
	if _, err := stranger.Send(ctx, "bob@b.test", "I got your invitation.", client.SendOptions{}); err != nil {
		t.Fatalf("a stranger cannot write to a silent device: %v", err)
	}
	for i := 10; i < 10+strangerBurst; i++ {
		claim("c.test", i)
		claim("d.test", i)
	}
	if n := stock(); n != silentReserve {
		t.Fatalf("strangers left %d one-time prekeys, want %d", n, silentReserve)
	}
	if k := claim("e.test", 0); k != dearpost.ErrCodeNoPrekeys {
		t.Fatalf("a stranger got %s from the last ones", k)
	}
	// They are for the people Bob wrote to.
	if k := fedClaim(t, w.offices["e.test"], "e.test", "friend@e.test", "bob@b.test", fromBob); k != dearpost.PrekeyOneTime {
		t.Fatalf("a friend got %s", k)
	}
	// Bob comes back, reads the letter and has a last-resort prekey again,
	// and strangers stop at the usual reserve.
	if l := openAll(t, bob); len(l) != 1 || l[0].Letter.Body != "I got your invitation." {
		t.Fatalf("bob got %+v", l)
	}
	if _, err := bob.ReplacePrekeys(ctx, 10); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(domainShareBurst / domainSharePerHour * time.Hour)
	for i := range domainShareBurst {
		claim("a.test", 100+i)
		claim("c.test", 100+i)
	}
	if n := stock(); n != historyReserve {
		t.Fatalf("stock %d, want the reserve %d", n, historyReserve)
	}
}

func TestLocalWriterClaimShare(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test")
	ctx := context.Background()
	bob := w.user("bob@a.test")
	bob.UploadPrekeys(ctx, 100, false)
	alice := w.user("alice@a.test")
	carol := w.user("carol@a.test")
	a := w.offices["a.test"]
	a.lookupLimit = newLimiter(1e6, 1e6)
	a.ab.claims = newClaimGuard(1e6)
	got := func(c *client.Client) string {
		b, err := c.Claim(ctx, "bob@a.test")
		if err != nil {
			t.Fatal(err)
		}
		return b.Prekeys[0].Kind
	}
	for i := 0; i < writerShareBurst; i++ {
		if k := got(alice); k != dearpost.PrekeyOneTime {
			t.Fatalf("claim %d: %s", i, k)
		}
	}
	if k := got(alice); k != dearpost.PrekeyLastResort {
		t.Fatalf("over the share: %s", k)
	}
	if k := got(carol); k != dearpost.PrekeyOneTime {
		t.Fatalf("another writer: %s", k)
	}
}

func TestFederatedLookupHarvest(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	w.user("bob@b.test")
	a := w.offices["a.test"]
	look := func(writer, addr string) int {
		body := dearpost.MustMarshal(dearpost.LookupRequest{From: writer})
		resp, _, err := a.fed.do(ctx, "b.test", http.MethodPost, "/v0/federation/address/"+addr, "a.test", body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if s := look("mmm0@a.test", "bob@b.test"); s != 200 {
		t.Fatalf("lookup %d", s)
	}
	// One writer guessing addresses is stopped after writerMissesBurst,
	// for every lookup, so the wait itself tells nothing.
	for i := 0; i < writerMissesBurst; i++ {
		if s := look("mmm0@a.test", "guess"+strconv.Itoa(i)+"@b.test"); s != 404 {
			t.Fatalf("guess %d: %d", i, s)
		}
	}
	if s := look("mmm0@a.test", "bob@b.test"); s != 429 {
		t.Fatalf("after harvesting: %d", s)
	}
	// Other writers of that post office still look up people.
	if s := look("mmm1@a.test", "bob@b.test"); s != 200 {
		t.Fatalf("another writer: %d", s)
	}
	// Writers named anew for every batch of guesses run into the budget of
	// their post office.
	misses := writerMissesBurst
	for wr := 1; misses <= domainMissesPerDay+writerMissesBurst; wr++ {
		writer := "mmm" + strconv.Itoa(wr) + "@a.test"
		for i := 0; i < writerMissesBurst; i++ {
			s := look(writer, "g"+strconv.Itoa(wr)+"x"+strconv.Itoa(i)+"@b.test")
			if s == 429 {
				goto stopped
			}
			misses++
		}
	}
	t.Fatalf("%d misses and still answering", misses)
stopped:
	if misses < domainMissesPerDay {
		t.Fatalf("stopped after %d misses", misses)
	}
	// Writers named anew still get writerMissFloor misses each, from a
	// second budget of the same size, and then nothing more.
	floor := 0
	for wr := 0; floor <= 2*domainMissesPerDay; wr++ {
		writer := "fl" + strconv.Itoa(wr) + "@a.test"
		for i := 0; i < writerMissFloor; i++ {
			if look(writer, "f"+strconv.Itoa(wr)+"x"+strconv.Itoa(i)+"@b.test") == 429 {
				goto floorSpent
			}
			floor++
		}
		if s := look(writer, "f"+strconv.Itoa(wr)+"y@b.test"); s != 429 {
			t.Fatalf("writer above the floor: %d", s)
		}
	}
	t.Fatalf("%d misses below the floor and still answering", floor)
floorSpent:
	if floor < domainMissesPerDay-writerMissFloor || floor > domainMissesPerDay {
		t.Fatalf("second budget gave %d misses", floor)
	}
	if s := look("fresh@a.test", "bob@b.test"); s != 429 {
		t.Fatalf("after both budgets: %d", s)
	}
}

// Regression: abusive writers of one post office spent its budget for
// missing addresses, and every honest writer there waited. Requests with an
// acceptance from the address are still served, and each writer spends
// only writerMissesBurst at once.
func TestMissBudgetSparesCorrespondents(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	bob := w.user("bob@b.test")
	honest := w.user("honest@a.test")
	if _, err := bob.Send(ctx, "honest@a.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters, items := inboxLetters(t, honest)
	fromBob := heldFrom(honest, letters, items, "bob@b.test")
	a := w.offices["a.test"]
	look := func(writer, addr string, acc []dearpost.Acceptance) int {
		body := dearpost.MustMarshal(dearpost.LookupRequest{From: writer, Acceptances: acc})
		resp, _, err := a.fed.do(ctx, "b.test", http.MethodPost, "/v0/federation/address/"+addr, "a.test", body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	// A writer cannot spend more than its burst at once.
	for i := 0; i < 10; i++ {
		look("abuser@a.test", "absent"+strconv.Itoa(i)+"@b.test", nil)
	}
	b := w.offices["b.test"]
	if !b.ab.domainMisses.peekN("a.test", domainMissesPerDay-writerMissesBurst, domainMissesPerDay, w.clk.Now()) {
		t.Fatal("one writer spent more than its burst of the domain budget")
	}
	// A few dozen writers spend it, each its burst.
	abusers := 0
	for ; abusers < domainMissesPerDay; abusers++ {
		if _, spent := b.ab.domainMisses.blocked("a.test", domainMissesPerDay, w.clk.Now()); spent {
			break
		}
		for i := 0; i < writerMissesBurst; i++ {
			look("ab"+strconv.Itoa(abusers)+"x@a.test", "no"+strconv.Itoa(abusers)+"x"+strconv.Itoa(i)+"@b.test", nil)
		}
	}
	// They cannot go on: each is above the floor.
	if s := look("ab0x@a.test", "bob@b.test", nil); s != 429 {
		t.Fatalf("abuser after the budget: %d", s)
	}
	// An honest writer of that post office still looks up a few
	// addresses, below the floor.
	if s := look("honest@a.test", "bob@b.test", nil); s != 200 {
		t.Fatalf("honest writer below the floor after %d abusers: %d", abusers, s)
	}
	for i := 0; i < writerMissFloor; i++ {
		look("honest@a.test", "typo"+strconv.Itoa(i)+"@b.test", nil)
	}
	if s := look("honest@a.test", "bob@b.test", nil); s != 429 {
		t.Fatalf("budget not spent: %d", s)
	}
	// Bob's correspondent still reaches him, by lookup and claim, from the
	// federation and through its own post office.
	if s := look("honest@a.test", "bob@b.test", fromBob); s != 200 {
		t.Fatalf("lookup with acceptance: %d", s)
	}
	if _, err := honest.Lookup(ctx, "bob@b.test", fromBob...); err != nil {
		t.Fatalf("client lookup: %v", err)
	}
	if _, err := honest.Send(ctx, "bob@b.test", "hi back", client.SendOptions{Acceptances: fromBob}); err != nil {
		t.Fatalf("reply: %v", err)
	}
	// An acceptance of someone else does not help.
	if s := look("ab1x@a.test", "bob@b.test", fromBob); s != 429 {
		t.Fatalf("borrowed acceptance: %d", s)
	}
}

func TestLookupBudget(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.offices["a.test"].lookupLimit = newLimiter(1e6, 1e6)
	for i := 0; i < lookupTargets; i++ {
		if _, err := alice.Lookup(ctx, "x"+strconv.Itoa(i)+"x@a.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	if _, err := alice.Lookup(ctx, "x0x@a.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("repeated lookup: %v", err)
	}
	if _, err := alice.Lookup(ctx, "another@a.test"); !isCode(err, dearpost.ErrCodeRateLimited) {
		t.Fatalf("lookup over the budget: %v", err)
	}
}

func TestBudgetPrimitives(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := newDistinctTargets(time.Hour)
	for i := 0; i < 3; i++ {
		if ok, _ := d.take("k", uint64(i), 3, now); !ok {
			t.Fatal("within limit")
		}
	}
	if ok, wait := d.take("k", 9, 3, now.Add(10*time.Minute)); ok || wait != 50*time.Minute {
		t.Fatalf("over limit: %v %v", ok, wait)
	}
	if ok, _ := d.take("k", 1, 3, now.Add(10*time.Minute)); !ok {
		t.Fatal("a known target is free")
	}
	if ok, _ := d.take("k", 9, 3, now.Add(time.Hour)); !ok {
		t.Fatal("window passed")
	}
	if ok, _ := d.take("z", 1, 0, now); ok {
		t.Fatal("zero limit allowed")
	}

	l := newLeakyCounts(24 * time.Hour)
	for i := 0; i < 5; i++ {
		if ok, _ := l.take("d", 5, now); !ok {
			t.Fatal("within limit")
		}
	}
	if ok, wait := l.take("d", 5, now); ok || wait <= 0 || wait > 5*time.Hour {
		t.Fatalf("over limit: %v %v", ok, wait)
	}
	if ok, _ := l.take("d", 50, now); !ok {
		t.Fatal("a higher limit applies at once")
	}

	g := newClaimGuard(3)
	var waits []time.Duration
	at := now
	for i := 0; i < 20; i++ {
		ok, wait := g.claim("p", at)
		if !ok {
			waits = append(waits, wait)
			at = at.Add(wait)
			if ok, _ := g.claim("p", at); !ok {
				t.Fatal("claim after the wait")
			}
		}
	}
	for i := 1; i < len(waits); i++ {
		if waits[i] < waits[i-1] || waits[i] > maxClaimDelay {
			t.Fatalf("waits %v", waits)
		}
	}
	if waits[len(waits)-1] != maxClaimDelay {
		t.Fatalf("waits do not reach the cap: %v", waits)
	}

	// Only a letter sealed to a prekey handed to the pair settles it.
	g.hand("p", []uint64{1, 2})
	if g.delivered("p", []uint64{3}) {
		t.Fatal("a letter to other prekeys settled the claims")
	}
	if !g.delivered("p", []uint64{3, 2}) {
		t.Fatal("a letter to a handed prekey did not settle the claims")
	}
	if ok, _ := g.claim("p", at); !ok {
		t.Fatal("claim after a letter")
	}
	for i := 0; i < 2*maxHanded; i++ {
		g.hand("p", []uint64{uint64(100 + i)})
	}
	if g.delivered("p", []uint64{100}) || !g.delivered("p", []uint64{uint64(100 + 2*maxHanded - 1)}) {
		t.Fatal("handed prekeys are not bounded to the newest")
	}

	d.untake("k", 0)
	if ok, _ := d.take("k", 7, 3, now.Add(10*time.Minute)); !ok {
		t.Fatal("untake did not give the target back")
	}
	if l.peekN("p", 3, 5, now) != true || l.peekN("p", 6, 5, now) {
		t.Fatal("peekN")
	}
	l.takeN("p", 4, 5, now)
	if l.peekN("p", 2, 5, now) {
		t.Fatal("peekN after takeN")
	}

	seen := newSeenSet(time.Hour)
	if !seen.first("a", now) || seen.first("a", now.Add(time.Minute)) || !seen.has("a", now) {
		t.Fatal("seen set")
	}
	if !seen.first("a", now.Add(time.Hour)) {
		t.Fatal("seen set ttl")
	}

	dc := newDecayingCounts(time.Hour)
	dc.add("d", 8, now)
	if v := dc.get("d", now.Add(2*time.Hour)); v < 1.99 || v > 2.01 {
		t.Fatalf("decaying %v", v)
	}
	dc.cleanup(now.Add(10 * time.Hour))
	if dc.get("d", now) != 0 {
		t.Fatal("cleanup kept a faded count")
	}

	lim := newLimiter(3600, 1)
	if _, blocked := lim.blocked("x", now); blocked {
		t.Fatal("unknown key blocked")
	}
	lim.allow("x", now)
	if _, blocked := lim.blocked("x", now); !blocked {
		t.Fatal("empty bucket not blocked")
	}
	if _, blocked := lim.blocked("x", now.Add(time.Second)); blocked {
		t.Fatal("refilled bucket blocked")
	}

	m := map[string]time.Time{}
	for i := 0; i < 1000; i++ {
		m[strconv.Itoa(i)] = now.Add(time.Duration(i) * time.Second)
	}
	evictOldest(m, 100, func(t time.Time) time.Time { return t })
	if len(m) < 890 || len(m) > 910 {
		t.Fatalf("%d left", len(m))
	}
	if _, ok := m["999"]; !ok {
		t.Fatal("newest entry evicted")
	}
}

func TestLimits(t *testing.T) {
	for _, c := range []struct {
		st   store.Standing
		want int
	}{
		{store.Standing{}, 20},
		{store.Standing{Accepted: 100}, 40},
		{store.Standing{Accepted: 1000}, 60},
		{store.Standing{Reports: 2}, 14},
		{store.Standing{Reports: 4.5}, 6},
		{store.Standing{Reports: 5}, 0},                   // five people, no replies
		{store.Standing{Reports: 5, Accepted: 100}, 25},   // five people among many who answer
		{store.Standing{Reports: 10, Accepted: 79}, 0},    // fewer than 8 replies per report
		{store.Standing{Reports: 10, Accepted: 1000}, 30}, // a lot of mail, a few complaints
	} {
		if got := firstLetterLimit(c.st); got != c.want {
			t.Errorf("%+v: %d, want %d", c.st, got, c.want)
		}
	}
	if silenced(store.Standing{Reports: 2.5}, remoteSilenceReports, silenceRatio) ||
		!silenced(store.Standing{Reports: 3}, remoteSilenceReports, silenceRatio) {
		t.Error("remote silencing")
	}
	day := 24 * time.Hour
	if got := domainFirstLetterLimit(0, store.Standing{}); got != 50 {
		t.Errorf("new domain %d", got)
	}
	if got := domainFirstLetterLimit(100*day, store.Standing{Accepted: 1000}); got != 50+1500+500 {
		t.Errorf("old domain %d", got)
	}
	if got := domainFirstLetterLimit(0, store.Standing{Reports: 10}); got != 5 {
		t.Errorf("reported domain %d", got)
	}
	if got := domainFirstLetterLimit(30*day, store.Standing{Reports: 60, Accepted: 100}); got != 0 {
		t.Errorf("spam domain %d", got)
	}
	if got := domainFirstLetterLimit(30*day, store.Standing{Reports: 60, Accepted: 1000}); got != 50+1500+500-600 {
		t.Errorf("big domain with reports %d", got)
	}
}

func TestTagWindow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	today := dayNumber(now)
	if !tagDayValid(today, now, reportDays) || !tagDayValid(today-reportDays+1, now, reportDays) {
		t.Fatal("tag within the window refused")
	}
	if tagDayValid(today-reportDays, now, reportDays) || tagDayValid(today+1, now, reportDays) {
		t.Fatal("tag outside the window accepted")
	}
}

// The office makes tags and old email ids in the reference forms of the
// protocol library, which the cross-implementation vectors cover.
func TestReferenceForms(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test")
	o := w.offices["a.test"]
	now := w.clk.Now()
	id := dearpost.RandomBytes(dearpost.EnvelopeIDSize)
	fed := o.fedTag(id, "alice@a.test", "b.test", now)
	if string(fed) != string(dearpost.ReferenceDeliveryTag(o.sec.fedTag, dearpost.TagDay(now), id, "alice@a.test", "b.test")) {
		t.Fatal("delivery tag differs from the reference form")
	}
	tag := o.reportTag(id, "carol@b.test", "alice@a.test", fed, now)
	if string(tag) != string(dearpost.ReferenceReportTag(o.sec.reportTag, dearpost.TagDay(now), id, "carol@b.test", "alice@a.test", fed)) {
		t.Fatal("report tag differs from the reference form")
	}
	if remote, _, ok := o.checkReportTag(tag, id, "carol@b.test", "alice@a.test", now); !ok || string(remote) != string(fed) {
		t.Fatal("own tag does not check")
	}
	msg := []byte("Subject: hi\r\n\r\nhi\r\n")
	digest := sha256.Sum256(msg)
	if string(mac(o.sec.oldEmailID, []byte("anna@a.test"), []byte("f@example.org"), digest[:])[:16]) !=
		string(dearpost.ReferenceOldEmailID(o.sec.oldEmailID, "anna@a.test", "f@example.org", msg)) {
		t.Fatal("old email id differs from the reference form")
	}
}
