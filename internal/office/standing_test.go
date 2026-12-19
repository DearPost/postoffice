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

// sealFor seals a letter from c to address without posting it.
func sealFor(t *testing.T, c *client.Client, to, body string) dearpost.Envelope {
	t.Helper()
	return sealWithID(t, c, to, body, nil)
}

// sealWithID seals a letter from c to address with a chosen envelope id
// (nil: random), as a modified client can.
func sealWithID(t *testing.T, c *client.Client, to, body string, id []byte) dearpost.Envelope {
	t.Helper()
	b, err := c.Claim(context.Background(), to)
	if err != nil {
		t.Fatal(err)
	}
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter:     dearpost.Letter{Type: dearpost.LetterTypeLetter, From: c.Device.Address, To: to, Written: uint64(c.Now().Unix()) / 60 * 60, Body: body},
		SenderCert: c.Device.Cert,
		SenderKey:  c.Device.Key,
		Recipient:  b.Record,
		Prekeys:    b.Prekeys,
		Now:        c.Now(),
		EnvelopeID: id,
	})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// Regression: report tags were kept per envelope id only, so a sender
// that sent id E to an offline puppet and then the real letter with the
// same E to its victim gave the victim the puppet's tag, and the victim's
// report was refused. Cached items are keyed by recipient and id: the
// reused id is a separate item with the victim's own tag, a repeat for the
// same recipient is stored once, and the answer is the same in every case.
func TestEnvelopeIDBoundToRecipient(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	for i, spammer := range []*client.Client{w.user("spammer@a.test"), w.user("spammer@b.test")} {
		puppet := w.user("puppet" + strconv.Itoa(i) + "@b.test")
		victim := w.user("victim" + strconv.Itoa(i) + "@b.test")
		first, err := spammer.Send(ctx, puppet.Device.Address, "to my puppet", client.SendOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// A retry of the same envelope is fine and stored once.
		if err := spammer.Post(ctx, first); err != nil {
			t.Fatalf("retry: %v", err)
		}
		env := sealWithID(t, spammer, victim.Device.Address, "spam", first.EnvelopeID)
		if err := spammer.Post(ctx, env); err != nil {
			t.Fatalf("%s: reused id: %v", spammer.Device.Address, err)
		}
		if pl, _ := inboxLetters(t, puppet); len(pl) != 1 || pl[0].Letter.Body != "to my puppet" {
			t.Fatalf("puppet got %+v", pl)
		}
		letters, items := inboxLetters(t, victim)
		if len(items) != 1 || items[0].ReportTag == nil || letters[0].Letter.Body != "spam" {
			t.Fatalf("victim items %+v", items)
		}
		if err := victim.Report(ctx, spammer.Device.Address, items[0].Envelope.EnvelopeID, items[0].ReportTag, dearpost.ReportAbuse); err != nil {
			t.Fatalf("%s: report: %v", spammer.Device.Address, err)
		}
	}
}

// Regression: a letter to someone who blocked the sender was checked
// only against the whole cache, so a sender that filled its share learned
// who blocked it: letters to them were still taken. Such letters are now
// checked and charged exactly like cached ones.
func TestBlockedShareLooksFull(t *testing.T) {
	ctx := context.Background()
	// fill sends letters from a fresh sender to to, large ones first and
	// then smaller ones, each size until the share refuses it, and returns
	// how many were taken. The names have equal lengths, so the letters
	// of both runs have equal sizes.
	fill := func(sender *client.Client, to string) int {
		n := 0
		for _, size := range []int{3 << 20, 256 << 10, 16 << 10} {
			for {
				st := postStatus(t, sender, fakeEnvelope(to, size))
				if st == http.StatusServiceUnavailable {
					break
				}
				if st != http.StatusAccepted {
					t.Fatalf("letter %d of %d bytes: %d", n, size, st)
				}
				n++
			}
		}
		for {
			if _, err := sender.Send(ctx, to, "hello", client.SendOptions{}); err != nil {
				if !isCode(err, dearpost.ErrCodeCacheFull) {
					t.Fatalf("letter %d: %v", n, err)
				}
				return n
			}
			n++
		}
	}
	// A cache whose domain share holds more than two senders' shares.
	w := newWorld(t, 1<<30, "a.test", "b.test")
	amy := w.user("amy@a.test")
	w.user("bob@b.test") // offline, has not blocked anyone
	cat := w.user("cat@b.test")
	if err := cat.Block(ctx, "amy@a.test"); err != nil {
		t.Fatal(err)
	}
	cached := fill(amy, "bob@b.test")
	if cached == 0 {
		t.Fatal("no letter fit")
	}
	if _, err := amy.Send(ctx, "cat@b.test", "hello", client.SendOptions{}); !isCode(err, dearpost.ErrCodeCacheFull) {
		t.Fatalf("letter to a blocker with a full share: %v", err)
	}
	// Letters to a blocker fill the share as fast as cached letters do.
	dan := w.user("dan@a.test")
	if err := cat.Block(ctx, "dan@a.test"); err != nil {
		t.Fatal(err)
	}
	if n := fill(dan, "cat@b.test"); n != cached {
		t.Fatalf("%d letters to a blocker, %d cached", n, cached)
	}
	if items, _ := cat.Inbox(ctx); len(items) != 0 {
		t.Fatalf("blocked letters delivered: %d", len(items))
	}
}

// Regression: the acceptance used to come from the writer's client,
// which could withhold or future-date it; the honest reply then became a
// first letter with a report tag, and the writer's puppets silenced the
// person who only answered them. Acceptances now come from the post
// offices, and each checks only its own.
func TestReplyNeedsNoWriterCooperation(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	victim := w.user("victim@a.test")
	var puppets []*client.Client
	for i := 0; i < remoteSilenceReports+2; i++ {
		puppets = append(puppets, w.user("puppet"+strconv.Itoa(i)+"@b.test"))
	}
	// The last puppet's post office withholds its acceptance; the
	// victim's post office issues its own anyway.
	b := w.offices["b.test"]
	for i, p := range puppets {
		if i < len(puppets)-1 {
			if _, err := p.Send(ctx, "victim@a.test", "please answer", client.SendOptions{}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		env := sealFor(t, p, "victim@a.test", "please answer")
		d := dearpost.Delivery{Envelope: env, From: p.Device.Address, SHA256: sumOf(env)}
		resp, _, err := b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/envelopes", "b.test", dearpost.MustMarshal(d))
		if err != nil || resp.StatusCode != http.StatusAccepted {
			t.Fatalf("withheld acceptance: %v %v", resp, err)
		}
	}
	letters, items := inboxLetters(t, victim)
	for _, p := range puppets {
		acc := heldFrom(victim, letters, items, p.Device.Address)
		if len(acc) == 0 {
			t.Fatalf("no acceptance from %s", p.Device.Address)
		}
		if _, err := victim.Send(ctx, p.Device.Address, "polite answer", client.SendOptions{Acceptances: acc}); err != nil {
			t.Fatal(err)
		}
	}
	for i, p := range puppets {
		_, got := inboxLetters(t, p)
		for _, it := range got {
			// The puppets report whatever they can. The post office that
			// withheld its acceptance treats the answer as a first letter
			// and takes the report, but the victim's post office gave it
			// no delivery tag, so the report stays there.
			err := p.Report(ctx, "victim@a.test", it.Envelope.EnvelopeID, it.ReportTag, dearpost.ReportAbuse)
			if (i == len(puppets)-1) != (err == nil) {
				t.Fatalf("report by %s: %v", p.Device.Address, err)
			}
		}
	}
	w.clk.Advance(reportDelayMax + reportDelayMin)
	b.sendReports(ctx)
	a := w.offices["a.test"]
	st, _ := a.store.SenderStanding(ctx, a.standingKey("victim@a.test"), w.clk.Now())
	if st.Reports != 0 {
		t.Fatalf("the victim's standing %+v", st)
	}
	if _, err := victim.Send(ctx, "absent@b.test", "hello", client.SendOptions{}); isCode(err, dearpost.ErrCodeFirstLetterLimit) {
		t.Fatalf("the victim was silenced: %v", err)
	}
	// A future-dated acceptance or a changed one is no acceptance.
	late := w.user("late@b.test")
	if _, err := late.Send(ctx, "victim@a.test", "hi", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters, items = inboxLetters(t, victim)
	acc := heldFrom(victim, letters, items, "late@b.test")
	for i := range acc {
		acc[i].Expires += 86400
	}
	if _, err := victim.Send(ctx, "late@b.test", "answer", client.SendOptions{Acceptances: acc}); err != nil {
		t.Fatal(err)
	}
	if _, got := inboxLetters(t, late); len(got) != 1 || got[0].ReportTag == nil {
		t.Fatalf("a changed acceptance made a reply: %+v", got)
	}
}

// Regression: replies counted once per pair a day, so a few puppets
// that wrote to spam senders let them reply daily and pump the standing of
// the senders and of their domain. A reply now counts once per pair in 30
// days, and the people of one other post office add at most
// remoteReplySlots to a sender.
func TestRepliesCannotPumpStanding(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "c.test")
	ctx := context.Background()
	var puppets, senders []*client.Client
	for i := 0; i < 3; i++ {
		puppets = append(puppets, w.user("puppet"+strconv.Itoa(i)+"@a.test"))
	}
	for i := 0; i < 6; i++ {
		senders = append(senders, w.user("spam"+strconv.Itoa(i)+"@c.test"))
	}
	for _, p := range puppets {
		for _, s := range senders {
			if _, err := p.Send(ctx, s.Device.Address, "write to me", client.SendOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	held := map[*client.Client]map[string][]dearpost.Acceptance{}
	for _, s := range senders {
		letters, items := inboxLetters(t, s)
		held[s] = map[string][]dearpost.Acceptance{}
		for _, p := range puppets {
			held[s][p.Device.Address] = heldFrom(s, letters, items, p.Device.Address)
		}
	}
	for day := 0; day < 5; day++ {
		for _, s := range senders {
			for _, p := range puppets {
				if _, err := s.Send(ctx, p.Device.Address, "buy now", client.SendOptions{Acceptances: held[s][p.Device.Address]}); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, p := range puppets {
			inboxLetters(t, p)
		}
		w.clk.Advance(dayWindow)
	}
	a, c := w.offices["a.test"], w.offices["c.test"]
	for _, s := range senders {
		if st, _ := c.store.SenderStanding(ctx, c.standingKey(s.Device.Address), w.clk.Now()); st.Accepted > float64(len(puppets)) {
			t.Fatalf("sender office: %s %+v", s.Device.Address, st)
		}
		if st, _ := a.store.SenderStanding(ctx, a.standingKey(s.Device.Address), w.clk.Now()); st.Accepted > float64(len(puppets)) {
			t.Fatalf("recipient office: %s %+v", s.Device.Address, st)
		}
	}
	if st, _ := a.store.DomainStanding(ctx, "c.test", w.clk.Now()); st.Accepted > float64(len(puppets)) {
		t.Fatalf("domain %+v", st)
	}
}

// The people of one other post office add at most remoteReplySlots to a
// sender at its own post office.
func TestRemoteReplySlots(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "c.test")
	ctx := context.Background()
	sender := w.user("sender@c.test")
	for i := 0; i < remoteReplySlots+3; i++ {
		p := w.user("p" + strconv.Itoa(i) + "x@a.test")
		if _, err := p.Send(ctx, "sender@c.test", "hi", client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	letters, items := inboxLetters(t, sender)
	for _, l := range letters {
		acc := heldFrom(sender, letters, items, l.Letter.From)
		if _, err := sender.Send(ctx, l.Letter.From, "hi back", client.SendOptions{Acceptances: acc}); err != nil {
			t.Fatal(err)
		}
	}
	c := w.offices["c.test"]
	if st, _ := c.store.SenderStanding(ctx, c.standingKey("sender@c.test"), w.clk.Now()); st.Accepted != remoteReplySlots {
		t.Fatalf("standing %+v", st)
	}
}

// An acceptance issued in the last
// second of an epoch still counts after the boundary and after a restart,
// up to its expiry and not after; a tag that names another epoch never
// counts.
func TestAcceptanceEpochBoundary(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	o := w.offices["b.test"]
	epochSec := int64(dearpost.AcceptanceEpoch / time.Second)
	now := w.clk.Now().Unix()
	next := (now/epochSec + 1) * epochSec
	w.clk.Advance(time.Duration(next-1-now) * time.Second)
	acc, err := o.issueAcceptance(ctx, "bob@b.test", "alice@b.test", "b.test", w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	accepted := func() bool {
		return o.accepted(ctx, []dearpost.Acceptance{acc}, "bob@b.test", "alice@b.test", w.clk.Now())
	}
	w.clk.Advance(2 * time.Second)
	if !accepted() {
		t.Error("refused after the epoch boundary")
	}
	o.acceptKeys = newAcceptanceKeys() // a restart
	if !accepted() {
		t.Error("refused after a restart")
	}
	w.clk.Advance(time.Duration(int64(acc.Expires)-w.clk.Now().Unix()-1) * time.Second)
	o.store.PruneAbuse(ctx, w.clk.Now())
	o.acceptKeys.cleanup(w.clk.Now())
	if !accepted() {
		t.Error("refused a second before its expiry")
	}
	w.clk.Advance(2 * time.Second)
	o.store.PruneAbuse(ctx, w.clk.Now())
	o.acceptKeys.cleanup(w.clk.Now())
	if accepted() {
		t.Error("accepted after its expiry")
	}
	bad := acc
	bad.Tag = append([]byte(nil), acc.Tag...)
	bad.Tag[3]++
	if o.accepted(ctx, []dearpost.Acceptance{bad}, "bob@b.test", "alice@b.test", w.clk.Now()) {
		t.Error("a tag with another epoch accepted")
	}
}
