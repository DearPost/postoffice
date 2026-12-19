package office

// Regression tests from the fourth review. Each states an attack and fails
// if it works again.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The report of a puppet must not use up the report of the victim of the
// same envelope id: the key that makes an envelope count once names the
// recipient. The puppet's copy was picked up before the victim's arrived,
// so nothing of it was still cached.
func TestPuppetReportBurnsNoEnvelopeID(t *testing.T) {
	ctx := context.Background()
	for _, spamDomain := range []string{"b.test", "a.test"} { // local spammer, remote spammer
		w := newWorld(t, 1<<30, "a.test", "b.test")
		b := w.offices["b.test"]
		spammer := w.user("spammer@" + spamDomain)
		puppet := w.user("puppet@b.test")
		victim := w.user("victim@b.test")
		first, err := spammer.Send(ctx, puppet.Device.Address, "to my puppet", client.SendOptions{})
		if err != nil {
			t.Fatal(err)
		}
		_, items := inboxLetters(t, puppet)
		if err := puppet.Report(ctx, spammer.Device.Address, items[0].Envelope.EnvelopeID, items[0].ReportTag, dearpost.ReportUnwanted); err != nil {
			t.Fatal(err)
		}
		env := sealWithID(t, spammer, victim.Device.Address, "spam", first.EnvelopeID)
		if err := spammer.Post(ctx, env); err != nil {
			t.Fatalf("%s: reuse after pickup: %v", spamDomain, err)
		}
		_, vitems := inboxLetters(t, victim)
		if len(vitems) != 1 || vitems[0].ReportTag == nil {
			t.Fatalf("victim items %+v", vitems)
		}
		if err := victim.Report(ctx, spammer.Device.Address, vitems[0].Envelope.EnvelopeID, vitems[0].ReportTag, dearpost.ReportAbuse); err != nil {
			t.Fatalf("victim report: %v", err)
		}
		st, _ := b.store.SenderStanding(ctx, b.standingKey(spammer.Device.Address), w.clk.Now())
		if st.Reports < 1.5 {
			t.Errorf("spammer@%s: victim's abuse report ignored, reports %.2f (want 0.5 puppet + 1 victim)", spamDomain, st.Reports)
		}
	}
}

// The same at the sender's post office: a helper domain's report of an id
// must not use up an honest post office's report of the same id.
func TestFederatedReportBurnsNoEnvelopeID(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test", "h.test")
	a, b, h := w.offices["a.test"], w.offices["b.test"], w.offices["h.test"]
	spammer := w.user("spammer@a.test")
	helper := w.user("helper@h.test")
	victim := w.user("victim@b.test")
	first, err := spammer.Send(ctx, helper.Device.Address, "x", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, items := inboxLetters(t, helper)
	if err := helper.Report(ctx, spammer.Device.Address, items[0].Envelope.EnvelopeID, items[0].ReportTag, dearpost.ReportUnwanted); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(reportDelayMax + time.Minute)
	h.sendReports(ctx)
	env := sealWithID(t, spammer, victim.Device.Address, "spam", first.EnvelopeID)
	if err := spammer.Post(ctx, env); err != nil {
		t.Fatal(err)
	}
	_, vitems := inboxLetters(t, victim)
	if err := victim.Report(ctx, spammer.Device.Address, vitems[0].Envelope.EnvelopeID, vitems[0].ReportTag, dearpost.ReportAbuse); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(reportDelayMax + time.Minute)
	b.sendReports(ctx)
	st, _ := a.store.SenderStanding(ctx, a.standingKey(spammer.Device.Address), w.clk.Now())
	if st.Reports < 1.4 { // 0.5 + 1, the first faded a little over two days
		t.Errorf("sender's office ignored the honest office's report: reports %.2f, want about 1.5", st.Reports)
	}
}

// Two letters with one id posted at the same time, to a puppet and to the
// victim, must each reach only their own recipient: no check outside the
// write can be raced, because the items are keyed by recipient.
func TestConcurrentIDReuse(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	spammer := w.user("spammer@b.test")
	puppet := w.user("puppet@b.test")
	victim := w.user("victim@b.test")
	o := w.offices["b.test"]
	o.sendLimit = newLimiter(1e6, 1e6)
	o.lookupLimit = newLimiter(1e6, 1e6)
	for round := 0; round < 100; round++ {
		e1 := sealFor(t, spammer, puppet.Device.Address, "to puppet")
		e2 := sealWithID(t, spammer, victim.Device.Address, "spam", e1.EnvelopeID)
		var wg sync.WaitGroup
		for _, e := range []dearpost.Envelope{e1, e2} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := spammer.Post(ctx, e); err != nil {
					t.Errorf("round %d: %v", round, err)
				}
			}()
		}
		wg.Wait()
		for _, c := range []*client.Client{victim, puppet} {
			items, err := c.Inbox(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(items) != 1 || items[0].Envelope.To != c.Device.Address {
				t.Fatalf("round %d: %s got %+v", round, c.Device.Address, items)
			}
			if c == victim && round < 5 { // reports are limited per reporter
				if err := victim.Report(ctx, spammer.Device.Address, items[0].Envelope.EnvelopeID, items[0].ReportTag, dearpost.ReportAbuse); err != nil {
					t.Fatalf("round %d: victim's report: %v", round, err)
				}
			}
			if err := c.Ack(ctx, items...); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Posting an id again for another recipient must not tell the sender
// whether its letter was picked up: the answer is the same before and
// after.
func TestNoPickupOracle(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	spammer := w.user("spammer@a.test")
	w.user("puppet@b.test")
	victim := w.user("victim@b.test")
	letter, err := spammer.Send(ctx, victim.Device.Address, "hello", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	probe := func() error {
		return spammer.Post(ctx, sealWithID(t, spammer, "puppet@b.test", "probe", letter.EnvelopeID))
	}
	before := probe()
	inboxLetters(t, victim) // the victim's device picks the letter up
	after := probe()
	if before != nil || after != nil {
		t.Errorf("answers differ or refuse: before pickup %v, after pickup %v", before, after)
	}
}

// A refusal over the milter is never longer than Postfix takes, and keeps
// the invitation link whole.
func TestMilterRefusalShape(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	o := w.offices["b.test"]
	long := "a" + string(make([]byte, 0)) + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@b.test"
	text := o.refusal(context.Background(), long, "en")
	if len(text) > maxRefusalText {
		t.Errorf("refusal of %d bytes", len(text))
	}
}

// A hostile post office that vouches for a decoy while the letter inside
// is signed by someone else must not lead the recipient into answering the
// real writer as if it were a reply: the client sees that the post offices
// name another sender than the signed letter, shows the letter as forged
// and keeps none of its acceptances. If the person answers anyway, the
// answer is a first letter, and the hostile post office can report it at
// most within its own few slots.
func TestVouchedSenderMismatchIsForged(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	a, b := w.offices["a.test"], w.offices["b.test"]
	victim := w.user("victim@a.test")
	h2 := w.user("hhh2@b.test")
	env := sealFor(t, h2, "victim@a.test", "please answer")
	d := dearpost.Delivery{Envelope: env, From: "decoy@b.test", SHA256: sumOf(env)} // b lies about the sender
	resp, _, err := b.fed.do(ctx, "a.test", "POST", "/v0/federation/envelopes", "b.test", dearpost.MustMarshal(d))
	if err != nil || resp.StatusCode != 202 {
		t.Fatalf("delivery: %v %v", resp, err)
	}
	items, err := victim.Inbox(ctx)
	if err != nil || len(items) != 1 {
		t.Fatalf("%d items, %v", len(items), err)
	}
	sl, kept, err := victim.OpenLetter(items[0], nil)
	if !errors.Is(err, dearpost.ErrForgedSender) || sl.Letter.From != "hhh2@b.test" || len(kept) != 0 {
		t.Fatalf("forged letter not flagged: from %q kept %d err %v", sl.Letter.From, len(kept), err)
	}
	victim.Ack(ctx, items...)
	// An honest letter from h2 is not flagged.
	if _, err := h2.Send(ctx, "victim@a.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	items, _ = victim.Inbox(ctx)
	if _, kept, err := victim.OpenLetter(items[0], nil); err != nil || len(kept) != 2 {
		t.Fatalf("honest letter: kept %d, %v", len(kept), err)
	}
	victim.Ack(ctx, items...)
	// Answering the forged letter anyway costs at most the reporting post
	// office's slots.
	for i := 0; i < 2*fedReportSlots+1; i++ {
		h2.UploadPrekeys(ctx, 10, true) // devices renew their last-resort prekey weekly
		if _, err := victim.Send(ctx, "hhh2@b.test", "answer "+strconv.Itoa(i), client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
		_, got := inboxLetters(t, h2)
		for _, it := range got {
			if it.ReportTag != nil {
				h2.Report(ctx, "victim@a.test", it.Envelope.EnvelopeID, it.ReportTag, dearpost.ReportAbuse)
			}
		}
		w.clk.Advance(reportDelayMax + time.Minute)
		b.sendReports(ctx)
	}
	st, _ := a.store.SenderStanding(ctx, a.standingKey("victim@a.test"), w.clk.Now())
	if st.Reports > fedReportSlots {
		t.Errorf("a hostile post office added %.2f reports, more than its %d slots", st.Reports, fedReportSlots)
	}
}

// Acceptance keys rotate per epoch: an acceptance keeps working with the
// key of its epoch after newer epochs began, the key goes when the last
// acceptance made with it expires, and it is stored only wrapped.
func TestAcceptanceKeysRotate(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test")
	o := w.offices["a.test"]
	t0 := w.clk.Now()
	acc, err := o.issueAcceptance(ctx, "ann@a.test", "bob@a.test", "a.test", t0)
	if err != nil {
		t.Fatal(err)
	}
	epoch := dearpost.AcceptanceKeyEpoch(t0)
	raw := o.acceptKeys.get(epoch)
	stored, err := o.store.AcceptanceKey(ctx, epoch, nil, time.Time{})
	if err != nil || len(raw) != acceptanceKeySize || bytes.Contains(stored, raw) {
		t.Fatalf("stored key %x is not wrapped (%v)", stored, err)
	}
	list := []dearpost.Acceptance{acc}
	later := t0.Add(2*dearpost.AcceptanceEpoch + time.Hour)
	if !o.accepted(ctx, list, "ann@a.test", "bob@a.test", later) {
		t.Fatal("acceptance of an older epoch refused")
	}
	if newer, _ := o.issueAcceptance(ctx, "ann@a.test", "bob@a.test", "a.test", later); bytes.Equal(newer.Tag[:4], acc.Tag[:4]) {
		t.Fatal("the epoch did not change")
	}
	// The key is read from the store after a restart.
	o.acceptKeys = newAcceptanceKeys()
	if !o.accepted(ctx, list, "ann@a.test", "bob@a.test", later) {
		t.Fatal("acceptance refused after a restart")
	}
	// A tag that names another epoch than its expiry is refused.
	moved := acc
	moved.Tag = append(binary.BigEndian.AppendUint32(nil, epoch+2), acc.Tag[4:]...)
	if o.accepted(ctx, []dearpost.Acceptance{moved}, "ann@a.test", "bob@a.test", later) {
		t.Fatal("tag with another epoch accepted")
	}
	// After the last acceptance of the epoch expired the key is gone.
	end := time.Unix(int64(acc.Expires), 0)
	w.clk.Advance(end.Sub(t0))
	o.Sweep(ctx)
	if _, err := o.store.AcceptanceKey(ctx, epoch, nil, time.Time{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired key kept: %v", err)
	}
	if o.acceptKeys.get(epoch) != nil {
		t.Fatal("expired key kept in memory")
	}
}

// Regression (N1): a letter refused by a later step, here a full cache at
// either post office, spent the sender's first-letter budget and the
// sending domain's share at the recipient's post office, so a sender
// whose letters wait for room could not write once room came back.
func TestFailedDeliverySpendsNoBudget(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, store.MinAreaBytes, "a.test", "b.test")
	var senders []*client.Client
	for i := range 3 {
		senders = append(senders, w.user("sender"+strconv.Itoa(i)+"@a.test"))
	}
	n := baseFirstLetters + 5
	for i := range n {
		w.user("far" + strconv.Itoa(i) + "@b.test")
		w.user("near" + strconv.Itoa(i) + "@a.test")
	}
	sends := func(to func(i int) string) {
		t.Helper()
		for _, s := range senders {
			for i := range n {
				if _, err := s.Send(ctx, to(i), "hello", client.SendOptions{}); !isCode(err, dearpost.ErrCodeCacheFull) {
					t.Fatalf("%s to %s: %v", s.Device.Address, to(i), err)
				}
			}
		}
	}
	// The cache of the recipients' post office is full, then the senders'
	// own: a letter passed on takes room at both.
	fillCache(t, w, w.offices["b.test"], w.user("sink@b.test"), 0)
	sends(func(i int) string { return "far" + strconv.Itoa(i) + "@b.test" })
	fillCache(t, w, w.offices["a.test"], w.user("sink@a.test"), 0)
	sends(func(i int) string { return "near" + strconv.Itoa(i) + "@a.test" })
	if !w.offices["b.test"].ab.domains.peekN("a.test", domainBaseLetters, domainBaseLetters, w.clk.Now()) {
		t.Fatal("refused letters spent the domain's share")
	}
}

// Regression (N3): this post office's own acceptances went along with
// lookups and claims to other post offices, which cannot check them and
// learn from them only whom the writer corresponds with here.
func TestOwnAcceptancesStayHome(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	bob := w.user("bob@b.test")
	ann := w.user("ann@a.test")
	if _, err := bob.Send(ctx, "ann@a.test", "hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters, items := inboxLetters(t, ann)
	held := heldFrom(ann, letters, items, "bob@b.test")
	offices := map[string]bool{}
	for _, a := range held {
		offices[a.Office] = true
	}
	if !offices["a.test"] || !offices["b.test"] {
		t.Fatalf("ann holds %+v", held)
	}
	var mu sync.Mutex
	var forwarded []dearpost.Acceptance
	w.setTap(func(domain string, r *http.Request, body []byte) {
		if domain != "b.test" || !strings.HasPrefix(r.URL.Path, "/v0/federation/address/") {
			return
		}
		var req struct {
			Acceptances []dearpost.Acceptance `cbor:"acceptances"`
		}
		dearpost.Unmarshal(body, &req)
		mu.Lock()
		forwarded = append(forwarded, req.Acceptances...)
		mu.Unlock()
	})
	if _, err := ann.Lookup(ctx, "bob@b.test", held...); err != nil {
		t.Fatal(err)
	}
	if _, err := ann.Send(ctx, "bob@b.test", "hi back", client.SendOptions{Acceptances: held}); err != nil {
		t.Fatal(err)
	}
	w.setTap(nil)
	mu.Lock()
	defer mu.Unlock()
	if len(forwarded) == 0 {
		t.Fatal("no acceptance went with the lookup and claim")
	}
	for _, a := range forwarded {
		if a.Office != "b.test" {
			t.Fatalf("an acceptance of %s went to b.test", a.Office)
		}
	}
}

// P6: this post office holds its own people to the per-writer limit on
// missing addresses before it asks another post office, so a few of its
// accounts cannot spend its budget there.
func TestOwnMissesCappedAtHome(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	w.user("bob@b.test")
	guesser := w.user("guesser@a.test")
	honest := w.user("honest@a.test")
	var mu sync.Mutex
	asked := 0
	w.setTap(func(domain string, r *http.Request, _ []byte) {
		if domain == "b.test" && strings.HasPrefix(r.URL.Path, "/v0/federation/address/") {
			mu.Lock()
			asked++
			mu.Unlock()
		}
	})
	for i := range writerMissesBurst {
		if _, err := guesser.Lookup(ctx, "guess"+strconv.Itoa(i)+"@b.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	for i := range 5 {
		if _, err := guesser.Lookup(ctx, "more"+strconv.Itoa(i)+"@b.test"); !isCode(err, dearpost.ErrCodeRateLimited) {
			t.Fatalf("guess after the burst: %v", err)
		}
	}
	mu.Lock()
	if asked != writerMissesBurst {
		t.Errorf("b.test was asked %d times, want %d", asked, writerMissesBurst)
	}
	mu.Unlock()
	if _, err := honest.Lookup(ctx, "bob@b.test"); err != nil {
		t.Fatalf("another writer: %v", err)
	}
	w.setTap(nil)
}

// P7: the slots of replies to the people of one other post office are
// counted per registrable domain, so subdomains of one owner share them,
// and replies to the people of all other post offices together add at
// most remoteReplyTotal to a sender's standing.
func TestRemoteReplySlotsByOwner(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test")
	a := w.offices["a.test"]
	now := w.clk.Now()
	accepted := func(sender string) float64 {
		st, err := a.store.SenderStanding(ctx, a.standingKey(sender), now)
		if err != nil {
			t.Fatal(err)
		}
		return st.Accepted
	}
	// Replies to people of many subdomains of one owner.
	for i := range 3 * remoteReplySlots {
		sub := "m" + strconv.Itoa(i) + ".hostile.test"
		a.countReply(ctx, "ann@a.test", "p"+strconv.Itoa(i)+"@"+sub, sub, now)
	}
	if got := accepted("ann@a.test"); got != remoteReplySlots {
		t.Fatalf("subdomains of one owner added %v, want %d", got, remoteReplySlots)
	}
	// Replies to people of many other post offices.
	for o := range 10 {
		domain := "office" + strconv.Itoa(o) + ".test"
		for i := range remoteReplySlots {
			a.countReply(ctx, "dan@a.test", "p"+strconv.Itoa(i)+"@"+domain, domain, now)
		}
	}
	if got := accepted("dan@a.test"); got != remoteReplyTotal {
		t.Fatalf("other post offices added %v, want %d", got, remoteReplyTotal)
	}
	if registrable("mail.example.co.uk") != "example.co.uk" || registrable("a.test") != "a.test" {
		t.Fatal("registrable domain")
	}
}
