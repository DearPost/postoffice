package office

// Regression tests from the fifth review. Each states an attack or a
// failure and fails if it works again.

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// postStatus posts an envelope and returns the HTTP status.
func postStatus(t *testing.T, c *client.Client, env dearpost.Envelope) int {
	t.Helper()
	err := c.Post(context.Background(), env)
	if err == nil {
		return http.StatusAccepted
	}
	var ae *client.APIError
	if asAPIError(err, &ae) {
		return ae.Status
	}
	t.Fatalf("post: %v", err)
	return 0
}

// A letter that fails after the budget step gave back the slot of the
// recipient even when an earlier letter, which was taken, had counted it:
// letters that fail on purpose to people already written to today made
// room for new recipients beyond the daily budget.
func TestRefundOnlyWhatWasTaken(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 16<<20, "b.test")
	s := w.user("sender@b.test")
	clients := map[string]*client.Client{}
	var victims []string
	for i := 0; i < 25; i++ {
		v := "victim" + strconv.Itoa(i) + "@b.test"
		clients[v] = w.user(v)
		victims = append(victims, v)
	}
	delivered := 0
	for _, v := range victims {
		if postStatus(t, s, sealFor(t, s, v, "hi")) != http.StatusAccepted {
			break
		}
		delivered++
	}
	if delivered != 20 {
		t.Fatalf("budget %d", delivered)
	}
	// Fill the sender's share with letters to a recipient counted today.
	fillShare(t, s, victims[0])
	body := strings.Repeat("x", 20<<10)
	// Letters to the others, all counted today, fail for the share.
	for _, v := range victims[1:20] {
		if st := postStatus(t, s, sealFor(t, s, v, body)); st != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", st)
		}
	}
	// Room in the share again, as the expiry of a letter makes: a share
	// stays charged for letters taken (section 13.4).
	freeLargest(t, w.offices["b.test"], clients[victims[0]])
	items, err := clients[victims[0]].Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := clients[victims[0]].Ack(ctx, items...); err != nil {
		t.Fatal(err)
	}
	for _, v := range victims[20:] {
		if st := postStatus(t, s, sealFor(t, s, v, "hi")); st != http.StatusTooManyRequests {
			t.Errorf("first letter to %s beyond the daily budget: %d", v, st)
		}
	}
}

// A target counts while a letter to it is in flight and once one is taken;
// it is given back only when the last letter to it ends and none was taken.
func TestTargetsInFlight(t *testing.T) {
	d := newDistinctTargets(dayWindow)
	now := time.Unix(1_800_000_000, 0)
	if ok, _ := d.begin("k", 1, 2, now); !ok {
		t.Fatal("first letter")
	}
	if ok, _ := d.begin("k", 1, 2, now); !ok {
		t.Fatal("a second letter to a target in the window costs nothing")
	}
	if ok, _ := d.begin("k", 2, 2, now); !ok {
		t.Fatal("second target")
	}
	if ok, _ := d.begin("k", 3, 2, now); ok {
		t.Fatal("over the limit, counting letters in flight")
	}
	d.end("k", 1, true)  // the second letter to 1 is taken
	d.end("k", 1, false) // the first fails: 1 stays counted
	d.end("k", 2, false) // the only letter to 2 fails: 2 is given back
	if ok, _ := d.begin("k", 3, 2, now); !ok {
		t.Fatal("a target given back")
	}
	if ok, _ := d.begin("k", 4, 2, now); ok {
		t.Fatal("a target taken meanwhile was given back")
	}
}

// fillShare sends letters from s to sink until the sender's share of the
// cache is full.
func fillShare(t *testing.T, s *client.Client, sink string) {
	t.Helper()
	// A share is at least one envelope of the largest size (shareFloor):
	// most of it is filled with large letters first.
	for _, n := range []int{8 << 20, 1 << 20, 128 << 10} {
		for i := 0; i < 100; i++ {
			if postStatus(t, s, fakeEnvelope(sink, n)) == http.StatusServiceUnavailable {
				break
			}
		}
	}
	for _, n := range []int{20 << 10, 2 << 10, 200, 1} {
		body := strings.Repeat("x", n)
		for i := 0; i < 1000; i++ {
			env := sealFor(t, s, sink, body)
			if postStatus(t, s, env) == http.StatusServiceUnavailable {
				settleClaim(s, env)
				break
			}
		}
	}
}

// settleClaim settles the prekey claim of a letter refused for a full
// share as its arrival would. An app keeps such a letter and sends it
// again once there is room, which settles the claim (PROTOCOL.md, section
// 13.5); fillShare drops it and seals the next one.
func settleClaim(s *client.Client, env dearpost.Envelope) {
	_, domain := dearpost.SplitAddress(env.To)
	testOffices.Lock()
	o := testOffices.m[domain]
	testOffices.Unlock()
	if o == nil {
		return
	}
	var keys sealedTo
	for _, k := range env.Keys {
		keys.add(k)
	}
	o.letterArrived(s.Device.Address, env.To, keys)
}

// Sending an envelope again was answered 202 when the recipient had not
// blocked the sender (the item was stored already) and 503 when it had
// (the letter was charged again): a sender at the edge of its share
// learned who blocked it. A retry resends the same envelope byte for
// byte; a repeat of an envelope the office already took is answered 202
// and changes nothing, also after the letter was picked up.
func TestRepeatTellsNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 4<<20, "a.test", "b.test")
	for _, home := range []string{"b.test", "a.test"} { // local sender, remote sender
		s := w.user("sender@" + home)
		blocker := w.user("blocker" + home[:1] + "@b.test")
		control := w.user("control" + home[:1] + "@b.test")
		sink := w.user("sink" + home[:1] + "@b.test")
		if err := blocker.Block(ctx, "sender@"+home); err != nil {
			t.Fatal(err)
		}
		x := sealFor(t, s, "blocker"+home[:1]+"@b.test", "hello")
		y := sealFor(t, s, "control"+home[:1]+"@b.test", "hello")
		if a, b := postStatus(t, s, x), postStatus(t, s, y); a != 202 || b != 202 {
			t.Fatalf("%s: first sends %d %d", home, a, b)
		}
		fillShare(t, s, "sink"+home[:1]+"@b.test")
		if a, b := postStatus(t, s, x), postStatus(t, s, y); a != 202 || b != 202 {
			t.Errorf("%s: repeats with a full share: blocker %d, control %d", home, a, b)
		}
		// After the control picks its letter up, the repeat is still
		// answered as before and stored nowhere.
		inboxLetters(t, control)
		if st := postStatus(t, s, y); st != 202 {
			t.Errorf("%s: repeat after pickup: %d", home, st)
		}
		if items, err := control.Inbox(ctx); err != nil || len(items) != 0 {
			t.Errorf("%s: a repeat was delivered again: %d items, %v", home, len(items), err)
		}
		// A different envelope that reuses the recipient and the id is
		// handled like a new one: it is delivered once there is room (a
		// letter picked up stays charged until it expires, so the room
		// comes from a letter that expired).
		freeLargest(t, w.offices["b.test"], sink)
		z := sealWithID(t, s, "control"+home[:1]+"@b.test", "another", y.EnvelopeID)
		if st := postStatus(t, s, z); st != http.StatusAccepted {
			t.Errorf("%s: another envelope with the same id: %d", home, st)
		}
		if items, err := control.Inbox(ctx); err != nil || len(items) != 1 {
			t.Errorf("%s: another envelope with the same id was not delivered: %d items, %v", home, len(items), err)
		}
	}
}

// Deliveries told whether an address exists without spending anything,
// past the limits on lookups of missing addresses: a sender listed the
// addresses of another post office by posting one envelope to many names.
// A delivery takes a miss like a lookup, at the sender's post office and at
// the recipient's.
func TestDeliveriesTellNoMoreThanLookups(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	s := w.user("spammer@a.test")
	w.user("bob@b.test")
	sealed := sealFor(t, s, "bob@b.test", "x")
	count := func(post func(to string) error) int {
		missing := 0
		for i := 0; i < 20; i++ {
			if isCode(post("absent"+strconv.Itoa(i)+"@b.test"), dearpost.ErrCodeNoSuchAddress) {
				missing++
			}
		}
		return missing
	}
	// Through the sender's post office.
	if n := count(func(to string) error {
		env := sealed
		env.To = to
		return s.Post(ctx, env)
	}); n > writerMissesBurst {
		t.Errorf("deliveries through the sender's office told %d missing addresses", n)
	}
	// From a post office that does not hold its people to any limit.
	a := w.offices["a.test"]
	if n := count(func(to string) error {
		env := sealed
		env.To = to
		d := dearpost.Delivery{Envelope: env, From: "other@a.test", SHA256: sumOf(env)}
		resp, data, err := a.fed.do(ctx, "b.test", http.MethodPost, "/v0/federation/envelopes", "a.test", dearpost.MustMarshal(d))
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusNotFound {
			var e dearpost.ErrorResponse
			if dearpost.Unmarshal(data, &e) == nil && e.Error == dearpost.ErrCodeNoSuchAddress {
				return &client.APIError{Status: resp.StatusCode, Code: e.Error}
			}
		}
		return nil
	}); n > writerMissesBurst {
		t.Errorf("deliveries from another office told %d missing addresses", n)
	}
	// Letters to people here count as lookups of distinct addresses.
	local := w.user("local@b.test")
	env := sealFor(t, local, "bob@b.test", "x")
	missing := 0
	for i := 0; i < lookupTargets+5; i++ {
		e := env
		e.To = "absent" + strconv.Itoa(i) + "@b.test"
		if isCode(local.Post(ctx, e), dearpost.ErrCodeNoSuchAddress) {
			missing++
		}
	}
	if missing >= lookupTargets {
		t.Errorf("letters here told %d missing addresses, limit %d distinct addresses a day", missing, lookupTargets)
	}
}

// Misses are taken before the address is looked at, so concurrent
// requests of one writer cannot learn more than the burst.
func TestConcurrentMissesStayInBudget(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	w.user("bob@b.test")
	a := w.offices["a.test"]
	var missing atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := dearpost.MustMarshal(dearpost.LookupRequest{From: "writer@a.test"})
			resp, _, err := a.fed.do(context.Background(), "b.test", http.MethodPost, "/v0/federation/address/nobody"+strconv.Itoa(i)+"@b.test", "a.test", body)
			if err == nil && resp.StatusCode == http.StatusNotFound {
				missing.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if n := missing.Load(); n > writerMissesBurst {
		t.Errorf("one writer learned %d missing addresses at once; burst %d", n, writerMissesBurst)
	}
	// An existing address gives its miss back.
	for i := 0; i < 2*writerMissesBurst; i++ {
		w.clk.Advance(24 * time.Hour)
		body := dearpost.MustMarshal(dearpost.LookupRequest{From: "honest@a.test"})
		resp, _, err := a.fed.do(context.Background(), "b.test", http.MethodPost, "/v0/federation/address/bob@b.test", "a.test", body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("lookup %d of an existing address: %v %v", i, resp, err)
		}
	}
}

// "At most N a day" is a rolling count: a writer here learns at most
// writerMissesPerDay missing addresses abroad in any 24 hours, not a burst
// and then a day of refill.
func TestOwnMissesRolling(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	missing := 0
	for i := 0; i < 48; i++ { // every half hour for a day
		for j := 0; j < 3; j++ {
			if _, err := alice.Lookup(ctx, "absent"+strconv.Itoa(i*3+j)+"@b.test"); isCode(err, dearpost.ErrCodeNoSuchAddress) {
				missing++
			}
		}
		w.clk.Advance(30 * time.Minute)
	}
	if missing > writerMissesPerDay {
		t.Errorf("%d missing addresses in 24 hours, at most %d", missing, writerMissesPerDay)
	}
	// Lookups of existing addresses give their miss back.
	w.clk.Advance(24 * time.Hour)
	for i := 0; i < 2*writerMissesPerDay; i++ {
		if _, err := alice.Lookup(ctx, "bob@b.test"); err != nil {
			t.Fatalf("lookup %d of an existing address: %v", i, err)
		}
	}
}

// A DMARC pass, which DKIM alone can give (a signed message replayed with
// any envelope sender), made the front server bounce to an envelope sender
// that SPF did not authenticate. Only SPF for the envelope sender's
// domain authenticates it.
func TestBounceOnlyForSPF(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	o := w.offices["b.test"]
	o.om.cfg.AuthServID = "mx.b.test"
	o.om.cfg.AddressBytes = 1 // always a temporary failure
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	for i, ar := range []string{
		"mx.b.test; spf=fail smtp.mailfrom=victim@gmail.example; dkim=pass header.d=gmail.example; dmarc=pass header.from=gmail.example",
		"mx.b.test; dkim=pass header.d=gmail.example",
		"mx.b.test; spf=pass smtp.mailfrom=gmail.example.attacker.test",
	} {
		msg := frontReceived(w, "QDKIM"+strconv.Itoa(i), 73*time.Hour) + "Authentication-Results: " + ar + "\n" +
			"From: <attacker@gmail.example>\nSubject: replayed\n\nspam\n"
		if r := d.send("victim@gmail.example", []string{"anna@b.test"}, msg, true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered") {
			t.Errorf("%q: %v", ar, r)
		}
	}
	msg := frontReceived(w, "QSPF", 73*time.Hour) + "Authentication-Results: mx.b.test; spf=pass smtp.mailfrom=victim@gmail.example\n\nhi\n"
	if r := d.send("victim@gmail.example", []string{"anna@b.test"}, msg, true); !strings.HasPrefix(r[0], "554 5.2.2") {
		t.Errorf("SPF pass: %v", r)
	}
	// The notices name the sender's domain only when SPF authenticated
	// it, and never an address or the From field (product decision: one
	// quiet line, from <domain> or from an unknown sender).
	notes := openOldEmail(t, anna)
	if len(notes) != 4 {
		t.Fatalf("%d notices", len(notes))
	}
	named := 0
	for _, n := range notes {
		switch {
		case n.From != "":
			t.Errorf("notice with From %q", n.From)
		case n.MailFrom == "gmail.example":
			named++
		case n.MailFrom != "":
			t.Errorf("notice from %q", n.MailFrom)
		}
	}
	if named != 1 {
		t.Errorf("%d notices name the domain, want the one SPF authenticated", named)
	}
}

// Over LMTP, mail the front server routed here for an address that is not
// a DearPost address (a mailbox of its own, misrouted) was dropped with
// 250. It is deferred, however long the front server has held it, so that
// the mail stays in the front server's queue.
func TestMisroutedMailStays(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	for _, age := range []time.Duration{time.Minute, 80 * time.Hour} {
		r := d.send("friend@example.org", []string{"holder@b.test", "absent@b.test", "x@other.test", "anna@b.test"},
			frontReceived(w, "QM"+age.String(), age)+"Subject: for the owner\n\nhello\n", true)
		for i := 0; i < 3; i++ {
			if !strings.HasPrefix(r[i], "451 4.3.0") {
				t.Errorf("held %s, recipient %d: %q", age, i, r[i])
			}
		}
	}
}

// During a harvest block every address that could be a DearPost address
// waits, but the front server's own mailboxes, under reserved names, are
// not ours to defer.
func TestHarvestBlockSparesFrontMailboxes(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	policy := o.PolicyHandler()
	ask := func(rcpt string) string {
		return policy(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": "RCPT", "instance": "h1",
			"sender": "x@example.org", "recipient": rcpt, "client_address": "198.51.100.9", "size": "100"})
	}
	for i := 0; i < 100; i++ {
		ask("absent" + strconv.Itoa(i) + "@b.test")
	}
	if a := ask("anna@b.test"); !strings.HasPrefix(a, "450 4.7.1") {
		t.Fatalf("harvest block: %q", a)
	}
	if a := ask("absent1000@b.test"); !strings.HasPrefix(a, "450 4.7.1") {
		t.Fatalf("harvest block, unknown: %q", a)
	}
	for _, rcpt := range []string{"admin@b.test", "friend@other.test"} { // admin is reserved: a mailbox of the front server
		if a := ask(rcpt); a != "DUNNO" {
			t.Errorf("%s during a harvest block: %q", rcpt, a)
		}
	}
}

// Guard (passed before the review too): an acceptance issued in the last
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

// An address that was issued once is never misrouted: its mail is
// dropped like other refused mail, not left with the front server.
func TestMisroutedOnlyNeverIssued(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	for _, c := range []struct {
		addr string
		want bool
	}{{"anna@b.test", false}, {"holder@b.test", true}, {"absent@b.test", true}, {"x@other.test", true}, {"a@b.test", true}} {
		p, err := smtpd.ParseAddress(c.addr)
		if err != nil {
			t.Fatal(err)
		}
		if got := o.misrouted(ctx, p, rcptResult{unknown: true}); got != c.want {
			t.Errorf("%s: %v", c.addr, got)
		}
	}
}
