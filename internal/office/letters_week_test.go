package office

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// chargedTo returns what the cache charges to a sender now, and to its
// domain if the sender belongs to another post office.
func chargedTo(t *testing.T, o *testOffice, sender string) (bySender, byDomain int64) {
	t.Helper()
	_, d := dearpost.SplitAddress(sender)
	q := o.quota(d)
	bySender, byDomain, err := o.store.Charged(context.Background(), sender, q.SenderDomain, q.Remote)
	if err != nil {
		t.Fatal(err)
	}
	return bySender, byDomain
}

// discardedLetter is an envelope of 64 bytes from sender, charged until
// expires and dropped at once, as a letter to someone who blocked its
// sender.
func discardedLetter(sender string, size int, expires int64) store.Item {
	return store.Item{Kind: dearpost.ItemEnvelope, ID: dearpost.RandomBytes(dearpost.EnvelopeIDSize), Address: "nobody@b.test",
		Sender: sender, Data: dearpost.RandomBytes(size), Expires: expires, Discard: true}
}

// noDevice is the device a discarded letter is for: none that exists.
var noDevice = [][]byte{make([]byte, dearpost.DeviceIDSize)}

// returnsOf counts the returns of the envelopes ids in c's inbox and
// takes everything there.
func returnsOf(t *testing.T, c *client.Client, ids ...[]byte) int {
	t.Helper()
	ctx := context.Background()
	items, err := c.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, it := range items {
		for _, id := range ids {
			if it.Kind == dearpost.ItemReturn && string(it.Return.EnvelopeID) == string(id) {
				n++
			}
		}
	}
	if len(items) > 0 {
		c.Ack(ctx, items...)
	}
	return n
}

// postAnswer posts an envelope and returns the HTTP status, or -1.
func postAnswer(c *client.Client, env dearpost.Envelope) int {
	err := c.Post(context.Background(), env)
	if err == nil {
		return http.StatusAccepted
	}
	var ae *client.APIError
	if asAPIError(err, &ae) {
		return ae.Status
	}
	return -1
}

// waitTaken waits until no item waits for c's device.
func waitTaken(t *testing.T, c *client.Client) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		items, err := c.Inbox(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(items) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d items still wait for %s", len(items), c.Device.Address)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The share a letter takes is held until the letter expires, whatever
// becomes of it (section 13.4): taken by every device of its recipient,
// handed at once to a connected device, discarded because its recipient
// blocked its sender, or left unread. Day by day over ten days, with a
// letter on each of the first three, the share of the sender and of its
// domain moves alike in all four cases, for a sender here and one of
// another post office, and ends when the last letter expires. Only the
// letters left unread for their whole week are returned.
func TestShareHeldForTheWeekWhateverBecomesOfALetter(t *testing.T) {
	ctx := context.Background()
	modes := []string{"blocked", "taken", "connected", "unread"}
	for _, home := range []string{"b.test", "a.test"} {
		traces := map[string][]string{}
		returns := map[string]int{}
		for _, mode := range modes {
			w := newWorld(t, 64<<20, "a.test", "b.test")
			o := w.offices["b.test"]
			o.sendLimit = newLimiter(1e6, 1e6)
			w.offices["a.test"].sendLimit = newLimiter(1e6, 1e6)
			s := w.user("sender@" + home)
			r := w.user("rcpt@b.test")
			switch mode {
			case "blocked":
				if err := r.Block(ctx, "sender@"+home); err != nil {
					t.Fatal(err)
				}
			case "connected":
				st := ackStream(t, r)
				defer st.Close()
				for !o.hub.connected("rcpt@b.test") {
					time.Sleep(5 * time.Millisecond)
				}
			}
			var ids [][]byte
			var trace []string
			for day := 0; day < 10; day++ {
				if day < 3 {
					// The devices renew their last-resort prekeys weekly.
					if _, err := r.UploadPrekeys(ctx, 10, true); err != nil {
						t.Fatal(err)
					}
					env := sealFor(t, s, "rcpt@b.test", strings.Repeat("d", 100+day*997))
					if st := postStatus(t, s, env); st != http.StatusAccepted {
						t.Fatalf("%s, %s, day %d: %d", home, mode, day, st)
					}
					ids = append(ids, env.EnvelopeID)
					switch mode {
					case "taken":
						openAll(t, r)
					case "connected":
						waitTaken(t, r)
					}
				}
				w.clk.Advance(24 * time.Hour)
				o.Sweep(ctx)
				bySender, byDomain := chargedTo(t, o, "sender@"+home)
				trace = append(trace, fmt.Sprintf("%d/%d", bySender, byDomain))
			}
			traces[mode] = trace
			if home == "b.test" {
				returns[mode] = returnsOf(t, s, ids...)
			}
			t.Logf("sender at %s, %s: charged after each day %v", home, mode, trace)
		}
		for _, mode := range modes[1:] {
			if strings.Join(traces[mode], " ") != strings.Join(traces["blocked"], " ") {
				t.Errorf("sender at %s: the share moves apart: %s %v, blocked %v", home, mode, traces[mode], traces["blocked"])
			}
		}
		tr := traces["blocked"]
		if tr[5] == "0/0" || tr[6] == "0/0" || tr[9] != "0/0" {
			t.Errorf("sender at %s: charged %v; want a charge through the week of each letter, and none after", home, tr)
		}
		if home == "b.test" {
			if returns["unread"] != 3 || returns["blocked"]+returns["taken"]+returns["connected"] != 0 {
				t.Errorf("returns: %v; want 3 for the unread letters only", returns)
			}
		}
	}
}

// A connected device that does not acknowledge a letter does not hold its
// answer: the letter is stored and answered at once, as for a recipient
// away, so the time of the answer does not tell that a device is online.
func TestConnectedDeviceHoldsNoAnswer(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	o := w.offices["b.test"]
	s := w.user("sender@b.test")
	r := w.user("rcpt@b.test")
	sc := &streamConn{address: "rcpt@b.test", deviceID: r.Device.ID, wake: make(chan struct{}, 1)}
	o.hub.add(sc)
	defer o.hub.remove(sc)
	start := time.Now()
	if st := postStatus(t, s, sealFor(t, s, "rcpt@b.test", "are you there?")); st != http.StatusAccepted {
		t.Fatalf("answer %d", st)
	}
	if took := time.Since(start); took >= time.Second {
		t.Errorf("a connected device that does not acknowledge held the answer for %s", took)
	}
	select {
	case <-sc.wake:
	default:
		t.Error("the connected device was not woken")
	}
	if items, err := r.Inbox(context.Background()); err != nil || len(items) != 1 {
		t.Errorf("the letter waits %d times in the cache, %v", len(items), err)
	}
}

// The same for old email: a mail server learns from the time of its answer
// nothing about the recipient's devices.
func TestConnectedDeviceHoldsNoOldEmailAnswer(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	o := w.offices["b.test"]
	anna := w.user("anna@b.test")
	sc := &streamConn{address: "anna@b.test", deviceID: anna.Device.ID, wake: make(chan struct{}, 1)}
	o.hub.add(sc)
	defer o.hub.remove(sc)
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	start := time.Now()
	if r := d.send("friend@example.org", []string{"anna@b.test"}, friendMessage, true); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("delivery: %v", r)
	}
	if took := time.Since(start); took >= time.Second {
		t.Errorf("a connected device that does not acknowledge held the answer for %s", took)
	}
	if items, err := anna.Inbox(context.Background()); err != nil || len(items) != 1 {
		t.Errorf("the old email waits %d times in the cache, %v", len(items), err)
	}
}

// A recipient with no active device (its phone revoked, a new device in
// its 24-hour hold) and a sender at its full share: a blocked sender gets
// the answer any sender gets.
func TestNoActiveDeviceAtFullShareTellsNoBlock(t *testing.T) {
	ctx := context.Background()
	for _, full := range []bool{true, false} {
		run := func(block bool) int {
			w := newWorld(t, 4<<20, "b.test")
			s := w.user("sender@b.test")
			bob := w.user("bob@b.test")
			w.user("sink@b.test")
			if block {
				if err := bob.Block(ctx, "sender@b.test"); err != nil {
					t.Fatal(err)
				}
			}
			env := sealFor(t, s, "bob@b.test", "sealed while the phone was active")
			if full {
				fillShare(t, s, "sink@b.test")
			}
			tablet, err := dearpost.NewDevice("bob@b.test", bob.Device.Identity, w.clk.Now().Add(24*time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			rec, err := dearpost.NewRecord(bob.Device.Identity, "bob@b.test", 2, []dearpost.DeviceCertificate{bob.Device.Cert, tablet.Cert}, [][]byte{bob.Device.ID})
			if err != nil {
				t.Fatal(err)
			}
			if err := bob.UpdateRecord(ctx, rec); err != nil {
				t.Fatalf("record: %v", err)
			}
			return postAnswer(s, env)
		}
		b, c := run(true), run(false)
		if b != c {
			t.Errorf("no active device, full share %v: blocker %d, control %d", full, b, c)
		}
	}
}

// A blocked sender whose letter is discarded, and one whose letter is
// taken on the first day, see the same: the room of the letter does not
// come back during its week, and no return comes. Only a letter left
// unread is returned.
func TestBlockLooksLikeAPickup(t *testing.T) {
	ctx := context.Background()
	type seen struct {
		roomBack bool
		returns  int
		held     int64
	}
	run := func(mode string) seen {
		w := newWorld(t, 4<<20, "b.test")
		o := w.offices["b.test"]
		o.sendLimit = newLimiter(1e6, 1e6)
		s := w.user("sender@b.test")
		r := w.user("rcpt@b.test")
		w.user("sink@b.test")
		if mode == "blocked" {
			if err := r.Block(ctx, "sender@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		letter := sealFor(t, s, "rcpt@b.test", strings.Repeat("L", 20<<10))
		if st := postStatus(t, s, letter); st != http.StatusAccepted {
			t.Fatalf("%s: letter %d", mode, st)
		}
		fillShare(t, s, "sink@b.test")
		w.clk.Advance(24 * time.Hour)
		if mode == "taken" {
			openAll(t, r)
		}
		w.clk.Advance(24 * time.Hour)
		o.Sweep(ctx)
		var out seen
		out.held, _ = chargedTo(t, o, "sender@b.test")
		out.roomBack = postStatus(t, s, sealFor(t, s, "sink@b.test", strings.Repeat("p", 10<<10))) == http.StatusAccepted
		w.clk.Advance(dearpost.EnvelopeTTL)
		o.Sweep(ctx)
		out.returns = returnsOf(t, s, letter.EnvelopeID)
		return out
	}
	res := map[string]seen{}
	for _, m := range []string{"blocked", "taken", "unread"} {
		res[m] = run(m)
		t.Logf("%-7s: room back on day 2 %v (charged %d), returns after the week %d", m, res[m].roomBack, res[m].held, res[m].returns)
	}
	if res["blocked"] != res["taken"] {
		t.Errorf("a block is told from a pickup: blocked %+v, taken %+v", res["blocked"], res["taken"])
	}
	if u := res["unread"]; u.roomBack != res["blocked"].roomBack || u.held != res["blocked"].held || u.returns != 1 {
		t.Errorf("unread %+v: want the same room as the others and one return", u)
	}
}

// A flood of discarded letters from others, sweeps, acknowledgements and
// device changes elsewhere end no charge before its expiry: a blocked
// sender at its full share gets the answer of a sender who is not blocked.
func TestFloodKeepsTheShare(t *testing.T) {
	ctx := context.Background()
	run := func(block bool) (int, int64) {
		w := newWorld(t, 4<<20, "b.test")
		o := w.offices["b.test"]
		s := w.user("sender@b.test")
		r := w.user("rcpt@b.test")
		other := w.user("other@b.test")
		if block {
			if err := r.Block(ctx, "sender@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		fillShare(t, s, "rcpt@b.test")
		for i := 0; i < 20000; i++ {
			domain := fmt.Sprintf("s%d.evil.test", i/50)
			from := fmt.Sprintf("x%d@%s", i, domain)
			q := o.quota(domain)
			q.SenderShare, q.DomainShare = 0, 0
			err := o.store.PutItem(ctx, discardedLetter(from, 64, w.clk.Now().Add(time.Duration(i%3600)*time.Second).Unix()), noDevice, q)
			if err != nil {
				break
			}
		}
		w.clk.Advance(2 * time.Hour)
		o.Sweep(ctx)
		postAnswer(s, sealFor(t, s, "other@b.test", "x"))
		openAll(t, other)
		held, _ := chargedTo(t, o, "sender@b.test")
		return postAnswer(s, sealFor(t, s, "rcpt@b.test", "after the flood")), held
	}
	bs, bh := run(true)
	cs, ch := run(false)
	if bs != cs || bh != ch {
		t.Errorf("after a flood of discards: blocker %d (%d charged), control %d (%d charged)", bs, bh, cs, ch)
	}
}

// Each letter's charge ends at its own expiry, at the full hour after it
// when the cache credits the space (PROTOCOL.md, section 13.4), with
// discarded letters of others expiring all through the week, and what a
// sender is charged is, every hour for eight days, exactly what its
// letters of the last week weigh,
// whether its recipient blocked it, took the letters or left them unread.
// The whole cache moves alike for a block and a pickup; letters left
// unread differ only by the returns they bring their sender.
func TestEachChargeEndsAtItsExpiry(t *testing.T) {
	ctx := context.Background()
	type point struct{ used, mine int64 }
	run := func(mode string) []point {
		w := newWorld(t, 64<<20, "b.test")
		o := w.offices["b.test"]
		o.sendLimit = newLimiter(1e6, 1e6)
		s := w.user("sender@b.test")
		r := w.user("rcpt@b.test")
		if mode == "blocked" {
			if err := r.Block(ctx, "sender@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		type sent struct {
			at   time.Time
			size int64
		}
		var log []sent
		var trace []point
		for h := 0; h < 8*24; h++ {
			if h%8 == 0 {
				if _, err := r.UploadPrekeys(ctx, 10, true); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := chargedTo(t, o, "sender@b.test")
			if st := postStatus(t, s, sealFor(t, s, "rcpt@b.test", strings.Repeat("z", h%7*100))); st != http.StatusAccepted {
				t.Fatalf("hour %d: %d", h, st)
			}
			after, _ := chargedTo(t, o, "sender@b.test")
			log = append(log, sent{w.clk.Now(), after - before})
			if mode == "taken" {
				openAll(t, r)
			}
			if h%24 == 0 {
				for i := 0; i < 300; i++ { // others' discarded letters, expiring all through the week
					from := fmt.Sprintf("o%d-%d@c.test", h, i)
					q := o.quota("c.test")
					q.SenderShare, q.DomainShare = 0, 0
					o.store.PutItem(ctx, discardedLetter(from, 10, w.clk.Now().Add(time.Duration(i)*time.Minute).Add(dearpost.EnvelopeTTL).Unix()), noDevice, q)
				}
			}
			w.clk.Advance(time.Hour)
			o.Sweep(ctx)
			want := int64(0)
			for _, l := range log {
				if chargeEnds(l.at.Add(dearpost.EnvelopeTTL)).After(w.clk.Now()) {
					want += l.size
				}
			}
			mine, _ := chargedTo(t, o, "sender@b.test")
			if mine != want {
				t.Fatalf("%s, hour %d: %d charged, the letters of the last week weigh %d", mode, h+1, mine, want)
			}
			used, _ := o.store.CacheUsed(ctx)
			trace = append(trace, point{used, mine})
		}
		return trace
	}
	b := run("blocked")
	for _, mode := range []string{"taken", "unread"} {
		c := run(mode)
		diff := 0
		for i := range b {
			if mode == "unread" {
				c[i].used = b[i].used
			}
			if b[i] != c[i] {
				if diff < 3 {
					t.Logf("hour %d: blocked %+v, %s %+v", i+1, b[i], mode, c[i])
				}
				diff++
			}
		}
		if diff > 0 {
			t.Errorf("%d of %d hourly points differ between blocked and %s", diff, len(b), mode)
		}
	}
}

// chargeEnds is when the charge of a letter that expires at expires ends:
// the full hour after it.
func chargeEnds(expires time.Time) time.Time {
	end := expires.Truncate(time.Hour)
	if end.Before(expires) {
		end = end.Add(time.Hour)
	}
	return end
}
