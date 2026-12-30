package office

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// front asks the policy server as Postfix does.
type front struct {
	t      *testing.T
	policy smtpd.PolicyHandler
	n      int // messages so far
}

func (o *Office) front(t *testing.T) *front { return &front{t: t, policy: o.PolicyHandler()} }

func (f *front) ask(state, inst, queue, ip, from, rcpt string, size int) string {
	return f.policy(context.Background(), map[string]string{"request": "smtpd_access_policy", "protocol_state": state,
		"instance": inst, "queue_id": queue, "sender": from, "recipient": rcpt, "client_address": ip, "size": strconv.Itoa(size)})
}

// message is one message from ip to rcpts: the first refusal, or DUNNO,
// and the queue id it was given.
func (f *front) message(ip, from string, size int, rcpts ...string) (answer, queue string) {
	f.n++
	inst, queue := fmt.Sprintf("inst.%d", f.n), fmt.Sprintf("Q%d", f.n)
	for _, r := range rcpts {
		if a := f.ask("RCPT", inst, "", ip, from, r, size); a != smtpd.PolicyDunno {
			return a, queue
		}
	}
	return f.ask("END-OF-MESSAGE", inst, queue, ip, from, "", size), queue
}

func (f *front) taken(what, answer string) {
	f.t.Helper()
	if answer != smtpd.PolicyDunno {
		f.t.Fatalf("%s: %q", what, answer)
	}
}

func (f *front) refused(what, answer, reply string) {
	f.t.Helper()
	if !strings.HasPrefix(answer, reply) {
		f.t.Fatalf("%s: %q, want %s", what, answer, reply)
	}
}

func (o *Office) countsLimit(t *testing.T, name string) {
	t.Helper()
	if !slices.ContainsFunc(o.metrics.limitLines(), func(l string) bool { return strings.Contains(l, `{limit="`+name+`"}`) }) {
		t.Fatalf("no refusal counted for %s: %q", name, o.metrics.limitLines())
	}
}

// Role mail over a limit waits at the sender's server, whether the service
// address is here or at another post office. A flood from one network
// leaves the address open to complaints from everybody else, and neither
// closes the person's own old email.
func TestRoleMailLimitsInTheSession(t *testing.T) {
	w := newWorldMod(t, func(_ *world, c *Config) {
		c.ServiceAddress, c.OldMail.Postmaster = "bob@b.test", "bob@b.test"
		if c.Domains[0] == "b.test" {
			c.RoleMailFrom = []string{"a.test"}
		}
	}, "a.test", "b.test")
	w.user("bob@b.test")
	for _, domain := range []string{"a.test", "b.test"} {
		t.Run(domain, func(t *testing.T) {
			o := w.offices[domain]
			f := o.front(t)
			var first string
			for i := range defaultPerRecipientHour / networkPart {
				a, queue := f.message("198.51.100.7", "x@example.org", 2000, "abuse@"+domain)
				f.taken("role mail "+strconv.Itoa(i), a)
				if i == 0 {
					first = queue
				}
			}
			a, _ := f.message("198.51.100.7", "x@example.org", 2000, "abuse@"+domain)
			f.refused("a network over its part, at RCPT", a, "451 4.7.1")
			o.countsLimit(t, "oldmail-network-hour")
			a, _ = f.message("192.0.2.1", "fbl@example.net", 2000, "abuse@"+domain, "postmaster@"+domain)
			f.taken("a complaint during the flood", a)
			// Two more networks use up the hour.
			for i := 0; ; i++ {
				a, _ := f.message(fmt.Sprintf("203.0.113.%d", i/20), "x@example.org", 2000, "postmaster@"+domain)
				if a != smtpd.PolicyDunno {
					f.refused("the hour of role mail", a, "451 4.7.1")
					break
				}
				if i > defaultPerRecipientHour {
					t.Fatal("role mail has no hourly limit")
				}
			}
			o.countsLimit(t, "oldmail-role-hour")
			if domain == "b.test" {
				a, _ := f.message("192.0.2.1", "friend@example.org", 2000, "bob@b.test")
				f.taken("the person's own old email", a)
			}
			// What was admitted is delivered, though the hour is used up:
			// nothing stays in the queue of the front server.
			d := dialMail(t, w.startReceiver(domain, smtpd.LMTP, nil))
			d.cmd("LHLO front."+domain, 250)
			if r := d.send("x@example.org", []string{"abuse@" + domain}, frontReceived(w, first, time.Minute)+complaint, true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
				t.Fatalf("admitted role mail: %v", r)
			}
			w.clk.Advance(time.Hour)
			a, _ = f.message("198.51.100.7", "x@example.org", 2000, "abuse@"+domain)
			f.taken("an hour later", a)
		})
	}
}

// At the end of data the real size and the count decide again: messages
// that passed RCPT together cannot pass the limit together.
func TestRoleMailLimitsAtEndOfData(t *testing.T) {
	w := newWorldMod(t, func(_ *world, c *Config) { c.OldMail.Postmaster = "bob@b.test" }, "b.test")
	w.user("bob@b.test")
	o := w.offices["b.test"]
	f := o.front(t)
	part := defaultPerRecipientHour / networkPart
	for i := range part + 1 {
		f.taken("RCPT", f.ask("RCPT", "i"+strconv.Itoa(i), "", "198.51.100.7", "x@example.org", "abuse@b.test", 2000))
	}
	for i := range part {
		f.taken("end of data", f.ask("END-OF-MESSAGE", "i"+strconv.Itoa(i), "QE"+strconv.Itoa(i), "198.51.100.7", "x@example.org", "abuse@b.test", 2000))
	}
	f.refused("one more", f.ask("END-OF-MESSAGE", "i"+strconv.Itoa(part), "QEX", "198.51.100.7", "x@example.org", "abuse@b.test", 2000), "451 4.7.1")
	a, _ := f.message("192.0.2.1", "x@example.org", defaultOldMailMessage+1, "abuse@b.test")
	f.refused("too big", a, "552 5.3.4")
}

// At the holder, forwarded role mail has an hour apart from the old email
// of the person who holds the service address.
func TestForwardedRoleMailHasItsOwnHour(t *testing.T) {
	w, bob := roleMailWorld(t)
	b := w.offices["b.test"]
	for range defaultPerRecipientHour {
		b.om.recipients.allow(b.oldMailKey(context.Background(), "bob@b.test"), w.clk.Now())
	}
	f := b.front(t)
	a, _ := f.message("192.0.2.1", "friend@example.org", 2000, "bob@b.test")
	f.refused("bob's own hour is used up", a, "451 4.7.1")
	b.countsLimit(t, "oldmail-hour")
	d := dialMail(t, w.startReceiver("a.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	if r := d.send("fbl@example.org", []string{"abuse@a.test"}, complaint, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("a complaint: %v", r)
	}
	if got := forwardedMail(t, bob); len(got) != 1 {
		t.Fatalf("%d messages", len(got))
	}
}

// One network may use a third of the hour of an address; the rest stays
// for everybody else.
func TestOneNetworkAndTheHourOfAnAddress(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	f := o.front(t)
	sent := func(ip string) (n int) {
		for ; n < 100; n++ {
			if a, _ := f.message(ip, "friend@example.org", 2000, "anna@b.test"); a != smtpd.PolicyDunno {
				f.refused("over a limit", a, "451 4.7.1")
				break
			}
		}
		return n
	}
	for i, want := range []int{20, 20, 20, 0} {
		if n := sent(fmt.Sprintf("192.0.2.%d", i+1)); n != want {
			t.Fatalf("network %d: %d messages, want %d", i, n, want)
		}
	}
	// A birthday: thirty friends at one big provider write within the
	// hour. What waits comes as the hour goes on.
	w.clk.Advance(time.Hour)
	if n := sent("192.0.2.1"); n != 20 {
		t.Fatalf("an hour later: %d", n)
	}
	w.clk.Advance(30 * time.Minute)
	if n := sent("192.0.2.1"); n != 10 {
		t.Fatalf("half an hour later: %d", n)
	}
}

// Mail that comes through the front server itself, from its web mail for
// example, is from many people and no one network.
func TestFrontServerIsNoNetwork(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	f := w.offices["b.test"].front(t)
	for i := range defaultPerRecipientHour {
		a, _ := f.message([]string{"127.0.0.1", "::1"}[i%2], "friend@example.org", 2000, "anna@b.test")
		f.taken("message "+strconv.Itoa(i), a)
	}
	a, _ := f.message("127.0.0.1", "friend@example.org", 2000, "anna@b.test")
	f.refused("the hour of the address", a, "451 4.7.1")
}

// The front server of a mixed domain does not ask at the end of data
// about a message with several recipients (docs/old-email.md). Its bytes
// count for the client in the front server's trace field when it comes
// over LMTP, which refuses nothing for them, and the next recipient of
// that network waits.
func TestSeveralRecipientsCountForTheirNetwork(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna, bob := w.user("anna@b.test"), w.user("bob@b.test")
	w.user("carl@b.test")
	o := w.offices["b.test"]
	o.om.cfg.NetworkBytes = 100 << 10
	f := o.front(t)
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	photos := "From: Friend <friend@example.org>\nSubject: photos\n\n" + strings.Repeat("x", 40<<10)
	// A declared size counts for each recipient of the message.
	f.taken("anna", f.ask("RCPT", "m1", "", "192.0.2.1", "friend@example.org", "anna@b.test", 30<<10))
	f.taken("bob", f.ask("RCPT", "m1", "Q1", "192.0.2.1", "friend@example.org", "bob@b.test", 30<<10))
	f.refused("carl", f.ask("RCPT", "m1", "Q1", "192.0.2.1", "friend@example.org", "carl@b.test", 30<<10), "451 4.7.1")
	// A lower Received field is the sender's own word.
	forged := "Received: from x (x [203.0.113.9])\n\tby mx.example.org with ESMTP id F1; " + w.clk.Now().Format(time.RFC1123Z) + "\n"
	for i, r := range d.send("friend@example.org", []string{"anna@b.test", "bob@b.test"}, frontReceived(w, "Q1", time.Minute)+forged+photos, true) {
		if !strings.HasPrefix(r, "250 2.0.0 Delivered") {
			t.Fatalf("recipient %d of a couple: %q", i, r)
		}
	}
	if len(openOldEmail(t, anna)) != 1 || len(openOldEmail(t, bob)) != 1 {
		t.Fatal("not delivered to both")
	}
	f.refused("the network after that", f.ask("RCPT", "m2", "", "192.0.2.1", "friend@example.org", "carl@b.test", 0), "451 4.7.1")
	o.countsLimit(t, "oldmail-network-share")
	f.taken("the forged client", f.ask("RCPT", "m3", "", "203.0.113.9", "friend@example.org", "carl@b.test", 30<<10))
	// Over the share already, and here: delivered, not kept in the queue.
	if r := d.send("friend@example.org", []string{"carl@b.test"}, frontReceived(w, "Q2", time.Minute)+photos, true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
		t.Fatalf("a message that is here: %v", r)
	}
}

// Where the end of data is asked for the whole message, a network over
// its share waits, whoever else the message is for.
func TestNetworkShareAtEndOfData(t *testing.T) {
	for _, second := range []string{"", "bob@b.test", "abuse@b.test", "owner@other.test"} {
		w := newWorldMod(t, func(_ *world, c *Config) { c.OldMail.Postmaster = "bob@b.test" }, "b.test")
		w.user("anna@b.test")
		w.user("bob@b.test")
		o := w.offices["b.test"]
		o.om.cfg.NetworkBytes = 100 << 10
		f := o.front(t)
		end := func(inst, ip string, size int) string {
			f.taken("RCPT", f.ask("RCPT", inst, "", ip, "friend@example.org", "anna@b.test", 0))
			if second != "" {
				f.taken("RCPT", f.ask("RCPT", inst, "Q", ip, "friend@example.org", second, 0))
			}
			return f.ask("END-OF-MESSAGE", inst, "Q"+inst, ip, "friend@example.org", "", size)
		}
		f.refused("with "+second, end("big", "192.0.2.1", 90<<10), "451 4.7.1")
		f.taken("a smaller one, nothing of the first counted", end("small", "192.0.2.1", 30<<10))
		f.taken("another network", end("other", "192.0.2.2", 30<<10))
	}
}

// Many messages of one network that end at the same time cannot together
// pass its share, and its /64 networks count as one.
func TestOneSiteOneShare(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	w.user("bob@b.test")
	o := w.offices["b.test"]
	o.om.cfg.NetworkBytes = 100 << 10
	f := o.front(t)
	a, _ := f.message("2001:db8:7:1::1", "x@example.org", 70<<10, "anna@b.test")
	f.taken("first /64", a)
	a, _ = f.message("2001:db8:7:2::1", "x@example.org", 70<<10, "bob@b.test")
	f.refused("another /64 of the same /48", a, "451 4.7.1")
	a, _ = f.message("2001:db8:8:1::1", "x@example.org", 70<<10, "bob@b.test")
	f.taken("another /48", a)
}

// A sender learns nothing of the person's devices from a full mailbox:
// what they fetched counts until it would have expired.
func TestFullMailboxTellsNoPickup(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	w.user("bob@b.test")
	o := w.offices["b.test"]
	o.om.cfg.AddressBytes = 100 << 10
	f := o.front(t)
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, "From: friend@example.org\n\n"+strings.Repeat("x", 60<<10), true); !strings.HasPrefix(r[0], "250") {
		t.Fatal(r)
	}
	before, _ := f.message("192.0.2.1", "friend@example.org", 20<<10, "anna@b.test")
	f.refused("full", before, "452 4.2.2")
	o.countsLimit(t, "oldmail-address-share")
	if len(openOldEmail(t, anna)) != 1 {
		t.Fatal("nothing fetched")
	}
	if after, _ := f.message("192.0.2.1", "friend@example.org", 20<<10, "anna@b.test"); after != before {
		t.Fatalf("the answer tells of the pickup: %q, was %q", after, before)
	}
	a, _ := f.message("192.0.2.1", "friend@example.org", 2000, "anna@b.test")
	f.taken("a letter that fits", a)
	a, _ = f.message("192.0.2.1", "friend@example.org", 20<<10, "bob@b.test")
	f.taken("somebody else", a)
	w.clk.Advance(defaultOldEmailTTL + time.Hour)
	anna.UploadPrekeys(context.Background(), 1, true)
	a, _ = f.message("192.0.2.1", "friend@example.org", 20<<10, "anna@b.test")
	f.taken("once it has expired", a)
}

// What one network sends to an address leaves most of its room to others,
// as with the hour: room comes back only when messages expire, so a
// mailbox one network could fill would stay full for days.
func TestOneNetworkCannotFillAMailbox(t *testing.T) {
	w := newWorldMod(t, func(_ *world, c *Config) { c.CacheBytes = 4 << 30 }, "b.test")
	w.user("anna@b.test")
	w.user("bob@b.test")
	o := w.offices["b.test"] // old email may take 1 GiB
	f := o.front(t)
	const photos = 20 << 20
	n := 0
	for ; n < 20; n++ {
		if a, _ := f.message("198.51.100.7", "x@example.org", photos, "anna@b.test"); a != smtpd.PolicyDunno {
			f.refused("one network", a, "451 4.7.1")
			break
		}
	}
	// A friend sends 140 MB of photos in one go; the network that went on
	// has a seventh of the share.
	if n != 7 {
		t.Fatalf("%d messages of 20 MiB from one network", n)
	}
	o.countsLimit(t, "oldmail-network-address-share")
	for i := range 5 {
		a, _ := f.message("192.0.2.1", "friend@example.org", photos, "anna@b.test")
		f.taken("photos of a friend elsewhere, message "+strconv.Itoa(i), a)
	}
	a, _ := f.message("198.51.100.7", "x@example.org", photos, "bob@b.test")
	f.taken("the network to somebody else", a)
	// What was refused or aborted gives its bytes back.
	a, queue := f.message("203.0.113.1", "friend@example.org", photos, "bob@b.test")
	f.taken("one more", a)
	src := o.sourceOf(netip.MustParseAddr("203.0.113.1"))
	key := src.site + o.targetOf(context.Background(), "bob@b.test").share
	if n := o.om.siteBytes.sum(key, w.clk.Now()); n != photos+envelopeOverhead {
		t.Fatalf("counted %d", n)
	}
	o.releaseMessage(keyedName(o.sec.memory, "queue", queue))
	if n := o.om.siteBytes.sum(key, w.clk.Now()) + o.om.siteBytes.sum(src.site, w.clk.Now()); n != 0 {
		t.Fatalf("kept %d after the message was refused", n)
	}
}

// A person away for more than a week, whose devices have no valid prekey,
// answers like a full mailbox. It is no limit, so the operator is not
// told of a ceiling.
func TestAbsenceAnswersLikeAFullMailbox(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	f := o.front(t)
	w.clk.Advance(20 * 24 * time.Hour)
	away, _ := f.message("192.0.2.1", "friend@example.org", 2000, "anna@b.test")
	f.refused("away", away, "452 4.2.2")
	if l := o.metrics.limitLines(); len(l) != 0 {
		t.Fatalf("counted as a limit: %q", l)
	}
	o.om.cfg.AddressBytes = 1
	if full, _ := f.message("192.0.2.1", "friend@example.org", 2000, "anna@b.test"); full != away {
		t.Fatalf("away %q, full %q", away, full)
	}
}

// The share of old email with caches of 8 and 15 GiB. Whoever sends or
// receives alone gets up to a third of it; a handful of networks cannot
// hold it all; and there is always room for two messages.
func TestPartsOfTheOldEmailShare(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	o := w.offices["b.test"]
	const step = 1 << 20
	two := int64(2 * (defaultOldMailMessage + envelopeOverhead))
	for _, cache := range []int64{8 << 30, 15 << 30} {
		share := cache / 4
		fill := func(networks int) (free int64) {
			free = share
			held := make([]int64, networks)
			for more := true; more; {
				more = false
				for i := range held {
					if held[i]+step <= o.oldMailPart(0, free) && step <= free {
						held[i] += step
						free -= step
						more = true
					}
				}
			}
			return free
		}
		if one := share - fill(1); one > share/3+step || one < share/3-step {
			t.Errorf("cache %d GiB: one network holds %d MiB of %d", cache>>30, one>>20, share>>20)
		}
		if free := fill(5); free < share/4 {
			t.Errorf("cache %d GiB: five networks leave %d MiB of %d", cache>>30, free>>20, share>>20)
		}
		if free := fill(20); free < two {
			t.Errorf("cache %d GiB: twenty networks leave %d MiB", cache>>30, free>>20)
		}
		// Half full, a friend with 15 photos of 10 MB in 3 days fits.
		if part := o.oldMailPart(0, share/2); part < 15*10<<20 {
			t.Errorf("cache %d GiB, half full: %d MiB", cache>>30, part>>20)
		}
		if part := o.oldMailPart(0, 0); part != two {
			t.Errorf("no room: %d", part)
		}
	}
}

// One sender that guesses waits alone; a big provider's network goes on
// for everybody else, and stops only when its misses are many for what it
// sends to people who exist.
func TestGuessingStopsTheSenderFirst(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	w.user("bob@b.test")
	o := w.offices["b.test"]
	f := o.front(t)
	const provider = "192.0.2.1"
	rcpt := func(ip, from, to string) string { return f.ask("RCPT", "", "", ip, from, to, 100) }
	for i := range missesPerSender {
		f.refused("a guess", rcpt(provider, "x@example.org", fmt.Sprintf("guess%d@b.test", i)), "550 5.1.1")
	}
	for _, to := range []string{"anna@b.test", "guess99@b.test"} {
		f.refused("the sender that guesses", rcpt(provider, "X@example.org", to), "450 4.7.1")
	}
	o.countsLimit(t, "oldmail-harvest")
	f.taken("a friend at the same provider", rcpt(provider, "friend@example.org", "anna@b.test"))
	f.refused("a typo of a friend", rcpt(provider, "friend@example.org", "anma@b.test"), "550 5.1.1")
	// Under many names the network runs out.
	n := missesPerSender + 1
	for ; n < 1000; n++ {
		if a := rcpt(provider, fmt.Sprintf("x%d@example.org", n), fmt.Sprintf("guess%d@b.test", n)); !strings.HasPrefix(a, "550") {
			f.refused("the network", a, "450 4.7.1")
			break
		}
	}
	if n != missesPerNet {
		t.Fatalf("%d unknown recipients from one network", n)
	}
	f.refused("everybody there", rcpt(provider, "friend@example.org", "anna@b.test"), "450 4.7.1")
	f.taken("another network", rcpt("192.0.2.2", "friend@example.org", "anna@b.test"))
	f.taken("a day later", func() string {
		w.clk.Advance(24 * time.Hour)
		return rcpt(provider, "friend@example.org", "anna@b.test")
	}())
	// Addresses that exist, each once a day, allow one more miss for five.
	src := mailSource{network: "provider"}
	from := smtpd.ParseSender("friend@example.org")
	for i := range 100 {
		for range 3 {
			o.countRcpt(src, from, rcptResult{reply: replyRecipientOK, mailTarget: mailTarget{to: fmt.Sprintf("p%d@b.test", i)}}, w.clk.Now())
		}
	}
	if l := o.netMissLimit(src, w.clk.Now()); l != missesPerNet+20 {
		t.Fatalf("limit after 100 addresses that exist: %d", l)
	}
}

// The bytes of a key stop counting when the cache's own charge does.
func TestRollingBytes(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 20, 0, 0, time.UTC)
	r := newRollingBytes(72 * time.Hour)
	if !r.take("a", 60, 100, now) || r.take("a", 60, 100, now) || !r.take("b", 60, 100, now) {
		t.Fatal("take")
	}
	r.add("a", 30, now.Add(time.Hour))
	if n := r.sum("a", now.Add(72*time.Hour)); n != 90 {
		t.Fatalf("within the window: %d", n)
	}
	r.give("a", 40) // the newest first
	if n := r.sum("a", now.Add(time.Hour)); n != 50 {
		t.Fatalf("given back: %d", n)
	}
	if n := r.sum("a", now.Add(72*time.Hour+40*time.Minute)); n != 0 {
		t.Fatalf("after the window: %d", n)
	}
	r.give("nobody", 5)
	r.cleanup(now.Add(74 * time.Hour))
	if len(r.m) != 0 {
		t.Fatalf("%d keys left", len(r.m))
	}
}
