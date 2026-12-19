package office

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Old email after a change of address or a deletion (PROTOCOL.md, sections
// 6.8, 6.9 and 12.5): to an address the person shows it goes to the one
// they have now, to any other it is refused as for nobody.
func TestOldEmailAfterAChange(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	o := w.offices["b.test"]
	anna, hidden, gone := w.user("anna@b.test"), w.user("hidden@b.test"), w.user("gone@b.test")
	mustMove(t, anna, "fresh@b.test", client.ChangeOptions{})
	mustMove(t, hidden, "elsewhere@b.test", client.ChangeOptions{Hide: true})
	if _, err := gone.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	o.Sweep(ctx)
	if _, err := anna.UploadPrekeys(ctx, 10, true); err != nil {
		t.Fatal(err)
	}

	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	d.cmd("MAIL FROM:<friend@example.org>", 250)
	absent := d.cmd("RCPT TO:<absent@b.test>", 550)
	for _, a := range []string{"hidden@b.test", "gone@b.test"} {
		if text := d.cmd("RCPT TO:<"+a+">", 550); text != absent {
			t.Errorf("%s: %q, want %q", a, text, absent)
		}
	}
	d.cmd("RSET", 250)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, friendMessage, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("to an address left: %v", r)
	}
	// The same message to both addresses in one transaction arrives once.
	if r := d.send("friend@example.org", []string{"anna@b.test", "fresh@b.test"}, friendMessage+"Again.\n", false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("to both: %v", r)
	}
	mails := openOldEmail(t, anna)
	if len(mails) != 2 || mails[0].To != "fresh@b.test" || !strings.Contains(string(mails[0].Message), "To: anna@b.test") {
		t.Fatalf("%d messages: %+v", len(mails), mails)
	}

	// The same decisions for a front server.
	policy, sm := o.PolicyHandler(), o.SocketmapHandler()
	o.om.cfg.LMTPNextHop = "lmtp:inet:127.0.0.1:2424"
	for _, c := range []struct{ address, policy, recipient, transport string }{
		{"anna@b.test", "DUNNO", "OK", "OK"},
		{"fresh@b.test", "DUNNO", "OK", "OK"},
		{"hidden@b.test", "550 5.1.1", "NOTFOUND", "OK"},
		{"gone@b.test", "550 5.1.1", "NOTFOUND", "OK"},
		{"absent@b.test", "550 5.1.1", "NOTFOUND", "NOTFOUND"},
	} {
		if a := policy(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": "RCPT",
			"sender": "friend@example.org", "recipient": c.address, "client_address": "192.0.2.1"}); !strings.HasPrefix(a, c.policy) {
			t.Errorf("policy for %s: %q", c.address, a)
		}
		if s, _ := sm(ctx, "recipient", c.address); string(s) != c.recipient {
			t.Errorf("recipient map for %s: %s", c.address, s)
		}
		if s, _ := sm(ctx, "transport", c.address); string(s) != c.transport {
			t.Errorf("transport map for %s: %s", c.address, s)
		}
	}
	// The setting of the person counts for mail to an address left too.
	if _, err := anna.PutSettings(ctx, false, "en", 1); err != nil {
		t.Fatal(err)
	}
	d.cmd("MAIL FROM:<friend@example.org>", 250)
	if text := d.cmd("RCPT TO:<anna@b.test>", 550); !strings.HasPrefix(text, "5.7.1") {
		t.Errorf("old email turned off: %q", text)
	}
}

// A front server may have taken a message before its recipient left the
// address, and hand it over afterwards: it arrives, whether or not the
// person shows the change. What came later is dropped without a notice to
// its sender.
func TestQueuedOldEmailCrossesAChange(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	anna, gone := w.user("anna@b.test"), w.user("gone@b.test")
	if _, err := gone.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	w.offices["b.test"].Sweep(ctx)
	if _, err := anna.UploadPrekeys(ctx, 10, true); err != nil {
		t.Fatal(err)
	}
	mustMove(t, anna, "fresh@b.test", client.ChangeOptions{Hide: true})
	w.clk.Advance(3 * time.Hour)

	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "Q1", 5*time.Hour)+friendMessage, true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
		t.Fatalf("taken before the change: %v", r)
	}
	if mails := openOldEmail(t, anna); len(mails) != 1 || mails[0].To != "fresh@b.test" {
		t.Fatalf("%d messages", len(mails))
	}
	for _, to := range []string{"anna@b.test", "gone@b.test"} {
		if r := d.send("friend@example.org", []string{to}, frontReceived(w, "Q2", time.Hour)+friendMessage, true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered") {
			t.Fatalf("%s, taken after it was gone: %v", to, r)
		}
	}
	if mails := openOldEmail(t, anna); len(mails) != 0 {
		t.Fatalf("%d messages", len(mails))
	}
}

// The operator named an address for complaints and for the service
// addresses. Its person may change it like any other.
func TestOperatorsAddressChanges(t *testing.T) {
	w := newWorldCfg(t, func(c *Config) {
		c.ServiceAddress = map[string]string{"a.test": "olga@b.test", "b.test": "olga@b.test"}[c.Domains[0]]
	}, "a.test", "b.test")
	ctx := context.Background()
	o := w.offices["b.test"]
	o.om.cfg.Postmaster = "olga@b.test"
	olga, anna, boris := w.user("olga@b.test"), w.user("anna@a.test"), w.user("boris@b.test")
	mustMove(t, olga, "helga@b.test", client.ChangeOptions{})
	w.clk.Advance(time.Hour) // a descriptor is cached for minutes

	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	if r := d.send("fbl@example.org", []string{"abuse@b.test"}, "Subject: Abuse report\n\nreport", false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("a complaint: %v", r)
	}
	if n := len(openOldEmail(t, olga)); n != 1 {
		t.Fatalf("%d complaints", n)
	}
	// Her own post office names the address she has now; another one that
	// names her former address is followed by its answer.
	for _, x := range []struct {
		c  *client.Client
		to string
	}{{boris, "abuse@b.test"}, {anna, "abuse@b.test"}, {anna, "support@a.test"}} {
		env, err := x.c.Send(ctx, x.to, "Hello", client.SendOptions{})
		if err != nil || env.To != "helga@b.test" {
			t.Fatalf("%s to %s: sealed for %q, %v", x.c.Device.Address, x.to, env.To, err)
		}
		items := inboxItems(t, olga)
		if len(items) != 1 {
			t.Fatalf("%d letters", len(items))
		}
		signed, _, err := olga.OpenLetter(items[0], nil)
		if err != nil || signed.Letter.ServiceAddress() != x.to {
			t.Fatalf("letter to %s: %+v %v", x.to, signed.Letter, err)
		}
		if err := olga.Ack(ctx, items...); err != nil {
			t.Fatal(err)
		}
	}
}
