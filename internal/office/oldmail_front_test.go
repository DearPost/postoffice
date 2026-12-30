package office

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
)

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
	msg := frontReceived(w, "QSPF", 73*time.Hour) + "Authentication-Results: mx.b.test; spf=pass smtp.mailfrom=victim@gmail.example\nFrom: <victim@gmail.example>\n\nhi\n"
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
			frontReceived(w, "QM"+age.String(), age)+"From: <friend@example.org>\nSubject: for the owner\n\nhello\n", true)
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
