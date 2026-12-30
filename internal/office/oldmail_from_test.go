package office

import (
	"strconv"
	"strings"
	"testing"

	"github.com/DearPost/postoffice/internal/smtpd"
)

func TestOneFromAddress(t *testing.T) {
	for _, c := range []struct{ in, domain string }{
		{" Friend <friend@example.org>", "example.org"},
		{" friend@example.org", "example.org"},
		{" friend@Example.org.", "Example.org"},
		{" friend@example.org (at work, <a@b.test>)", "example.org"},
		{` "Smith, John" <john@example.org>`, "example.org"},
		{` "a@b.test, \"x\" <c@d.test>" <john@example.org>`, "example.org"},
		{" Smith, John <john@example.org>", "example.org"},      // an unquoted comma
		{" john@example.org <john@example.org>", "example.org"}, // the address as the name
		{" =?utf-8?B?0JDQvdC90LA=?=\r\n <anna@example.org>", "example.org"},
		{` "odd name <john@example.org>`, "example.org"}, // a quote that never ends
		{" a@example.org, b@example.org", ""},
		{" A <a@example.org>, B <b@example.org>", ""},
		{" A <a@example.org> <b@example.org>", ""},
		{" undisclosed-recipients:;", ""},
		{" Friend", ""},
		{" <>", ""},
		{" friend@", ""},
		{" Friend <friend@example.org", ""},
		{"", ""},
	} {
		d, ok := oneFromDomain([]byte(c.in))
		if !ok {
			d = nil
		}
		if string(d) != c.domain {
			t.Errorf("%q: %q, want %q", c.in, d, c.domain)
		}
	}
}

// What the recipient sees as the sender is one address, and not one on a
// domain of ours that sends no ordinary email. Role addresses take
// everything.
func TestFromFieldIsOneForeignAddress(t *testing.T) {
	w := newWorldMod(t, func(_ *world, c *Config) { c.OldMail.Postmaster = "bob@b.test" }, "b.test")
	w.user("anna@b.test")
	w.user("bob@b.test")
	o := w.offices["b.test"]
	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	for i, c := range []struct{ from, reply string }{
		{"From: Friend <friend@example.org>\n", "250"},
		{"From: friend@example.org\nSender: list@example.net\n", "250"}, // forwarded or resent
		{"", "550 5.6.0"},
		{"From: a@example.org\nFrom: b@example.org\n", "550 5.6.0"},
		{"From: a@example.org, b@example.org\n", "550 5.6.0"},
		{"From: DearPost <support@B.test>\n", "550 5.7.1"},
	} {
		msg := c.from + "Subject: " + strconv.Itoa(i) + "\n\nhello\n"
		if r := d.send("friend@example.org", []string{"anna@b.test"}, msg, false); !strings.HasPrefix(r[0], c.reply) {
			t.Errorf("%q: %v, want %s", c.from, r, c.reply)
		}
		if r := d.send("friend@example.org", []string{"abuse@b.test"}, msg, false); !strings.HasPrefix(r[0], "250") {
			t.Errorf("%q to a role address: %v", c.from, r)
		}
	}
	// The operator's own mail from such a domain.
	o.om.cfg.OwnSenders = []string{"b.test"}
	if r := d.send("friend@example.org", []string{"anna@b.test"}, "From: owner@b.test\n\nhello\n", false); !strings.HasPrefix(r[0], "250") {
		t.Errorf("a domain that sends ordinary email: %v", r)
	}
}
