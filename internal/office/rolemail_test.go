package office

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// roleMailWorld starts a.test, whose service address and postmaster is
// bob@b.test at the post office of b.test, which takes old email for it:
// bob is b.test's service address too, and b.test takes role mail from
// a.test.
func roleMailWorld(t *testing.T) (*world, *client.Client) {
	t.Helper()
	w := newWorldMod(t, func(_ *world, c *Config) {
		switch c.Domains[0] {
		case "a.test":
			c.ServiceAddress = "bob@b.test"
			c.OldMail.Postmaster = "bob@b.test"
		case "b.test":
			c.ServiceAddress = "bob@b.test"
			c.RoleMailFrom = []string{"a.test"}
		}
	}, "a.test", "b.test")
	return w, w.user("bob@b.test")
}

// forwardedMail opens the old email in c's inbox with the client, which
// verifies forwarded role mail with the keys of the forwarding post office.
func forwardedMail(t *testing.T, c *client.Client) []dearpost.OldEmail {
	t.Helper()
	ctx := context.Background()
	items, err := c.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []dearpost.OldEmail
	for _, it := range items {
		if it.Envelope == nil || it.Envelope.Kind != dearpost.EnvelopeKindOldEmail {
			continue
		}
		if it.ReportTag != nil || len(it.Acceptances) > 0 {
			t.Error("role mail carries a report tag or acceptances")
		}
		m, err := c.OpenOldEmail(ctx, *it.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
		if err := c.Ack(ctx, it); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

const complaint = "From: Feedback <fbl@example.org>\nContent-Type: multipart/report; report-type=feedback-report\nSubject: Abuse report\n\nspam from a.test"

// TestRoleMailAtAnotherOffice: a.test takes ordinary email for its role
// addresses and delivers it, sealed, to its service address at b.test
// (section 12.10). The service address is claimed and proven like any
// recipient, but only its last-resort prekeys are used; the sender and the
// role address written to arrive inside the seal; nothing is returned or
// delivered twice.
func TestRoleMailAtAnotherOffice(t *testing.T) {
	w, bob := roleMailWorld(t)
	ctx := context.Background()
	b := w.offices["b.test"]
	oneTime, err := b.store.OneTimeCount(ctx, bob.Device.ID)
	if err != nil {
		t.Fatal(err)
	}
	d := dialMail(t, w.startReceiver("a.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	// Two role addresses that lead to one service address: one message.
	if r := d.send("fbl@example.org", []string{"abuse@a.test", "Postmaster"}, complaint, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("role mail: %v", r)
	}
	// Nothing of it waits with a return address at b.test.
	page, err := b.store.PendingPage(ctx, bob.Device.ID, 0, 10, 1<<30)
	if err != nil || len(page) != 1 || page[0].Sender != "" {
		t.Fatalf("stored %+v %v", page, err)
	}
	got := forwardedMail(t, bob)
	if len(got) != 1 {
		t.Fatalf("%d messages", len(got))
	}
	m := got[0]
	if m.WrittenTo != "abuse@a.test" || m.Office != "a.test" || m.To != "bob@b.test" || m.MailFrom != "fbl@example.org" ||
		m.From != "Feedback <fbl@example.org>" || !bytes.Contains(m.Message, []byte("spam from a.test")) {
		t.Fatalf("%+v", m)
	}
	if n, _ := b.store.OneTimeCount(ctx, bob.Device.ID); n != oneTime {
		t.Fatalf("one-time prekeys %d, were %d", n, oneTime)
	}
	// The sender's server tries again after a lost reply: delivered once.
	if r := d.send("fbl@example.org", []string{"abuse@a.test", "Postmaster"}, complaint, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("retry: %v", r)
	}
	// The bare <Postmaster> names postmaster at the first domain, and
	// the client now verifies with the descriptor it keeps.
	if r := d.send("x@example.org", []string{"Postmaster"}, "Subject: hello\n\nfor the postmaster", false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("postmaster: %v", r)
	}
	if got := forwardedMail(t, bob); len(got) != 1 || got[0].WrittenTo != "postmaster@a.test" || got[0].MailFrom != "x@example.org" {
		t.Fatalf("%+v", got)
	}
	// With old email off the service address takes none: the sender's
	// server keeps the message and tries again.
	if _, err := bob.PutSettings(ctx, false, "en", 1); err != nil {
		t.Fatal(err)
	}
	off := "Subject: later\n\nwhile old email is off"
	if r := d.send("y@example.org", []string{"abuse@a.test"}, off, false); !strings.HasPrefix(r[0], "451 4.4.0") {
		t.Fatalf("old email off: %v", r)
	}
	if _, err := bob.PutSettings(ctx, true, "en", 2); err != nil {
		t.Fatal(err)
	}
	if r := d.send("y@example.org", []string{"abuse@a.test"}, off, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("old email on again: %v", r)
	}
	if got := forwardedMail(t, bob); len(got) != 1 || got[0].WrittenTo != "abuse@a.test" {
		t.Fatalf("%+v", got)
	}
}

// TestRoleMailOnlyForTheServiceAddress: the holder takes role mail only
// for its own service address, from a service name of a sending domain
// its operator named and whose descriptor names the same address, and
// never old email from a client. A claim for role mail is refused for
// anyone else before it says whether the address exists.
func TestRoleMailOnlyForTheServiceAddress(t *testing.T) {
	w, bob := roleMailWorld(t)
	ctx := context.Background()
	a, b := w.offices["a.test"], w.offices["b.test"]
	cora := w.user("cora@b.test")
	claim := func(address, from string, oldEmail bool) int {
		t.Helper()
		body := dearpost.MustMarshal(dearpost.ClaimRequest{From: from, OldEmail: oldEmail})
		resp, _, err := a.fed.do(ctx, "b.test", http.MethodPost, "/v0/federation/address/"+address+"/prekeys", "a.test", body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	if s := claim("bob@b.test", "abuse@a.test", true); s != http.StatusOK {
		t.Fatalf("role mail claim: %d", s)
	}
	for _, c := range []struct{ address, from string }{
		{"cora@b.test", "abuse@a.test"},     // not the service address
		{"nobody@b.test", "abuse@a.test"},   // nor an address that does not exist
		{"bob@b.test", "anna@a.test"},       // not a service name
		{"bob@b.test", "postoffice@a.test"}, // nor any other address
	} {
		if s := claim(c.address, c.from, true); s != http.StatusForbidden {
			t.Errorf("%s for %s: %d", c.address, c.from, s)
		}
	}
	lookup := dearpost.MustMarshal(dearpost.ClaimRequest{From: "abuse@a.test", OldEmail: true})
	if resp, _, err := a.fed.do(ctx, "b.test", http.MethodPost, "/v0/federation/address/bob@b.test", "a.test", lookup); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("lookup for role mail: %v %v", resp, err)
	}
	// A role mail envelope for another address is refused on delivery
	// too, whatever prekeys it was sealed to.
	rec, err := b.localRecord(ctx, "cora@b.test")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := b.lastResortBundle(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(to, writtenTo string, key *dearpost.SigningKey, r dearpost.AddressRecord, prekeys []dearpost.Prekey) dearpost.Envelope {
		t.Helper()
		env, err := dearpost.SealOldEmail(dearpost.SealOldEmailOptions{
			Mail:       dearpost.OldEmail{To: to, WrittenTo: writtenTo, Received: 60, MailFrom: "x@example.org", Message: []byte("Subject: x\r\n\r\nx\r\n")},
			EnvelopeID: dearpost.RandomBytes(dearpost.EnvelopeIDSize),
			OfficeKey:  key,
			Recipient:  r,
			Prekeys:    prekeys,
			Now:        w.clk.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	if r := a.postRoleMail(ctx, "abuse@a.test", seal("cora@b.test", "abuse@a.test", a.key, rec, bundle.Prekeys)); r == nil {
		t.Fatal("role mail for another address taken")
	}
	if n := len(openOldEmail(t, cora)); n != 0 {
		t.Fatalf("cora got %d", n)
	}
	// A client cannot hand over old email, for its own post office or
	// another one.
	brec, err := b.localRecord(ctx, "bob@b.test")
	if err != nil {
		t.Fatal(err)
	}
	bb, err := b.lastResortBundle(ctx, brec)
	if err != nil {
		t.Fatal(err)
	}
	forged := seal("bob@b.test", "abuse@a.test", a.key, brec, bb.Prekeys)
	if status, _ := rawSigned(t, cora, http.MethodPost, "/v0/envelopes", dearpost.MustMarshal(forged)); status != http.StatusBadRequest {
		t.Fatalf("old email from a client: %d", status)
	}
	if n := len(openOldEmail(t, bob)); n != 0 {
		t.Fatalf("bob got %d", n)
	}
	// The same from a.test is taken.
	if r := a.postRoleMail(ctx, "abuse@a.test", forged); r != nil {
		t.Fatalf("role mail refused: %v", r)
	}
	if got := forwardedMail(t, bob); len(got) != 1 {
		t.Fatalf("bob got %d", len(got))
	}
}

// TestRoleMailExpires: forwarded role mail lives as long as old email and
// is never returned.
func TestRoleMailExpires(t *testing.T) {
	w, bob := roleMailWorld(t)
	ctx := context.Background()
	b := w.offices["b.test"]
	d := dialMail(t, w.startReceiver("a.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	if r := d.send("fbl@example.org", []string{"abuse@a.test"}, complaint, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("role mail: %v", r)
	}
	w.clk.Advance(b.om.cfg.TTL + time.Minute)
	unpicked, _, err := b.store.ExpireBatch(ctx, w.clk.Now(), 10)
	if err != nil {
		t.Fatal(err)
	}
	st, err := b.store.OutboxStats(ctx, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range unpicked {
		if it.Sender != "" {
			t.Fatalf("expired with a sender: %+v", it)
		}
	}
	if st.Queued != 0 {
		t.Fatalf("%d returns queued", st.Queued)
	}
	if page, _ := b.store.PendingPage(ctx, bob.Device.ID, 0, 10, 1<<30); len(page) != 0 {
		t.Fatalf("still stored: %d", len(page))
	}
}

// TestRoleMailConfig: role mail goes to another post office only as mail
// for the service address, the only address there that takes it, and
// only an office whose own address that is takes role mail from others.
func TestRoleMailConfig(t *testing.T) {
	c := Config{Domains: []string{"a.test"}, APIBase: "https://post.a.test", DataDir: t.TempDir()}
	for _, k := range []struct {
		service, postmaster string
		from                []string
		want                string
	}{
		{"", "olga@a.test", nil, ""},
		{"bob@b.test", "olga@a.test", nil, ""},
		{"bob@b.test", "bob@b.test", nil, ""},
		{"Bob@B.test", "bob@b.test", nil, ""},
		{"", "bob@b.test", nil, "must be the service address"},
		{"olga@a.test", "bob@b.test", nil, "must be the service address"},
		{"olga@a.test", "", []string{"c.test", "D.test"}, ""},
		{"", "", []string{"c.test"}, "needs a service address"},
		{"bob@b.test", "", []string{"c.test"}, "needs a service address"},
		{"olga@a.test", "", []string{"a.test"}, "served by this office"},
		{"olga@a.test", "", []string{"not a domain"}, "invalid domain"},
	} {
		c.ServiceAddress, c.OldMail.Postmaster, c.RoleMailFrom = k.service, k.postmaster, k.from
		if err := c.Validate(); (err == nil) != (k.want == "") || err != nil && !strings.Contains(err.Error(), k.want) {
			t.Errorf("%+v: %v", k, err)
		}
	}
}

const bulkMail = "From: Shop <deals@shop.example>\nList-Unsubscribe: <mailto:u@shop.example>\nPrecedence: bulk\nSubject: SALE\n\nBuy now"

// TestRoleMailIntoAnyAddress: any post office can name any address at
// another post office as its service address. Role mail it forwards
// there is refused unless the holder's operator named it and the address
// is the holder's own service address: otherwise mail that the
// recipient's office would refuse, bulk mail here, would reach a person's
// Old Email past its filters.
func TestRoleMailIntoAnyAddress(t *testing.T) {
	w := newWorldMod(t, func(_ *world, c *Config) {
		switch c.Domains[0] {
		case "evil.test":
			c.ServiceAddress = "cora@b.test"
			c.OldMail.Postmaster = "cora@b.test"
		case "b.test":
			c.ServiceAddress = "bob@b.test"
			c.RoleMailFrom = []string{"a.test"}
		}
	}, "evil.test", "b.test")
	cora := w.user("cora@b.test")
	w.user("bob@b.test")
	direct := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	direct.cmd("EHLO mx.example.org", 250)
	if r := direct.send("deals@shop.example", []string{"cora@b.test"}, bulkMail, false); strings.HasPrefix(r[0], "250") {
		t.Fatalf("b.test took bulk mail directly: %v", r)
	}
	via := dialMail(t, w.startReceiver("evil.test", smtpd.SMTP, nil))
	via.cmd("EHLO mx.example.org", 250)
	if r := via.send("deals@shop.example", []string{"abuse@evil.test"}, bulkMail, false); !strings.HasPrefix(r[0], "451 4.4.0") {
		t.Fatalf("role mail for cora through evil.test: %v", r)
	}
	if n := len(openOldEmail(t, cora)); n != 0 {
		t.Fatalf("cora got %d", n)
	}
}

// TestRoleMailClaimTellsNothing: a claim for role mail from a domain the
// holder's operator did not name, or for any address but the holder's
// service address, is refused before the holder looks at the address:
// it tells nothing about whether the address exists, outside the limits
// of claims (section 13.5).
func TestRoleMailClaimTellsNothing(t *testing.T) {
	w := newWorldMod(t, func(_ *world, c *Config) {
		switch c.Domains[0] {
		case "e1.test", "a.test":
			c.ServiceAddress = "nobody@b.test"
		case "b.test":
			c.ServiceAddress = "bob@b.test"
			c.RoleMailFrom = []string{"a.test"}
		}
	}, "e1.test", "a.test", "b.test")
	w.user("bob@b.test")
	w.user("cora@b.test")
	ctx := context.Background()
	for _, c := range []struct{ from, address string }{
		{"e1.test", "nobody@b.test"}, // names it, but not named by b.test
		{"e1.test", "cora@b.test"},
		{"e1.test", "bob@b.test"},
		{"a.test", "nobody@b.test"}, // named by b.test, but not its service address
		{"a.test", "cora@b.test"},
	} {
		body := dearpost.MustMarshal(dearpost.ClaimRequest{From: "abuse@" + c.from, OldEmail: true})
		resp, data, err := w.offices[c.from].fed.do(ctx, "b.test", http.MethodPost, "/v0/federation/address/"+c.address+"/prekeys", c.from, body)
		if err != nil {
			t.Fatal(err)
		}
		var e dearpost.ErrorResponse
		_ = dearpost.Unmarshal(data, &e)
		if resp.StatusCode != http.StatusForbidden || e.Error != dearpost.ErrCodeForbidden || e.KTProof != nil {
			t.Errorf("%s from %s: %d %+v", c.address, c.from, resp.StatusCode, e)
		}
	}
}
