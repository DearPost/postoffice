package office

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// Regression: RCPT reserved room for the declared size, so one
// network that never sent DATA held an address's share, and the share of
// all old email, against everybody else. Now RCPT only looks, the room is
// reserved at the end of data with the real size, and the holds of one
// network stay within its part of the share.
func TestReservationDoS(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	o := w.offices["b.test"]
	for i := 0; i < 12; i++ {
		w.user("p" + strconv.Itoa(i) + "x@b.test")
	}
	policy := o.PolicyHandler()
	ask := func(state, inst, queue, rcpt, ip string, size int64) string {
		return policy(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": state, "instance": inst, "queue_id": queue,
			"sender": "x@example.org", "recipient": rcpt, "client_address": ip, "size": strconv.FormatInt(size, 10)})
	}
	maxSize := o.om.cfg.MaxMessageBytes
	for i := 0; i < 12; i++ {
		for j := 0; j < 2; j++ {
			ask("RCPT", "attack", "", "p"+strconv.Itoa(i)+"x@b.test", "198.51.100.7", maxSize)
		}
	}
	if _, all := o.om.holds.held("p0x@b.test", w.clk.Now()); all != 0 {
		t.Fatalf("RCPT without DATA holds %d bytes", all)
	}
	if a := ask("RCPT", "friend", "", "p0x@b.test", "192.0.2.1", 20<<10); a != "DUNNO" {
		t.Fatalf("a friend's letter is refused: %q", a)
	}
	// Messages that do arrive hold room per network up to its part of the
	// share, a third of it for one alone, and the friend still gets through.
	netCap := o.oldEmailShare() / (freePart + 1)
	size := int64(10 << 20)
	held := int64(0)
	for i := 0; i < 12; i++ {
		inst := "big" + strconv.Itoa(i)
		addr := "p" + strconv.Itoa(i) + "x@b.test"
		if ask("RCPT", inst, "", addr, "198.51.100.7", size) == "DUNNO" &&
			ask("END-OF-MESSAGE", inst, "QD"+strconv.Itoa(i), addr, "198.51.100.7", size) == "DUNNO" {
			held += size + envelopeOverhead
		}
	}
	if _, all := o.om.holds.held("p0x@b.test", w.clk.Now()); all != held || all > netCap || all == 0 {
		t.Fatalf("one network holds %d, cap %d", all, netCap)
	}
	ask("RCPT", "friend2", "", "p11x@b.test", "192.0.2.1", 20<<10)
	if a := ask("END-OF-MESSAGE", "friend2", "QF", "p11x@b.test", "192.0.2.1", 20<<10); a != "DUNNO" {
		t.Fatalf("a friend's letter at the end of data: %q", a)
	}
	// Holds end after a few minutes if the message never comes.
	w.clk.Advance(holdTTL + time.Second)
	if mine, _ := o.om.holds.held("p0x@b.test", w.clk.Now()); mine != 0 {
		t.Fatalf("expired hold counts: %d", mine)
	}
}

// Regression: over LMTP a message with a bare CR was dropped, and a sender Postfix accepts but RFC 5321 does
// not was refused at MAIL, so Postfix bounced it.
func TestLMTPFrontQuirks(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	msg := "From: Friend <friend@example.org>\nSubject: hi\rthere\n\nline one\rline two\n"
	if r := d.send("friend@example.org", []string{"anna@b.test"}, msg, true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
		t.Fatalf("bare CR from the front: %v", r)
	}
	for _, from := range []string{"friend@mail_host.example.org", "a..b@example.org", "user@example.org.", "odd"} {
		if r := d.send(from, []string{"anna@b.test"}, "From: <friend@example.org>\nSubject: from "+from+"\n\nhello\n", true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
			t.Fatalf("sender %q: %v", from, r)
		}
	}
	got := openOldEmail(t, anna)
	if len(got) != 5 {
		t.Fatalf("%d messages", len(got))
	}
	m := string(got[0].Message)
	if !strings.Contains(m, "Subject: hi there\r\n") || !strings.Contains(m, "line one line two\r\n") || strings.Contains(strings.ReplaceAll(m, "\r\n", ""), "\r") {
		t.Fatalf("bare CR not normalized: %q", m)
	}
	if got[1].MailFrom != "friend@mail_host.example.org" || got[4].MailFrom != "odd" {
		t.Fatalf("senders %q %q", got[1].MailFrom, got[4].MailFrom)
	}
	// The built-in SMTP receiver still refuses a bare CR.
	s := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	s.cmd("EHLO mx.example.org", 250)
	if r := s.send("friend@example.org", []string{"anna@b.test"}, msg, false); !strings.HasPrefix(r[0], "5") {
		t.Fatalf("bare CR over SMTP: %v", r)
	}
	if _, err := s.c.Write([]byte("MAIL FROM:<friend@mail_host.example.org>\r\n")); err != nil {
		t.Fatal(err)
	}
	if code, _ := s.reply(); code != 553 && code != 501 {
		t.Fatalf("bad sender over SMTP: %d", code)
	}
}

// Regression: a recipient the policy server admitted was held to the
// hourly and network limits again at LMTP, so the front server retried a
// message it had accepted for a day and then dropped it. Now only the room
// in the cache can defer it.
func TestAdmittedSkipsLimitsAtLMTP(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	o.om.recipients = newLimiter(1, 1) // one old email an hour
	policy := o.PolicyHandler()
	admit := func(inst, queue string) string {
		for _, state := range []string{"RCPT", "END-OF-MESSAGE"} {
			if a := policy(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": state, "instance": inst, "queue_id": queue,
				"sender": "friend@example.org", "recipient": "anna@b.test", "client_address": "192.0.2.1", "size": "300"}); a != "DUNNO" {
				return a
			}
		}
		return "DUNNO"
	}
	if a := admit("i1", "QS1"); a != "DUNNO" {
		t.Fatalf("admit: %q", a)
	}
	if a := admit("i2", "QS2"); !strings.HasPrefix(a, "451 4.7.1") {
		t.Fatalf("over the hourly limit: %q", a)
	}
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "QS1", time.Minute)+"From: <friend@example.org>\nSubject: one\n\nhi\n", true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
		t.Fatalf("admitted message: %v", r)
	}
	// A message the policy server did not admit is held to the limit.
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "QS9", time.Minute)+"From: <friend@example.org>\nSubject: two\n\nhi\n", true); !strings.HasPrefix(r[0], "451 4.7.1") {
		t.Fatalf("message not admitted: %v", r)
	}
}

// Regression: the hourly count and the network's bytes were spent
// before the steps that can still fail, so a message deferred for room
// used up the hour of the address.
func TestDeferredMessageSpendsNoLimit(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	o.om.recipients = newLimiter(1, 1)
	o.om.cfg.AddressBytes = 1 // no room
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	for i := 0; i < 3; i++ {
		if r := d.send("friend@example.org", []string{"anna@b.test"}, "From: <friend@example.org>\nSubject: hi\n\nhello\n", true); !strings.HasPrefix(r[0], "452 4.2.2") {
			t.Fatalf("no room: %v", r)
		}
	}
	o.om.cfg.AddressBytes = 1 << 20
	if r := d.send("friend@example.org", []string{"anna@b.test"}, "From: <friend@example.org>\nSubject: hi\n\nhello\n", true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
		t.Fatalf("once there is room: %v", r)
	}
}

// Regression: a message the LMTP receiver could not keep in memory
// was deferred forever. A message the front server has held for 3 days
// ends like any other.
func TestUnkeptMessageEnds(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	o := w.offices["b.test"]
	srv, err := smtpd.NewServer(smtpd.Config{Mode: smtpd.LMTP, Hostname: "b.test", Backend: o.OldMailBackend(),
		Memory: smtpd.NewBudget(1), Now: w.clk.Now, Trusted: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if err != nil {
		t.Fatal(err)
	}
	d := dialMail(t, serveOn(t, srv))
	d.cmd("LHLO front.b.test", 250)
	body := "From: Friend <friend@example.org>\nSubject: hi\n\n" + strings.Repeat("x", 100<<10)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "QU", time.Hour)+body, true); !strings.HasPrefix(r[0], "452") {
		t.Fatalf("fresh: %v", r)
	}
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "QU", 73*time.Hour)+body, true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered") {
		t.Fatalf("held 3 days: %v", r)
	}
	if notes := openOldEmail(t, anna); len(notes) != 1 || !notes[0].Undelivered || notes[0].From != "" || notes[0].MailFrom != "" {
		t.Fatalf("notice: %+v", notes)
	}
}

func TestReadFrontTrace(t *testing.T) {
	h, _ := smtpd.ParseHeader([]byte("Received: from mx.example.org (mx.example.org [192.0.2.1] (may be forged))\r\n"+
		"\tby Front.B.test (Postfix) with ESMTPS id 4dQ7fK2Xyz\r\n\tfor <anna@b.test>; Thu, 17 Dec 2026 19:30:08 +0100 (CET)\r\n"+
		"Received: by other id ZZZ; Thu, 10 Dec 2026 19:30:08 +0100\r\n\r\n"), 100, 1<<16)
	tr := readFrontTrace(h)
	if tr.id != "4dQ7fK2Xyz" || tr.by != "front.b.test" || tr.at.Unix() != time.Date(2026, 12, 17, 18, 30, 8, 0, time.UTC).Unix() {
		t.Fatalf("%+v", tr)
	}
	h, _ = smtpd.ParseHeader([]byte("Received: by x (id <not-an-id>) id a;b; now\r\n\r\n"), 100, 1<<16)
	if tr := readFrontTrace(h); tr.id != "" || !tr.at.IsZero() {
		t.Fatalf("%+v", tr)
	}
}

func TestParseAuthResults(t *testing.T) {
	for _, c := range []struct {
		in, id string
		want   map[string]string // method -> result and props
	}{
		{"mx.example.com; spf=pass smtp.mailfrom=a@b.org", "mx.example.com", map[string]string{"spf": "pass smtp.mailfrom=a@b.org"}},
		{"mx.example.com 1; dkim=pass (good) header.d=b.org header.s=s1;\r\n dmarc = pass (p=reject) header.from = b.org",
			"mx.example.com", map[string]string{"dkim": "pass header.d=b.org header.s=s1", "dmarc": "pass header.from=b.org"}},
		{`"MX.example.com"; spf=fail reason="a; b" smtp.mailfrom="x@y.org"`, "mx.example.com", map[string]string{"spf": "fail smtp.mailfrom=x@y.org"}},
		{"mx.example.com; none", "mx.example.com", map[string]string{}},
		{"(comment) mx.example.com (more); spf/1=pass smtp.mailfrom=a@b.org", "mx.example.com", map[string]string{"spf": "pass smtp.mailfrom=a@b.org"}},
	} {
		id, res := parseAuthResults([]byte(c.in))
		got := map[string]string{}
		for _, r := range res {
			v := r.result
			for _, k := range []string{"header.d", "header.from", "header.s", "smtp.mailfrom"} {
				if p, ok := r.props[k]; ok {
					v += " " + k + "=" + p
				}
			}
			got[r.method] = v
		}
		if id != c.id || len(got) != len(c.want) {
			t.Errorf("%q: %q %v", c.in, id, got)
			continue
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%q: %s = %q, want %q", c.in, k, got[k], v)
			}
		}
	}
}

// serveOn serves srv on a loopback port until the test ends.
func serveOn(t *testing.T, srv *smtpd.Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})
	return ln.Addr().String()
}
