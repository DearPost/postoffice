package office

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// A Postfix in front of the office may hand queued messages to a content
// filter such as Amavis and queue them again afterwards: the policy check
// saw another queue id than the one on top of the message over LMTP.

// filteredReceived are the trace fields of a message that went through
// Postfix, Amavis and Postfix again, as they write them.
func filteredReceived(w *world, first, second string) string {
	date := func(ago time.Duration) string {
		return w.clk.Now().Add(-ago).Format("Mon, 02 Jan 2006 15:04:05 -0700 (MST)")
	}
	return fmt.Sprintf("Received: from localhost (localhost [127.0.0.1])\n\tby front.b.test (Postfix) with ESMTP id %s\n\tfor <anna@b.test>; %s\n", second, date(time.Minute)) +
		"X-Virus-Scanned: Debian amavisd-new at front.b.test\n" +
		fmt.Sprintf("Received: from front.b.test ([127.0.0.1])\n\tby localhost (front.b.test [127.0.0.1]) (amavisd-new, port 10024)\n\twith ESMTP id qX1mB_0aZf-T for <anna@b.test>;\n\t%s\n", date(2*time.Minute)) +
		fmt.Sprintf("Received: from mx.example.org (mx.example.org [192.0.2.1])\n\t(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 (256/256 bits))\n\t(No client certificate requested)\n\tby front.b.test (Postfix) with ESMTPS id %s\n\tfor <anna@b.test>; %s\n", first, date(3*time.Minute))
}

func TestAdmittedBeforeAFilter(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	o.om.recipients = newLimiter(1, 1) // one old email an hour
	o.om.cfg.AddressBytes = 100 << 10  // room for one such message
	policy := o.PolicyHandler()
	size := 50 << 10
	for _, state := range []string{"RCPT", "END-OF-MESSAGE"} {
		if a := policy(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": state, "instance": "i1", "queue_id": "4dXfirst1zz",
			"sender": "friend@example.org", "recipient": "anna@b.test", "client_address": "192.0.2.1", "size": strconv.Itoa(size)}); a != "DUNNO" {
			t.Fatalf("%s: %q", state, a)
		}
	}
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	// A sender who copies the id of the admitted message below a field
	// that names another client gets nothing from it.
	forged := frontReceived(w, "4dXother1zz", time.Minute) + filteredReceived(w, "4dXfirst1zz", "4dXsecond1z")
	if r := d.send("friend@example.org", []string{"anna@b.test"}, forged+"From: <friend@example.org>\nSubject: forged\n\nhi\n", true); !strings.HasPrefix(r[0], "451 4.7.1") {
		t.Fatalf("forged trace: %v", r)
	}
	msg := filteredReceived(w, "4dXfirst1zz", "4dXsecond1z") + "From: <friend@example.org>\nSubject: photos\n\n" + strings.Repeat("x", size-1000)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, msg, true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
		t.Fatalf("admitted message after the filter: %v", r)
	}
	if mine, _ := o.om.holds.held("anna@b.test", w.clk.Now()); mine != 0 {
		t.Fatalf("room still held: %d", mine)
	}
}

func TestFrontQueueIDs(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	loop := "Received: from localhost (localhost [127.0.0.1])\r\n\tby front.b.test (Postfix) with ESMTP id %s; Thu, 17 Dec 2026 19:30:08 +0100\r\n"
	for _, c := range []struct {
		name, header string
		want         []string
	}{
		{"none", "Subject: hi\r\n", nil},
		{"no filter", "Received: from mx.example.org (mx.example.org [192.0.2.1])\r\n\tby front.b.test (Postfix) with ESMTPS id AA1; now\r\n" + fmt.Sprintf(loop, "BB2"), []string{"AA1"}},
		{"amavis", strings.ReplaceAll(filteredReceived(w, "AA1", "BB2"), "\n", "\r\n") + fmt.Sprintf(loop, "CC3"), []string{"BB2", "AA1"}},
		{"IPv6 loopback", "Received: from localhost (localhost [IPv6:::1])\r\n\tby front.b.test (Postfix) with ESMTP id AA1; now\r\n" +
			"Received: from mx.example.org (unknown [IPv6:2001:db8::1])\r\n\tby front.b.test (Postfix) with ESMTP id BB2; now\r\n", []string{"AA1", "BB2"}},
		{"greeting like a loopback", "Received: from [127.0.0.1] (mx.example.org [192.0.2.1])\r\n\tby front.b.test (Postfix) with ESMTP id AA1; now\r\n" + fmt.Sprintf(loop, "BB2"), []string{"AA1"}},
		{"bounded", strings.Repeat(fmt.Sprintf(loop, "AA1"), 9), []string{"AA1", "AA1", "AA1", "AA1"}},
	} {
		h, err := smtpd.ParseHeader([]byte(c.header+"\r\n"), 100, 1<<16)
		if err != nil {
			t.Fatal(c.name, err)
		}
		if got := frontQueueIDs(h); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
