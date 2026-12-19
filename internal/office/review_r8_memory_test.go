package office

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// The name of a header field is part of the message as much as its value:
// it was lower-cased into a string, which stayed in memory after the
// message was delivered. Names the post office does not know now stay in
// bytes that are wiped; a folded From, a short field and the body, for two
// recipients, leave nothing either. The marker "held" is kept alive on
// purpose: it shows the heap dump finds what is there.
func TestOldEmailLeavesNoFieldName(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	w.user("boris@b.test")
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	d.cmd("MAIL FROM:<friend@example.org>", 250)
	d.cmd("RCPT TO:<anna@b.test>", 250)
	d.cmd("RCPT TO:<boris@b.test>", 250)
	d.cmd("DATA", 354)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	mk := newMarkers()
	held := []byte(strings.Repeat("@", 32))
	mk.put(held, "held")
	pad := strings.Repeat("@", 32)
	msg := []byte("From: Friend\r\n " + pad + " <friend@example.org>\r\nTo: anna@b.test\r\nSubject: hello there my friend\r\nX-" + pad + ": 1\r\nX-Short: " + pad + "\r\n\r\nDear Anna,\r\n" + pad + "\r\n" +
		strings.Repeat("and more words\r\n", 200) + ".\r\n")
	mk.put(msg, "folded from")
	mk.put(msg, "field name")
	mk.put(msg, "short field")
	mk.put(msg, "body")
	if _, err := d.c.Write(msg); err != nil {
		t.Fatal(err)
	}
	clear(msg)
	for range 2 {
		if code, text := d.reply(); code != 250 {
			t.Fatalf("delivery: %d %s", code, text)
		}
	}
	d.cmd("RSET", 250)
	found := mk.inHeap(t)
	if len(found) != 1 || found[0] != "held" {
		t.Errorf("after delivery the heap holds %v, want only held", found)
	}
	runtime.KeepAlive(held)
}
