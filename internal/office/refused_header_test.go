package office

import (
	"runtime/debug"
	"strings"
	"testing"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// A message whose header section is too large is refused at the end of
// data, and the fields read before the refusal are wiped, names and
// values alike.
func TestRefusedHeaderLeavesNothing(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	d.cmd("MAIL FROM:<friend@example.org>", 250)
	d.cmd("RCPT TO:<anna@b.test>", 250)
	d.cmd("DATA", 354)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	mk := newMarkers()
	pad := strings.Repeat("@", 32)
	var sb strings.Builder
	sb.WriteString("X-" + pad + ": " + pad + "\r\nSubject: " + pad + "\r\n")
	for i := 0; i < 1000; i++ {
		sb.WriteString("X-N: v\r\n")
	}
	sb.WriteString("\r\nbody\r\n.\r\n")
	msg := []byte(sb.String())
	mk.put(msg, "unknown field name")
	mk.put(msg, "its value")
	mk.put(msg, "subject value")
	if _, err := d.c.Write(msg); err != nil {
		t.Fatal(err)
	}
	clear(msg)
	if code, text := d.reply(); !strings.Contains(text, "header too large") {
		t.Fatalf("a header of 1002 fields: %d %s", code, text)
	}
	d.cmd("RSET", 250)
	if found := mk.inHeap(t); len(found) > 0 {
		t.Errorf("a refused message leaves %v in memory", found)
	}
}
