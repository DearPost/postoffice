package office

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// Plaintext of old email in memory (PROTOCOL.md, section 12.5).

// markers are random texts written into a message, kept masked so that the
// test holds no copy of them.
type markers struct {
	mask   []byte
	masked map[string][]byte
}

func newMarkers() *markers {
	m := &markers{mask: make([]byte, 32), masked: map[string][]byte{}}
	rand.Read(m.mask)
	return m
}

// put writes a new marker named name at the place of the first "@@" run
// of 32 bytes in dst.
func (m *markers) put(dst []byte, name string) {
	i := bytes.Index(dst, bytes.Repeat([]byte("@"), 32))
	raw := make([]byte, 16)
	rand.Read(raw)
	hex.Encode(dst[i:], raw)
	clear(raw)
	masked := make([]byte, 32)
	for k := range masked {
		masked[k] = dst[i+k] ^ m.mask[k]
	}
	m.masked[name] = masked
}

// inHeap writes a dump of the heap and returns the markers it holds. With
// the collector off since before the markers were made, the dump lists
// every object made since, whether or not anything still holds it: the
// memory of freed objects keeps their bytes until it is reused.
func (m *markers) inHeap(t *testing.T) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "heap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	debug.WriteHeapDump(f.Fd())
	f.Close()
	dump, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for name, mk := range m.masked {
		plain := make([]byte, len(mk))
		for k := range mk {
			plain[k] = mk[k] ^ m.mask[k]
		}
		if bytes.Contains(dump, plain) {
			found = append(found, name)
		}
	}
	slices.Sort(found)
	return found
}

// An old email taken over LMTP and sealed leaves no copy of its header or
// body in the post office's memory: the check for mass mail copied every
// header value into a lower-case string, and the From text was kept in a
// string, neither of which can be wiped. What this cannot show: memory
// outside the Go heap, such as the kernel's socket buffers, and memory that
// the collector freed and reused before the dump.
func TestOldEmailLeavesNoPlaintext(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	d.cmd("MAIL FROM:<friend@example.org>", 250)
	d.cmd("RCPT TO:<anna@b.test>", 250)
	d.cmd("DATA", 354)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	mk := newMarkers()
	held := []byte(strings.Repeat("@", 32))
	mk.put(held, "held") // shows that the dump finds what is held
	pad := strings.Repeat("@", 32)
	// Values longer than 32 bytes: shorter copies may be made on the stack,
	// which the dump does not show once the call returned.
	msg := []byte("From: Friend " + pad + " <friend@example.org>\r\nTo: anna@b.test\r\nSubject: " + pad +
		" and the photos of the summer\r\nX-Note: " + pad + " written by hand\r\n\r\nDear Anna,\r\n" + pad + "\r\n" +
		strings.Repeat("and more words\r\n", 200) + ".\r\n")
	mk.put(msg, "from")
	mk.put(msg, "subject")
	mk.put(msg, "other field")
	mk.put(msg, "body")
	if _, err := d.c.Write(msg); err != nil {
		t.Fatal(err)
	}
	clear(msg)
	if code, text := d.reply(); code != 250 {
		t.Fatalf("delivery: %d %s", code, text)
	}
	d.cmd("RSET", 250) // the session's buffers are wiped between transactions
	if found := mk.inHeap(t); !slices.Equal(found, []string{"held"}) {
		t.Fatalf("after delivery, the heap holds the markers %v, want only the one held", found)
	}
	runtime.KeepAlive(held)
}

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
