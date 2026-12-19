package smtpd

import (
	"strings"
	"testing"
	"unsafe"
)

// A field name the post office knows is its one constant string; any other
// stays in bytes that Wipe clears, so that no name of a message outlives it
// in a string.
func TestFieldNames(t *testing.T) {
	h, err := ParseHeader([]byte("From: a\r\nX-Custom : b\r\nPRECEDENCE: bulk\r\n\r\nbody"), 10, 1000)
	if err != nil || len(h) != 3 {
		t.Fatalf("%d fields, %v", len(h), err)
	}
	for i, name := range []string{"from", "precedence"} {
		f := h[2*i]
		if f.Name != name || f.RawName != nil || unsafe.StringData(f.Name) != unsafe.StringData(knownFields[name]) {
			t.Errorf("%q: name %q, raw %q, not the constant", name, f.Name, f.RawName)
		}
	}
	custom := h[1]
	if custom.Name != "" || string(custom.RawName) != "x-custom" || !custom.Named("x-custom") || custom.Named("x-custom ") {
		t.Fatalf("other field: name %q, raw %q", custom.Name, custom.RawName)
	}
	if v, ok := h.Get("x-custom"); !ok || string(v) != "b" || len(h.All("precedence")) != 1 {
		t.Fatalf("lookups: %q %v", v, ok)
	}
	raw := custom.RawName[:cap(custom.RawName)]
	h.Wipe()
	if strings.Trim(string(raw), "\x00") != "" {
		t.Fatalf("the name survived Wipe: %q", raw)
	}
}

// A header line is long by its octets, white space before the colon
// included (RFC 5322, section 2.1.1).
func TestLongLineSpaceBeforeColon(t *testing.T) {
	for _, name := range []string{"X-Sp :", "X-Tab\t:", "X-Two:  ", "X-At-Limit: "} {
		for _, n := range []int{998, 999} {
			line := name + strings.Repeat("w", n-len(name))
			msg := []byte("Received: from x\r\n\tby y\r\nX-Case: c\r\n" + line + "\r\nX-After: c\r\n\r\nBODY\r\n")
			if got := LongHeaderLine(msg); got != (n > MaxLineLength) {
				t.Errorf("%q, %d octets: long %v", name, n, got)
			}
		}
	}
}
