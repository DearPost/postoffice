package smtpd

import (
	"bytes"
	"errors"

	"github.com/DearPost/protocol/go/dearpost"
)

// Field is one header field of an RFC 5322 message. Its name is part of
// the message too: a name the post office knows (knownFields) is one of
// its constant strings, any other stays in bytes of the field that Wipe
// clears, never in a string, which nothing could clear.
type Field struct {
	Name    string // lower case, for a field in knownFields; else ""
	RawName []byte // lower case, for any other field
	Value   []byte // unfolded body: CRLF before folding white space removed, outer white space trimmed
}

// Named reports whether the field has the given lower-case name.
func (f Field) Named(name string) bool {
	if f.Name != "" {
		return f.Name == name
	}
	return string(f.RawName) == name
}

// knownFields are the names of fields common in mail and those the post
// office reads, each kept as one constant string.
var knownFields = func() map[string]string {
	m := map[string]string{}
	for _, n := range []string{
		"from", "to", "cc", "bcc", "subject", "date", "message-id", "reply-to", "sender",
		"in-reply-to", "references", "mime-version", "content-type", "content-transfer-encoding",
		"content-disposition", "content-id", "content-language", "return-path", "received",
		"delivered-to", "authentication-results", "received-spf", "dkim-signature", "arc-seal",
		"arc-message-signature", "arc-authentication-results", "precedence", "auto-submitted",
		"list-id", "list-unsubscribe", "list-unsubscribe-post", "list-subscribe", "list-post",
		"list-help", "list-owner", "list-archive", "feedback-id", "user-agent", "x-mailer",
		"x-priority", "importance", "organization", "x-original-to", "x-spam-status", "x-spam-flag",
		"thread-topic", "thread-index", "keywords", "comments",
	} {
		m[n] = n
	}
	return m
}()

// Header is the header section of a message, in order.
type Header []Field

// All returns the values of every field with the given lower-case name,
// in order.
func (h Header) All(name string) [][]byte {
	var out [][]byte
	for _, f := range h {
		if f.Named(name) {
			out = append(out, f.Value)
		}
	}
	return out
}

// Get returns the value of the first field with the given lower-case name.
func (h Header) Get(name string) ([]byte, bool) {
	for _, f := range h {
		if f.Named(name) {
			return f.Value, true
		}
	}
	return nil, false
}

// Has reports whether a field with the given lower-case name exists.
func (h Header) Has(name string) bool {
	_, ok := h.Get(name)
	return ok
}

// Header parsing errors.
var (
	ErrHeaderTooLarge = errors.New("smtpd: header section too large")
)

// ParseHeader reads the header section at the start of msg (RFC 5322,
// section 2.2). It stops at the first empty line, or at the first line that
// is neither a field nor a continuation, which then starts the body, as
// common mail servers do. It never reads beyond maxBytes and returns
// ErrHeaderTooLarge when the section is longer or has more than maxFields
// fields. Lines end with CRLF: the SMTP server has refused a bare CR or LF
// already, and the LMTP server has replaced a bare CR (readData).
func ParseHeader(msg []byte, maxFields, maxBytes int) (Header, error) {
	var h Header
	pos := 0
	for pos < len(msg) {
		if pos >= maxBytes {
			return tooLarge(h)
		}
		// Look at most maxBytes ahead, so a huge line costs no more.
		window := msg[pos:min(len(msg), pos+maxBytes+2)]
		end := bytes.Index(window, []byte("\r\n"))
		var line []byte
		next := len(msg)
		truncated := false
		if end >= 0 {
			line = msg[pos : pos+end]
			next = pos + end + 2
		} else {
			line = window
			truncated = len(window) < len(msg)-pos
		}
		if pos+len(line) > maxBytes || truncated {
			if looksLikeField(line, len(h) > 0) {
				return tooLarge(h)
			}
			return trimValues(h), nil
		}
		// Where the header section ends is one rule for post offices and
		// clients (dearpost.HeaderLineKind): at an empty line, or at a line
		// that is neither a field nor a continuation, which starts the body.
		switch dearpost.HeaderLineKind(line, len(h) > 0) {
		case dearpost.HeaderLineEnd:
			return trimValues(h), nil
		case dearpost.HeaderLineContinuation:
			last := &h[len(h)-1]
			if len(last.Value)+len(line) > maxBytes {
				return tooLarge(h)
			}
			// Unfolding removes the CRLF only (RFC 5322, section 2.2.3).
			last.Value = appendWiped(last.Value, line)
			pos = next
			continue
		}
		colon := bytes.IndexByte(line, ':')
		name := bytes.TrimRight(line[:colon], " \t") // obs-optional allows WSP before ":"
		if len(h) >= maxFields {
			return tooLarge(h)
		}
		h = append(h, fieldNamed(name, append([]byte(nil), line[colon+1:]...)))
		pos = next
	}
	if pos > maxBytes {
		return tooLarge(h)
	}
	return trimValues(h), nil
}

// tooLarge refuses a header section, wiping the fields read before: the
// message is not delivered, and nothing of it stays in memory.
func tooLarge(h Header) (Header, error) {
	h.Wipe()
	return nil, ErrHeaderTooLarge
}

// MaxLineLength is the longest line a message may have, without its CRLF
// (RFC 5322, section 2.1.1).
const MaxLineLength = 998

// LongHeaderLine tells whether the header section at the start of msg has
// a line longer than MaxLineLength, or ends at a line that is not empty
// and at least that long. A front mail server that folds long lines, as
// Postfix does over LMTP by default (lmtp_line_length_limit), cuts a field
// name longer than that into a line without a colon, which would end the
// header section before fields its own filters saw; the end at such a line
// counts too. It reads the header section only, and looks at most
// MaxLineLength bytes ahead for the end of a line.
func LongHeaderLine(msg []byte) bool {
	pos, afterField := 0, false
	for pos < len(msg) {
		window := msg[pos:min(len(msg), pos+MaxLineLength+2)]
		end := bytes.Index(window, []byte("\r\n"))
		if end < 0 {
			end = len(window)
		}
		line := window[:end]
		if len(line) > MaxLineLength {
			return true
		}
		if dearpost.HeaderLineKind(line, afterField) == dearpost.HeaderLineEnd {
			return len(line) == MaxLineLength
		}
		afterField = true
		pos += end + 2
	}
	return false
}

// appendWiped appends src to dst; when dst must move, its old bytes are
// wiped, so that no copy of the message is left behind.
func appendWiped(dst, src []byte) []byte {
	if cap(dst)-len(dst) >= len(src) {
		return append(dst, src...)
	}
	out := make([]byte, len(dst), max(2*cap(dst), len(dst)+len(src)))
	copy(out, dst)
	clear(dst[:cap(dst)])
	return append(out, src...)
}

// fieldNamed is a field with the given name, as written, and value.
func fieldNamed(name, value []byte) Field {
	lower := make([]byte, len(name))
	for i, c := range name {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower[i] = c
	}
	if known, ok := knownFields[string(lower)]; ok {
		clear(lower)
		return Field{Name: known, Value: value}
	}
	return Field{RawName: lower, Value: value}
}

// Wipe clears the field names and values, best effort: they are copies
// of the message. h must not be used after.
func (h Header) Wipe() {
	for i := range h {
		v, n := h[i].Value, h[i].RawName
		clear(v[:cap(v)])
		clear(n[:cap(n)])
		h[i].Value, h[i].RawName = nil, nil
	}
}

func trimValues(h Header) Header {
	for i := range h {
		h[i].Value = bytes.Trim(h[i].Value, " \t")
	}
	return h
}

func looksLikeField(line []byte, continuation bool) bool {
	return dearpost.HeaderLineKind(line, continuation) != dearpost.HeaderLineEnd
}
