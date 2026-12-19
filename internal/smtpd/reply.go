package smtpd

import (
	"strconv"
	"strings"
)

// Reply is an SMTP or LMTP reply (RFC 5321, section 4.2) with an enhanced
// status code (RFC 3463).
type Reply struct {
	Code   int    // three digits
	Status string // enhanced status code such as "5.1.1"; may be empty
	Text   string // human-readable text; "\n" separates lines
}

// OK reports a 2xx reply.
func (r Reply) OK() bool { return r.Code/100 == 2 }

// Temporary reports a 4xx reply.
func (r Reply) Temporary() bool { return r.Code/100 == 4 }

// Permanent reports a 5xx reply.
func (r Reply) Permanent() bool { return r.Code/100 == 5 }

// maxReplyLine is the longest reply line including CRLF (RFC 5321,
// section 4.5.3.1.5).
const maxReplyLine = 512

// String formats the reply as a single line, for policy answers and tests.
func (r Reply) String() string {
	var b strings.Builder
	b.WriteString(strconv.Itoa(r.Code))
	if r.Status != "" {
		b.WriteByte(' ')
		b.WriteString(r.Status)
	}
	if t := replyText(strings.ReplaceAll(r.Text, "\n", " ")); t != "" {
		b.WriteByte(' ')
		b.WriteString(t)
	}
	return b.String()
}

// format renders the reply on the wire. Every line carries the code and,
// when enhanced is true, the enhanced status code (RFC 2034, section 4).
// Text is reduced to printable US-ASCII, as RFC 5321 section 4.2 and
// RFC 6531 section 3.7.4.2 require, and long lines are split.
func (r Reply) format(enhanced bool) []byte {
	code := strconv.Itoa(r.Code)
	if r.Code < 200 || r.Code > 599 {
		code = "451"
	}
	head := code
	if enhanced && validStatus(r.Status) {
		head += " " + r.Status
	}
	var lines []string
	for _, l := range strings.Split(r.Text, "\n") {
		l = replyText(l)
		room := maxReplyLine - len(head) - 3 // separator, CRLF
		for len(l) > room {
			cut := strings.LastIndexByte(l[:room], ' ')
			if cut <= 0 {
				cut = room
			}
			lines = append(lines, l[:cut])
			l = strings.TrimLeft(l[cut:], " ")
		}
		lines = append(lines, l)
	}
	var out []byte
	for i, l := range lines {
		sep := byte(' ')
		if i < len(lines)-1 {
			sep = '-'
		}
		out = append(out, code...)
		out = append(out, sep)
		if enhanced && validStatus(r.Status) {
			out = append(out, r.Status...)
			if l != "" {
				out = append(out, ' ')
			}
		}
		out = append(out, l...)
		out = append(out, '\r', '\n')
	}
	return out
}

// replyText keeps HT, SP and printable US-ASCII (RFC 5321, section 4.2);
// every other character becomes "?" or, for control characters, nothing.
func replyText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t' || r >= 32 && r <= 126:
			b.WriteRune(r)
		case r >= 0x80:
			b.WriteByte('?')
		}
	}
	return strings.TrimSpace(b.String())
}

// validStatus checks class "." subject "." detail (RFC 3463, section 2).
func validStatus(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || (parts[0] != "2" && parts[0] != "4" && parts[0] != "5") {
		return false
	}
	for _, p := range parts[1:] {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

// Replies used by the server itself.
var (
	replyOK               = Reply{250, "2.0.0", "OK"}
	replySenderOK         = Reply{250, "2.1.0", "Sender OK"}
	replyRecipientOK      = Reply{250, "2.1.5", "Recipient OK"}
	replyDelivered        = Reply{250, "2.0.0", "Delivered"}
	replyStartData        = Reply{354, "", "End data with <CR><LF>.<CR><LF>"}
	replyBye              = Reply{221, "2.0.0", "Bye"}
	replyHelp             = Reply{214, "2.0.0", "See RFC 5321"}
	replyVrfy             = Reply{252, "2.5.0", "Cannot VRFY user, but will accept message and attempt delivery"}
	replyStartTLS         = Reply{220, "2.0.0", "Ready to start TLS"}
	replyUnknownCommand   = Reply{500, "5.5.2", "Command not recognized"}
	replyLineTooLong      = Reply{500, "5.5.2", "Line too long"}
	replyNotImplemented   = Reply{502, "5.5.1", "Command not implemented"}
	replyBadSequence      = Reply{503, "5.5.1", "Bad sequence of commands"}
	replyNeedHelo         = Reply{503, "5.5.1", "Send EHLO first"}
	replyNeedLhlo         = Reply{503, "5.5.1", "Send LHLO first"}
	replyNeedMail         = Reply{503, "5.5.1", "Send MAIL first"}
	replyNestedMail       = Reply{503, "5.5.1", "Sender already specified"}
	replyNoRecipients     = Reply{554, "5.5.1", "No valid recipients"}
	replyNoRecipientsLMTP = Reply{503, "5.5.1", "No valid recipients"}
	replySyntax           = Reply{501, "5.5.4", "Syntax error in parameters or arguments"}
	replyBadPath          = Reply{501, "5.1.3", "Bad address syntax"}
	replyBadParam         = Reply{555, "5.5.4", "Unsupported parameter"}
	replyTooBig           = Reply{552, "5.3.4", "Message size exceeds fixed maximum message size"}
	replyNeedUTF8Mail     = Reply{550, "5.6.7", "Non-ASCII address requires SMTPUTF8"}
	replyNeedUTF8Rcpt     = Reply{553, "5.6.7", "Non-ASCII address requires SMTPUTF8"}
	replyTooManyRcpts     = Reply{452, "4.5.3", "Too many recipients"}
	replyBareNewline      = Reply{550, "5.5.2", "Message contains a bare CR or LF; lines must end with CRLF"}
	replyNoMemory         = Reply{452, "4.3.1", "Insufficient system resources, try again later"}
	replyTooManyErrors    = Reply{421, "4.7.0", "Too many errors, closing connection"}
	replyTooManyMessages  = Reply{421, "4.7.0", "Too many messages in one session, closing connection"}
	replyTimeout          = Reply{421, "4.4.2", "Timeout, closing connection"}
	replyShutdown         = Reply{421, "4.3.2", "Service shutting down, closing connection"}
	replyBusy             = Reply{421, "4.3.2", "Too busy, try again later"}
	replyTLSActive        = Reply{503, "5.5.1", "TLS already active"}
	replyTLSUnavailable   = Reply{502, "5.5.1", "STARTTLS not available"}
	replyLocalError       = Reply{451, "4.3.0", "Local error, try again later"}
)
