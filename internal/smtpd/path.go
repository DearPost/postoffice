// Package smtpd implements the receiving side of SMTP (RFC 5321) and LMTP
// (RFC 2033) for a post office that accepts old email, and the Postfix
// policy delegation protocol. It knows nothing about DearPost: a Backend
// decides on recipients and takes delivered messages.
//
// Supported extensions: PIPELINING (RFC 2920), SIZE (RFC 1870), 8BITMIME
// (RFC 6152), SMTPUTF8 (RFC 6531), ENHANCEDSTATUSCODES (RFC 2034, RFC 3463)
// and STARTTLS (RFC 3207, SMTP only). The server is a final destination,
// not a relay and not a submission server: there is no AUTH.
//
// Nothing here logs or hands on the client's IP address. It is used only in
// memory, to limit connections per client.
package smtpd

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// RFC 5321, section 4.5.3.1 size limits.
const (
	MaxLocalPart = 64
	MaxDomain    = 255
	MaxPath      = 256
)

// Path is a parsed reverse-path or forward-path (RFC 5321, section 4.1.2).
type Path struct {
	Null       bool   // the null reverse-path "<>"
	Postmaster bool   // "<Postmaster>" without a domain (RFC 5321, section 4.1.1.3)
	Local      string // local part as sent: a dot-string or a quoted string with its quotes
	Domain     string // domain or address literal, as sent
	UTF8       bool   // contains non-ASCII characters (RFC 6531)
	// Opaque, if set, is a reverse-path that does not follow RFC 5321
	// but was accepted by the front mail server, as sent; Local and
	// Domain are then what comes before and after its last "@".
	Opaque string
}

// Address returns local@domain, "" for the null path and "postmaster" for a
// bare postmaster.
func (p Path) Address() string {
	switch {
	case p.Null:
		return ""
	case p.Postmaster:
		return "postmaster"
	case p.Opaque != "":
		return p.Opaque
	}
	return p.Local + "@" + p.Domain
}

// ParseSender parses a reverse-path as Postfix passes it to policy servers
// and milters and sends it over LMTP. The front mail server has accepted
// the sender already, often with rules less strict than RFC 5321 (an
// underscore in the domain, a trailing dot, dots in a row), so a sender
// that does not parse is taken as an opaque string, with the domain after
// its last "@", and never refused for its syntax: refusing it there would
// make the front server write a notice. Control characters are dropped,
// invalid UTF-8 replaced and the length bounded.
func ParseSender(s string) Path {
	if p, err := ParseAddress(s); err == nil {
		return p
	}
	return opaqueSender(s)
}

func opaqueSender(s string) Path {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if len(s) > MaxPath {
		s = strings.ToValidUTF8(s[:MaxPath], "")
	}
	if s == "" {
		return Path{Null: true}
	}
	p := Path{Opaque: s, Local: s, UTF8: !isASCII(s)}
	if at := strings.LastIndexByte(s, '@'); at >= 0 {
		p.Local, p.Domain = s[:at], s[at+1:]
	}
	return p
}

// lenientReversePath reads the reverse-path of MAIL over LMTP like
// ParseSender: the text in angle brackets, or up to the first space
// without them. It returns the rest of the line.
func lenientReversePath(s string) (Path, string) {
	if p, rest, err := parsePath(s, true, true); err == nil && (rest == "" || rest[0] == ' ') {
		return p, rest
	}
	var inner, rest string
	if strings.HasPrefix(s, "<") {
		end := pathEnd(s)
		if end < 0 {
			end = strings.LastIndexByte(s, '>')
		}
		if end < 0 {
			inner = s[1:]
		} else {
			inner, rest = s[1:end], s[end+1:]
		}
	} else {
		inner, rest, _ = strings.Cut(s, " ")
		rest = " " + rest
	}
	return opaqueSender(inner), rest
}

// Path syntax errors.
var (
	ErrPathSyntax  = errors.New("smtpd: bad path syntax")
	ErrPathTooLong = errors.New("smtpd: path too long")
)

// parsePath parses a path at the start of s and returns it with the rest of
// the line. allowNull permits "<>" (reverse-path only). allowUTF8 permits
// non-ASCII characters in the local part and the domain (RFC 6531).
func parsePath(s string, allowNull, allowUTF8 bool) (Path, string, error) {
	if !strings.HasPrefix(s, "<") {
		return Path{}, "", ErrPathSyntax
	}
	end := pathEnd(s)
	if end < 0 {
		return Path{}, "", ErrPathSyntax
	}
	inner, rest := s[1:end], s[end+1:]
	if len(inner)+2 > MaxPath {
		return Path{}, "", ErrPathTooLong
	}
	if inner == "" {
		if !allowNull {
			return Path{}, "", ErrPathSyntax
		}
		return Path{Null: true}, rest, nil
	}
	if strings.EqualFold(inner, "postmaster") && !allowNull {
		return Path{Postmaster: true, Local: "postmaster"}, rest, nil
	}
	// Source route, obsolete and ignored (RFC 5321, section 4.1.2 and
	// appendix C): "@a,@b:" before the mailbox.
	if strings.HasPrefix(inner, "@") {
		colon := strings.IndexByte(inner, ':')
		if colon < 0 {
			return Path{}, "", ErrPathSyntax
		}
		for _, hop := range strings.Split(inner[:colon], ",") {
			if !strings.HasPrefix(hop, "@") || !validDomain(hop[1:], allowUTF8) {
				return Path{}, "", ErrPathSyntax
			}
		}
		inner = inner[colon+1:]
	}
	at := mailboxAt(inner)
	if at <= 0 || at == len(inner)-1 {
		return Path{}, "", ErrPathSyntax
	}
	local, domain := inner[:at], inner[at+1:]
	if len(local) > MaxLocalPart || len(domain) > MaxDomain {
		return Path{}, "", ErrPathTooLong
	}
	if !validLocal(local, allowUTF8) {
		return Path{}, "", ErrPathSyntax
	}
	if !validDomain(domain, allowUTF8) && !validAddressLiteral(domain) {
		return Path{}, "", ErrPathSyntax
	}
	p := Path{Local: local, Domain: domain}
	p.UTF8 = !isASCII(local) || !isASCII(domain)
	return p, rest, nil
}

// pathEnd finds the ">" that closes a path, skipping quoted strings.
func pathEnd(s string) int {
	quoted := false
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && c == '>':
			return i
		case c < 0x20 || c == 0x7f:
			return -1
		}
	}
	return -1
}

// mailboxAt returns the index of the "@" between local part and domain.
func mailboxAt(s string) int {
	if strings.HasPrefix(s, `"`) {
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '"':
				if i+1 < len(s) && s[i+1] == '@' {
					return i + 1
				}
				return -1
			}
		}
		return -1
	}
	return strings.LastIndexByte(s, '@')
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// atext of RFC 5322, section 3.2.3, extended with UTF8-non-ascii when
// allowed (RFC 6532, section 3.2).
func isAtext(r rune, allowUTF8 bool) bool {
	if r >= 0x80 {
		return allowUTF8 && r != utf8.RuneError
	}
	c := byte(r)
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-/=?^_`{|}~", c) >= 0
}

func validLocal(s string, allowUTF8 bool) bool {
	if !utf8.ValidString(s) {
		return false
	}
	if strings.HasPrefix(s, `"`) {
		// Quoted-string = DQUOTE *QcontentSMTP DQUOTE
		if len(s) < 2 || !strings.HasSuffix(s, `"`) {
			return false
		}
		body := s[1 : len(s)-1]
		for i := 0; i < len(body); i++ {
			c := body[i]
			switch {
			case c == '\\':
				if i+1 >= len(body) || body[i+1] < 32 || body[i+1] > 126 {
					return false
				}
				i++
			case c == '"':
				return false
			case c >= 0x80:
				if !allowUTF8 {
					return false
				}
			case c < 32 || c > 126:
				return false
			}
		}
		return true
	}
	// Dot-string = Atom *("." Atom)
	for _, atom := range strings.Split(s, ".") {
		if atom == "" {
			return false
		}
		for _, r := range atom {
			if !isAtext(r, allowUTF8) {
				return false
			}
		}
	}
	return true
}

// validDomain checks Domain = sub-domain *("." sub-domain), where a
// sub-domain is an LDH label or, with SMTPUTF8, a U-label.
func validDomain(s string, allowUTF8 bool) bool {
	if s == "" || len(s) > MaxDomain || !utf8.ValidString(s) {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
			case r >= 0x80 && allowUTF8 && r != utf8.RuneError:
			default:
				return false
			}
		}
	}
	return true
}

// validAddressLiteral accepts "[...]" with printable content (RFC 5321,
// section 4.1.3). The post office never delivers to address literals; it
// only needs to recognise them as syntactically valid.
func validAddressLiteral(s string) bool {
	if len(s) < 3 || s[0] != '[' || s[len(s)-1] != ']' {
		return false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if c < 33 || c > 126 || c == '[' || c == ']' || c == '\\' {
			return false
		}
	}
	return true
}

// parseParams parses ESMTP parameters (RFC 5321, section 4.1.2):
// esmtp-keyword ["=" esmtp-value], separated by spaces. Keywords are
// returned in upper case. A repeated keyword is an error.
func parseParams(s string, allowUTF8 bool) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range strings.Fields(s) {
		k, v, hasValue := strings.Cut(f, "=")
		if k == "" || len(k) > 64 {
			return nil, ErrPathSyntax
		}
		for i := 0; i < len(k); i++ {
			c := k[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' && i > 0) {
				return nil, ErrPathSyntax
			}
		}
		if hasValue {
			if v == "" || !utf8.ValidString(v) {
				return nil, ErrPathSyntax
			}
			for _, r := range v {
				if r == '=' || r < 33 || r == 127 || r >= 0x80 && !allowUTF8 {
					return nil, ErrPathSyntax
				}
			}
		}
		k = strings.ToUpper(k)
		if _, dup := out[k]; dup {
			return nil, ErrPathSyntax
		}
		out[k] = v
	}
	return out, nil
}

// ParseAddress parses a bare address as Postfix passes it to policy and
// socketmap servers. The empty string is the null reverse-path.
func ParseAddress(s string) (Path, error) {
	if s == "" {
		return Path{Null: true}, nil
	}
	p, rest, err := parsePath("<"+s+">", false, true)
	if err != nil {
		return Path{}, err
	}
	if rest != "" {
		return Path{}, ErrPathSyntax
	}
	return p, nil
}
