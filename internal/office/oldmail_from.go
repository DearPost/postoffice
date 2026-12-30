package office

import (
	"bytes"
	"slices"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// fromRefusal refuses a message whose From field, which is what the
// recipient sees, names nobody, more than one address, or an address on
// one of our domains that send no ordinary email (PROTOCOL.md, section
// 12.9). The field is read in place: nothing of the message goes into a
// string, which could not be wiped.
func (o *Office) fromRefusal(h smtpd.Header) *smtpd.Reply {
	fields := h.All("from")
	if len(fields) != 1 {
		return &replyNoFrom
	}
	domain, ok := oneFromDomain(fields[0])
	if !ok {
		return &replyNoFrom
	}
	for _, d := range o.om.cfg.Domains {
		if bytes.EqualFold(domain, []byte(d)) && !slices.Contains(o.om.cfg.OwnSenders, d) {
			return &replyForged
		}
	}
	return nil
}

// oneFromDomain returns the domain of the address in a From field, a part
// of v, and false unless there is exactly one address. It counts
// addresses, not list members, because an unquoted comma in a name
// ("Smith, John <john@example.org>") is a common mistake of honest mail.
func oneFromDomain(v []byte) (domain []byte, ok bool) {
	n := 0
	bare := -1     // the "@" of an address without angle brackets
	named := false // the list member has an address in angle brackets
	member := func() {
		if bare >= 0 && !named {
			domain = v[bare+1:]
			n++
		}
		bare, named = -1, false
	}
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '"', '(':
			// A quoted string or a comment holds no address; one that never
			// ends is read as text.
			if end := closing(v, i); end > 0 {
				i = end
			}
		case '<':
			end := bytes.IndexByte(v[i:], '>')
			if end < 0 {
				return nil, false
			}
			at := bytes.LastIndexByte(v[i:i+end], '@')
			if at < 0 {
				return nil, false
			}
			domain = v[i+at+1 : i+end]
			n++
			named = true
			i += end
		case ',', ';':
			member()
		case '@':
			bare = i
		}
	}
	member()
	if n != 1 {
		return nil, false
	}
	domain = bytes.TrimLeft(domain, " \t")
	if end := bytes.IndexAny(domain, " \t(),;<>"); end >= 0 {
		domain = domain[:end]
	}
	domain = bytes.TrimSuffix(domain, []byte("."))
	return domain, len(domain) > 0
}

// closing returns the end of the quoted string or comment that starts at
// i, 0 if it never ends.
func closing(v []byte, i int) int {
	quoted, depth := v[i] == '"', 0
	for start := i; i < len(v); i++ {
		switch c := v[i]; {
		case c == '\\':
			i++
		case quoted && c == '"' && i > start:
			return i
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return 0
}
