package office

import (
	"bufio"
	"bytes"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/DearPost/postoffice/internal/smtpd"
)

// Mass mail is refused when it arrives (PROTOCOL.md, section 12.4): mailing
// lists, newsletters, receipts, notifications, confirmation codes and other
// automatic mail. It is recognised by technical signs only, never by
// reading the text: header fields that lists and sending services add, and
// the envelope domains of bulk sending services.

// BulkRules are the signs of mass mail.
type BulkRules struct {
	fields  map[string]*bulkField // by lower-case field name
	domains []string              // envelope sender domains and their subdomains
	labels  []string              // envelope sender domain labels (pm-bounces.example.com)
}

// bulkField is a field that marks mass mail.
type bulkField struct {
	name     string   // lower case
	prefixes []string // its values that start so mark it (any case); none: any value
}

// Header fields that mark list and bulk mail by their presence.
var defaultBulkFields = []string{
	// Mailing lists (RFC 2369, RFC 2919, RFC 8058).
	"list-id", "list-unsubscribe", "list-unsubscribe-post", "list-subscribe",
	"list-post", "list-help", "list-owner", "list-archive",
	// Feedback loops of large mailbox providers, used only by bulk senders.
	"feedback-id", "x-feedback-id", "x-csa-complaints", "x-msfbl",
	// Sending services.
	"x-ses-outgoing", "x-mailgun-sid", "x-mailgun-tag", "x-mailgun-variables",
	"x-sg-eid", "x-sg-id", "x-mc-user", "x-mandrill-user", "x-pm-message-id",
	"x-campaign", "x-campaignid", "x-marketoid", "x-sfmc-stack", "x-rpcampaign",
	"x-mailer-recptid", "x-hs-cid", "x-klaviyo-message-id", "x-mailjet-campaign",
	"x-ms-exchange-organization-bulk",
}

// Envelope sender domains of bulk sending services.
var defaultBulkDomains = []string{
	"amazonses.com", "sendgrid.net", "mailgun.org", "mailgun.net", "mcsv.net",
	"rsgsv.net", "mcdlv.net", "mandrillapp.com", "sparkpostmail.com",
	"mktomail.com", "exacttarget.com", "sendibt2.com", "sendibt3.com",
	"brevosend.com", "constantcontact.com", "createsend.com", "cmail19.com",
	"cmail20.com", "hubspotemail.net", "klaviyomail.com", "mlsend.com",
	"customeriomail.com", "intercom-mail.com", "mailjet.com", "emsend1.com",
}

var defaultBulkLabels = []string{"pm-bounces"}

// DefaultBulkRules returns the built-in signs.
func DefaultBulkRules() *BulkRules {
	b := &BulkRules{fields: map[string]*bulkField{}}
	for _, f := range defaultBulkFields {
		b.fields[f] = &bulkField{name: f}
	}
	b.domains = append(b.domains, defaultBulkDomains...)
	b.labels = append(b.labels, defaultBulkLabels...)
	return b
}

// LoadBulkRules adds operator rules to the built-in ones. Each line of the
// file is one rule; "#" starts a comment:
//
//	header <field>            the field marks mass mail
//	header <field> <value>    the field with a value that starts so (any case)
//	domain <domain>           envelope senders at the domain or its subdomains
func LoadBulkRules(path string) (*BulkRules, error) {
	b := DefaultBulkRules()
	if path == "" {
		return b, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(strings.ToLower(line))
		switch {
		case len(fields) == 0:
		case fields[0] == "header" && len(fields) == 2:
			b.fields[fields[1]] = &bulkField{name: fields[1]}
		case fields[0] == "header" && len(fields) >= 3:
			f := b.fields[fields[1]]
			if f == nil {
				f = &bulkField{name: fields[1]}
				b.fields[fields[1]] = f
			} else if len(f.prefixes) == 0 {
				continue // already matches every value
			}
			f.prefixes = append(f.prefixes, strings.Join(fields[2:], " "))
		case fields[0] == "domain" && len(fields) == 2:
			b.domains = append(b.domains, strings.TrimPrefix(fields[1], "."))
		default:
			return nil, fmt.Errorf("%s:%d: bad rule", path, n)
		}
	}
	return b, sc.Err()
}

// SenderIsBulk reports whether an envelope sender domain belongs to a bulk
// sending service.
func (b *BulkRules) SenderIsBulk(domain string) bool {
	domain = strings.ToLower(domain)
	for _, d := range b.domains {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	for _, l := range b.labels {
		if strings.HasPrefix(domain, l+".") || strings.Contains(domain, "."+l+".") {
			return true
		}
	}
	return false
}

// MessageIsBulk checks the header of a message. It returns the field that
// marks it as mass mail. It compares the values where they are, without
// copies: the header of old email is plaintext the post office must not
// leave behind in memory (section 12.5).
func (b *BulkRules) MessageIsBulk(h smtpd.Header) (string, bool) {
	for _, f := range h {
		rule := b.fields[f.Name]
		if f.Name == "" {
			rule = b.fields[string(f.RawName)] // looked up without a copy
		}
		if rule != nil {
			if len(rule.prefixes) == 0 {
				return rule.name, true
			}
			v := bytes.TrimSpace(f.Value)
			for _, p := range rule.prefixes {
				if hasPrefixFold(v, p) {
					return rule.name, true
				}
			}
		}
		switch f.Name {
		case "precedence":
			// The first word: "bulk (auto)" is bulk, "bulky" is not.
			if w := firstWord(f.Value); equalFold(w, "bulk") || equalFold(w, "list") || equalFold(w, "junk") {
				return f.Name, true
			}
		case "auto-submitted":
			// RFC 3834: anything but "no" is automatic.
			if !equalFold(firstWord(f.Value), "no") {
				return f.Name, true
			}
		case "content-type":
			// Delivery and read notifications (RFC 6522).
			if hasPrefixFold(bytes.TrimSpace(f.Value), "multipart/report") {
				return f.Name, true
			}
		}
	}
	return "", false
}

// firstWord is the first word of a header value: up to white space, a
// comment, or a parameter. White space is what the front server's
// header_checks read as [[:space:]], vertical tab and form feed included,
// so that both find the same word.
func firstWord(v []byte) []byte {
	v = bytes.TrimLeft(v, " \t\r\n\v\f")
	if i := bytes.IndexAny(v, " \t\r\n\v\f(;,"); i >= 0 {
		return v[:i]
	}
	return v
}

// equalFold and hasPrefixFold compare ASCII case-insensitively with a
// lower-case word.
func equalFold(b []byte, lower string) bool {
	return len(b) == len(lower) && hasPrefixFold(b, lower)
}

func hasPrefixFold(b []byte, lower string) bool {
	if len(b) < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := b[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// HeaderChecks renders the header rules as Postfix header_checks(5)
// regular expressions, so a front Postfix refuses mass mail during the SMTP
// session instead of bouncing it later.
func (b *BulkRules) HeaderChecks() string {
	var sb strings.Builder
	sb.WriteString("# DearPost: refuse mass mail to DearPost addresses during the SMTP session.\n")
	reject := " REJECT " + bulkRefusal + "\n"
	for _, name := range slices.Sorted(maps.Keys(b.fields)) {
		rule := b.fields[name]
		if len(rule.prefixes) == 0 {
			sb.WriteString("/^" + regexpQuote(name) + ":/" + reject)
			continue
		}
		for _, p := range rule.prefixes {
			sb.WriteString("/^" + regexpQuote(name) + ":[[:space:]]*" + regexpQuote(p) + "/" + reject)
		}
	}
	// The first word as MessageIsBulk reads it (firstWord): up to white
	// space, a comment or a parameter.
	sb.WriteString("/^Precedence:[[:space:]]*(bulk|list|junk)([[:space:](;,]|$)/" + reject)
	sb.WriteString("/^Auto-Submitted:[[:space:]]*([^n[:space:]]|n[^o]|no[^;,([:space:]])/" + reject)
	sb.WriteString("/^Content-Type:[[:space:]]*multipart\\/report/" + reject)
	return sb.String()
}

func regexpQuote(s string) string {
	var sb strings.Builder
	for _, c := range s {
		if strings.ContainsRune(`\.+*?()|[]{}^$/`, c) {
			sb.WriteByte('\\')
		}
		sb.WriteRune(c)
	}
	return sb.String()
}

// bulkRefusal explains the refusal of mass mail (RFC 3463 5.7.1).
const bulkRefusal = "5.7.1 This address takes letters from people only. Mailing lists, newsletters, " +
	"notifications and other automatic mail are not accepted"
