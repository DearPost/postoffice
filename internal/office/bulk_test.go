package office

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/protocol/go/dearpost"
)

func header(t *testing.T, s string) smtpd.Header {
	t.Helper()
	h, err := smtpd.ParseHeader([]byte(strings.ReplaceAll(s, "\n", "\r\n")+"\r\n\r\nbody\r\n"), 100, 4096)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestBulkRules(t *testing.T) {
	b := DefaultBulkRules()
	for _, s := range []string{
		"List-Unsubscribe: <mailto:x@example.org>",
		"List-ID: friends <friends.example.org>",
		"Precedence: bulk",
		"Precedence:  List",
		"Precedence: bulk (auto)",
		"Precedence: JUNK;x",
		"PRECEDENCE: BULK",
		"Precedence : bulk",
		"Precedence: bulk,x",
		"Auto-Submitted:",
		"Auto-Submitted: nobody",
		"Auto-Submitted: auto-generated",
		"Auto-Submitted: auto-replied; owner-email=x@example.org",
		"Feedback-ID: 1:2:3:esp",
		"X-SES-Outgoing: 2026.12.17",
		"Content-Type: multipart/report; report-type=delivery-status",
	} {
		if field, bulk := b.MessageIsBulk(header(t, "From: x@example.org\n"+s)); !bulk || field == "" {
			t.Errorf("%q passed", s)
		}
	}
	for _, s := range []string{
		"Subject: list of things",
		"Auto-Submitted: no",
		"Auto-Submitted: no (sent by a person)",
		"Precedence: first-class",
		"Precedence: bulky",
		"Precedence: junky",
		"Precedence: list.x",
		"Precedence: list/x",
		"Precedence: bulk+1",
		"Auto-Submitted: No (human)",
		"Content-Type: multipart/mixed; boundary=x",
	} {
		if field, bulk := b.MessageIsBulk(header(t, "From: x@example.org\n"+s)); bulk {
			t.Errorf("%q refused by %s", s, field)
		}
	}
	for d, bulk := range map[string]bool{
		"amazonses.com": true, "eu-west-1.amazonses.com": true, "em123.SendGrid.net": true,
		"pm-bounces.shop.example": true, "example.org": false, "notsendgrid.net": false,
	} {
		if b.SenderIsBulk(d) != bulk {
			t.Errorf("%s: %v", d, !bulk)
		}
	}

	path := filepath.Join(t.TempDir(), "bulk.rules")
	os.WriteFile(path, []byte("# operator rules\nheader X-Newsletter\nheader X-Mailer MassMailer Pro\ndomain .bulk.example\n"), 0o600)
	b, err := LoadBulkRules(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, bulk := b.MessageIsBulk(header(t, "X-Mailer: massmailer pro 7.1")); !bulk {
		t.Error("operator value rule")
	}
	if _, bulk := b.MessageIsBulk(header(t, "X-Mailer: Apple Mail")); bulk {
		t.Error("operator value rule matches other values")
	}
	if _, bulk := b.MessageIsBulk(header(t, "X-Newsletter: 12")); !bulk {
		t.Error("operator field rule")
	}
	if !b.SenderIsBulk("a.bulk.example") {
		t.Error("operator domain rule")
	}
	os.WriteFile(path, []byte("block everything\n"), 0o600)
	if _, err := LoadBulkRules(path); err == nil {
		t.Error("bad rule accepted")
	}

	// The Postfix header_checks use POSIX classes that Go also knows.
	checks := b.HeaderChecks()
	matches := func(line string) bool {
		for _, l := range strings.Split(checks, "\n") {
			if !strings.HasPrefix(l, "/") {
				continue
			}
			end := strings.LastIndex(l, "/ REJECT ")
			re := regexp.MustCompile("(?i)" + l[1:end])
			if re.MatchString(line) {
				return true
			}
		}
		return false
	}
	for line, want := range map[string]bool{
		"List-Unsubscribe: <x>": true, "x-mailer: MassMailer Pro": true, "Precedence: bulk": true,
		"Auto-Submitted: auto-replied": true, "Auto-Submitted: no": false, "Auto-Submitted: no; x": false,
		"Content-Type: multipart/report; x": true, "Subject: hello": false, "X-Mailer: Apple Mail": false,
	} {
		if matches(line) != want {
			t.Errorf("header_checks on %q: %v", line, !want)
		}
	}
	// header_checks never refuse what the post office takes: Postfix would
	// refuse such mail for good.
	for _, v := range []string{
		"bulk", "bulk (x)", "bulk;x", "bulk,x", "bulky", "bulk.x", "bulk-x", "bulk_x", "bulk/x",
		"list:x", "list!x", "list\"x", "list+x", "junk=x", "first-class", "",
	} {
		line := "Precedence: " + v
		_, bulk := b.MessageIsBulk(header(t, line))
		if matches(line) && !bulk {
			t.Errorf("header_checks refuse %q, which the post office takes", line)
		}
	}
	for _, v := range []string{"no", "No (human)", "no;x", "no,x", "nobody", "no-x", ""} {
		line := "Auto-Submitted: " + v
		_, bulk := b.MessageIsBulk(header(t, line))
		if matches(line) && !bulk {
			t.Errorf("header_checks refuse %q, which the post office takes", line)
		}
	}
	if !strings.Contains(checks, " REJECT 5.7.1 This address takes letters from people only.") {
		t.Fatalf("checks %q", checks)
	}
}

// TestRefusalText: the refusal is printable US-ASCII in every language the
// owner may choose, names the address and ends with the link, which names
// the language for the page.
func TestRefusalText(t *testing.T) {
	inv := dearpost.Invitation{Address: "anna@example.org", IdentityFingerprint: make([]byte, 32)}
	for _, lang := range []string{"en", "ru", "uk", "ar", "he", "zh-hant", "ja", "pt-br"} {
		link := inv.RefusalLink("", lang)
		text := refusalText("anna@example.org", link)
		for _, c := range []byte(text) {
			if c < 32 || c > 126 {
				t.Fatalf("%s: not printable US-ASCII: %q", lang, text)
			}
		}
		if !strings.HasPrefix(text, "anna@example.org ") || !strings.HasSuffix(text, ": "+dearpost.InviteLinkBase+"?lang="+lang+"#"+dearpost.B64(dearpost.MustMarshal(inv))) {
			t.Fatalf("%s: %q", lang, text)
		}
		if back, err := dearpost.ParseInvitationLink(link); err != nil || back.Address != inv.Address {
			t.Fatalf("%s: %+v %v", lang, back, err)
		}
	}
	if l := dearpost.LanguageLink("https://example.org/invite?from=refusal", "de"); l != "https://example.org/invite?from=refusal&lang=de" {
		t.Fatalf("own page with a query: %q", l)
	}
}

// The front server's header_checks read [[:space:]], which holds vertical
// tab and form feed, around the first word of a value: the post office
// finds the same word, and refuses what they refuse.
func TestPrecedenceAfterControlSpace(t *testing.T) {
	b := DefaultBulkRules()
	checks := b.HeaderChecks()
	refused := func(line string) bool {
		for _, l := range strings.Split(checks, "\n") {
			if !strings.HasPrefix(l, "/") {
				continue
			}
			end := strings.LastIndex(l, "/ REJECT ")
			if regexp.MustCompile("(?i)" + l[1:end]).MatchString(line) {
				return true
			}
		}
		return false
	}
	for _, v := range []string{"bulk\vx", "bulk\fx", "\vbulk", "\fjunk", "bulk\v", "list\f(x)"} {
		line := "Precedence: " + v
		_, bulk := b.MessageIsBulk(header(t, line))
		if !refused(line) || !bulk {
			t.Errorf("%q: header_checks refuse %v, the post office %v", line, refused(line), bulk)
		}
	}
	for _, v := range []string{"bulky", "x\vbulk"} {
		line := "Precedence: " + v
		if _, bulk := b.MessageIsBulk(header(t, line)); bulk || refused(line) {
			t.Errorf("%q refused", line)
		}
	}
}
