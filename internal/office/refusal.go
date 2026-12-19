package office

import (
	"fmt"
	"slices"
	"strings"
)

// Refusal texts for old email to an address that turned old email off
// (PROTOCOL.md, section 12.3). The sender's own mail server shows the text
// in its notice of non-delivery, so it invites the sender to DearPost and
// costs this post office no mail of its own.
//
// SMTP replies are US-ASCII (RFC 5321, section 4.2; RFC 6531, section
// 3.7.4.2), so languages in other scripts are written in a common Latin
// transliteration. Each text takes the address and the invitation link.
var refusalTexts = map[string]string{
	"en": "%s receives letters only through DearPost, calm mail for the people you care about, " +
		"where only the recipient can read a letter. Write there, it is free: %s",
	"ru": "%s poluchaet pisma tolko cherez DearPost - spokoynuyu pochtu dlya blizkikh, " +
		"gde pismo mozhet prochitat tolko adresat. Napishite tuda, eto besplatno: %s",
}

// refusalShort are short forms for when the full text would not leave
// room for the whole link.
var refusalShort = map[string]string{
	"en": "Write to %s through DearPost: %s",
	"ru": "Napishite %s cherez DearPost: %s",
}

// maxRefusalText keeps a refusal on one SMTP reply line and within a
// policy action, so the invitation link always arrives whole.
const maxRefusalText = 480

// refusalLanguages lists the languages of the catalog.
func refusalLanguages() []string {
	langs := make([]string, 0, len(refusalTexts))
	for l := range refusalTexts {
		langs = append(langs, l)
	}
	slices.Sort(langs)
	return langs
}

// refusalText picks the text for a language tag: the exact tag, then its
// primary language, then English. A text too long for one reply line
// gives way to the short form, then to the link alone: the link is never
// cut.
func refusalText(language, address, link string) string {
	lang := language
	if _, ok := refusalTexts[lang]; !ok {
		lang, _, _ = strings.Cut(language, "-")
		if _, ok := refusalTexts[lang]; !ok {
			lang = "en"
		}
	}
	for _, t := range []string{refusalTexts[lang], refusalShort[lang]} {
		if s := fmt.Sprintf(t, address, link); len(s) <= maxRefusalText {
			return s
		}
	}
	return link
}
