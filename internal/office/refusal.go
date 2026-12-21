package office

import "fmt"

// Refusal texts for old email to an address that turned old email off
// (PROTOCOL.md, section 12.3). The sender's own mail server shows the text
// in its notice of non-delivery, so it invites the sender to DearPost and
// costs this post office no mail of its own.
//
// SMTP replies are US-ASCII (RFC 5321, section 4.2; RFC 6531, section
// 3.7.4.2), which no other language can be written in without changing
// its letters. So the reply is a short English sentence, and the page the
// invitation link opens shows the full text in the language the owner
// chose, which the link names (dearpost.Invitation.RefusalLink). Each text
// takes the address and the link.
const (
	refusalFull = "%s receives letters only through DearPost, calm mail for the people you care about, " +
		"where only the recipient can read a letter. You can write to this address for free in DearPost: %s"
	// refusalShort is for when the full text would not leave room for the
	// whole link.
	refusalShort = "Write to %s through DearPost: %s"
)

// maxRefusalText keeps a refusal on one SMTP reply line and within a
// policy action, so the invitation link always arrives whole.
const maxRefusalText = 480

// refusalText is the refusal for address with its invitation link. A text
// too long for one reply line gives way to the short form, then to the
// link alone: the link is never cut.
func refusalText(address, link string) string {
	for _, t := range []string{refusalFull, refusalShort} {
		if s := fmt.Sprintf(t, address, link); len(s) <= maxRefusalText {
			return s
		}
	}
	return link
}
