package pushgw

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Tickets (PROTOCOL.md, section 11.5) let a known post office through the
// limits on unauthenticated requests of its network. Without one, a
// request whose signature the gateway has not checked yet counts against
// the budget of the network it comes from, and anyone sharing that network
// (a /64 handed out to many customers, an IPv4 address behind NAT) could
// spend the budget and keep the post office out. A ticket is a MAC over
// the post office domain and an expiry, made with a key derived from the
// master secret, so every instance accepts the tickets of the others and a
// restart keeps them valid. It proves only that the gateway verified a
// request of that domain recently; the request carrying it is still
// verified in full. Tickets hold no address.
//
//	ticket = 0x01 || expiry (8, big-endian Unix seconds) || MAC (16)
const (
	ticketVersion = 0x01
	ticketSize    = 1 + 8 + 16
	// ticketTTL: how long a ticket is valid. A ticket that expires within
	// ticketRenew is replaced in the answer.
	ticketTTL   = 7 * 24 * time.Hour
	ticketRenew = 24 * time.Hour
)

func (k *Keys) ticketMAC(domain string, expiry []byte) []byte {
	m := hmac.New(sha256.New, k.ticket)
	m.Write([]byte("DearPost-v" + dearpost.Version + ":push-ticket"))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(domain)))
	m.Write(n[:])
	m.Write([]byte(domain))
	m.Write(expiry)
	return m.Sum(nil)[:16]
}

// issueTicket makes a ticket for domain.
func (k *Keys) issueTicket(domain string, now time.Time) string {
	t := make([]byte, ticketSize)
	t[0] = ticketVersion
	binary.BigEndian.PutUint64(t[1:9], uint64(now.Add(ticketTTL).Unix()))
	copy(t[9:], k.ticketMAC(domain, t[1:9]))
	return dearpost.B64(t)
}

// checkTicket reports whether raw is a valid ticket for domain, and when it
// expires.
func (k *Keys) checkTicket(raw, domain string, now time.Time) (time.Time, bool) {
	if raw == "" || len(raw) > dearpost.MaxTicketSize {
		return time.Time{}, false
	}
	t, err := dearpost.FromB64(raw)
	if err != nil || len(t) != ticketSize || t[0] != ticketVersion {
		return time.Time{}, false
	}
	exp := int64(binary.BigEndian.Uint64(t[1:9]))
	if exp < 0 || exp <= now.Unix() || exp > now.Add(ticketTTL+time.Hour).Unix() {
		return time.Time{}, false
	}
	if !hmac.Equal(t[9:], k.ticketMAC(domain, t[1:9])) {
		return time.Time{}, false
	}
	return time.Unix(exp, 0), true
}
