package office

import (
	"bytes"
	"context"
	"errors"
	"net/mail"
	"net/netip"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// The end of old email a front mail server could not hand over (PROTOCOL.md,
// section 12.7). A message the front server has queued for longer than
// queuedTooLong, and that still meets a temporary failure, is not deferred
// again: the recipient gets a short sealed notice that an old email could
// not be delivered, and the sender gets a delivery notice from the front
// server only if the front server's own Authentication-Results field shows
// that the envelope sender is genuine. Notices to forged senders are spam
// sent from the owner's server; a silent loss leaves the recipient none
// the wiser. The notice avoids both.

// frontTrace is what the topmost Received field, which the front mail
// server adds itself (RFC 5321, section 4.4), tells about a message.
type frontTrace struct {
	at time.Time // when the front server received it; zero if unreadable
	id string    // the front server's queue id ("id" clause)
	by string    // the front server's name ("by" clause)
}

// readFrontTrace reads the topmost Received field of a message.
func readFrontTrace(h smtpd.Header) frontTrace {
	var t frontTrace
	v, ok := h.Get("received")
	if !ok {
		return t
	}
	return parseTrace(v)
}

// maxFrontIDs bounds the Received fields frontQueueIDs reads: a filter
// that takes a message and gives it back adds two.
const maxFrontIDs = 4

// frontQueueIDs returns the queue ids the front server gave the message,
// the newest first. A front server that hands queued messages to a content
// filter (Postfix content_filter, as with Amavis) queues them again
// afterwards under a new id, while its policy check and milter saw the
// first one. A Received field is followed to the one below it only if it
// says that the message came from the front server itself, from a loopback
// address; what the sender wrote lies below the first other client.
func frontQueueIDs(h smtpd.Header) []string {
	var ids []string
	for i, v := range h.All("received") {
		if i == maxFrontIDs {
			break
		}
		if t := parseTrace(v); t.id != "" {
			ids = append(ids, t.id)
		}
		if !fromLoopback(v) {
			break
		}
	}
	return ids
}

// frontClient returns the client the front server took the message from:
// the first in its Received fields that is not the front server itself
// (frontQueueIDs). Its policy check counts a message for that client only
// at the end of data, and does not ask then about a message with several
// recipients where the office is asked only about its own domains, so
// such a message is counted when it comes over LMTP. Invalid if the front
// server's fields name no other client.
func frontClient(h smtpd.Header) netip.Addr {
	for i, v := range h.All("received") {
		if i == maxFrontIDs {
			break
		}
		if ip := traceClient(v); !ip.IsLoopback() {
			return ip
		}
	}
	return netip.Addr{}
}

// fromLoopback reports whether a Received field names a loopback address
// as the client.
func fromLoopback(v []byte) bool { return traceClient(v).IsLoopback() }

// traceClient returns the address of the client a Received field names:
// "from name (host [192.0.2.1]) by ...". The first comment holds it; a
// mail server never lets the client's greeting open one.
func traceClient(v []byte) netip.Addr {
	i := bytes.IndexByte(v, '(')
	if i < 0 {
		return netip.Addr{}
	}
	comment := v[i+1:]
	if j := bytes.IndexByte(comment, ')'); j >= 0 {
		comment = comment[:j]
	}
	open := bytes.LastIndexByte(comment, '[')
	if open < 0 {
		return netip.Addr{}
	}
	addr, _, ok := strings.Cut(string(comment[open+1:]), "]")
	if !ok {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(strings.TrimPrefix(addr, "IPv6:"))
	return ip.Unmap()
}

// parseTrace reads one Received field.
func parseTrace(v []byte) frontTrace {
	var t frontTrace
	clauses := v
	if i := bytes.LastIndexByte(v, ';'); i >= 0 {
		clauses = v[:i]
		date := strings.Join(strings.Fields(string(v[i+1:])), " ")
		if at, err := mail.ParseDate(date); err == nil {
			t.at = at
		}
	}
	tokens := strings.Fields(string(stripComments(clauses)))
	for i := 0; i+1 < len(tokens); i++ {
		switch strings.ToLower(tokens[i]) {
		case "by":
			if t.by == "" {
				t.by = strings.ToLower(tokens[i+1])
			}
		case "id":
			if id := tokens[i+1]; t.id == "" && len(id) <= 64 && isQueueIDText(id) {
				t.id = id
			}
		}
	}
	return t
}

// age returns how long the front server has held the message, 0 if that
// is unknown.
func (t frontTrace) age(now time.Time) time.Duration {
	if t.at.IsZero() || t.at.After(now) {
		return 0
	}
	return now.Sub(t.at)
}

func isQueueIDText(id string) bool {
	if id == "" {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// stripComments replaces the comments of a structured header field (RFC
// 5322, section 3.2.2), which may nest, by a space; quoted strings are
// kept whole.
func stripComments(v []byte) []byte {
	out := make([]byte, 0, len(v))
	depth, quoted := 0, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '\\' && (quoted || depth > 0) && i+1 < len(v):
			if depth == 0 {
				out = append(out, c, v[i+1])
			}
			i++
		case quoted:
			out = append(out, c)
			if c == '"' {
				quoted = false
			}
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			if depth--; depth == 0 {
				out = append(out, ' ')
			}
		case depth > 0:
		case c == '"':
			quoted = true
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// authResult is one result of an Authentication-Results field (RFC 8601):
// a method, its result and its properties ("smtp.mailfrom", ...), all
// in lower case but the property values.
type authResult struct {
	method, result string
	props          map[string]string
}

// parseAuthResults reads an Authentication-Results field: the authserv-id
// and the results.
func parseAuthResults(v []byte) (servID string, results []authResult) {
	parts := splitOutsideQuotes(string(stripComments(v)), ';')
	if len(parts) == 0 {
		return "", nil
	}
	if head := strings.Fields(parts[0]); len(head) > 0 {
		servID = strings.ToLower(unquote(head[0]))
	}
	for _, p := range parts[1:] {
		tokens := splitOutsideQuotes(joinEquals(p), ' ', '\t', '\r', '\n')
		if len(tokens) == 0 {
			continue
		}
		method, result, ok := strings.Cut(tokens[0], "=")
		if !ok {
			continue
		}
		if m, _, versioned := strings.Cut(method, "/"); versioned {
			method = m
		}
		r := authResult{method: strings.ToLower(method), result: strings.ToLower(unquote(result)), props: map[string]string{}}
		for _, t := range tokens[1:] {
			if k, val, ok := strings.Cut(t, "="); ok && strings.Contains(k, ".") {
				r.props[strings.ToLower(k)] = unquote(val)
			}
		}
		results = append(results, r)
	}
	return servID, results
}

// splitOutsideQuotes splits s at the separators that are not inside a
// quoted string, dropping empty parts.
func splitOutsideQuotes(s string, seps ...byte) []string {
	var out []string
	quoted, start := false, 0
	flush := func(end int) {
		if part := strings.TrimSpace(s[start:end]); part != "" {
			out = append(out, part)
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && quoted:
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && bytes.IndexByte(seps, c) >= 0:
			flush(i)
			start = i + 1
		}
	}
	flush(len(s))
	return out
}

// joinEquals removes white space around "=" and "." outside quoted
// strings, which RFC 8601 allows, so that each method and property is one
// token.
func joinEquals(s string) string {
	var b strings.Builder
	quoted := false
	var prev byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			quoted = !quoted
		}
		if !quoted && (c == ' ' || c == '\t') {
			j := i
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j < len(s) && (s[j] == '=' || s[j] == '.' || s[j] == '/') || prev == '=' || prev == '.' || prev == '/' {
				i = j - 1
				continue
			}
		}
		b.WriteByte(c)
		prev = c
	}
	return b.String()
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var b strings.Builder
		for i := 1; i < len(s)-1; i++ {
			if s[i] == '\\' && i+1 < len(s)-1 {
				i++
			}
			b.WriteByte(s[i])
		}
		return b.String()
	}
	return s
}

// domainOf returns the domain of an address or a domain, in lower case,
// without angle brackets or a final dot.
func domainOf(v string) string {
	v = strings.Trim(strings.TrimSpace(v), "<>")
	if i := strings.LastIndexByte(v, '@'); i >= 0 {
		v = v[i+1:]
	}
	return strings.TrimSuffix(strings.ToLower(v), ".")
}

// senderAuthenticated reports whether the front mail server's own
// Authentication-Results field shows that the envelope sender is genuine:
// SPF passed with an smtp.mailfrom in the domain of the envelope sender.
// A notice goes to the envelope sender, and only SPF authenticates it:
// DMARC and DKIM vouch for the From field, and a message signed by one
// domain can be replayed with any envelope sender. Only a field with the
// configured authserv-id counts, and only if the message holds exactly
// one: a second one was added by someone else. Without a configured
// authserv-id no sender counts as authenticated.
func (o *Office) senderAuthenticated(h smtpd.Header, from smtpd.Path) bool {
	id := strings.ToLower(o.om.cfg.AuthServID)
	if id == "" || from.Null || from.Postmaster {
		return false
	}
	domain := domainOf(from.Domain)
	if domain == "" {
		return false
	}
	var results []authResult
	n := 0
	for _, v := range h.All("authentication-results") {
		if sid, res := parseAuthResults(v); sid == id {
			n++
			results = res
		}
	}
	if n != 1 {
		return false
	}
	for _, r := range results {
		if r.method == "spf" && r.result == "pass" && domainOf(r.props["smtp.mailfrom"]) == domain {
			return true
		}
	}
	return false
}

// finalFailure ends a message the front server has queued for too long
// and that met a temporary failure for a DearPost address: the recipient
// gets a notice, and the sender a delivery notice from the front server
// only if it is authenticated (see senderAuthenticated). why is the last
// temporary failure.
func (o *Office) finalFailure(ctx context.Context, to string, from smtpd.Path, h smtpd.Header, digest []byte, why smtpd.Reply) smtpd.Reply {
	authenticated := o.senderAuthenticated(h, from)
	o.storeNotice(ctx, to, from, authenticated, digest)
	if !authenticated {
		return smtpd.Discarded(why)
	}
	status := "5.4.7" // delivery time expired (RFC 3463)
	if len(why.Status) > 1 && why.Status[0] == '4' {
		status = "5" + why.Status[1:]
	}
	return smtpd.Reply{Code: 554, Status: status, Text: "Not delivered within " + queuedTooLongText + ": " + why.Text}
}

// queuedTooLongText names queuedTooLong in replies.
const queuedTooLongText = "3 days"

// storeNotice leaves the recipient a sealed notice that an old email from
// the sender could not be delivered, without the message. It names only
// what SPF authenticates: the domain of the reverse-path if authenticated
// is set, else nothing, and never the From field. Notices are bounded
// per address and day, stored once per message, and kept outside the
// share of old email: they are tiny, and a full share is often why the
// message could not be delivered.
func (o *Office) storeNotice(ctx context.Context, to string, from smtpd.Path, authenticated bool, digest []byte) {
	now := o.cfg.Now()
	mailFrom := string(dearpost.SanitizeHeaderText([]byte(from.Address())))
	rec, err := o.mailboxRecord(ctx, to)
	if err != nil {
		return
	}
	to = rec.Address
	person := o.person(ctx, to)
	id := mac(o.sec.oldEmailID, []byte("undelivered"), []byte(person), []byte(mailFrom), digest)[:dearpost.EnvelopeIDSize]
	shown := "" // from an unknown sender
	if authenticated {
		shown = dearpost.OldEmail{MailFrom: mailFrom}.SenderDomain()
	}
	seen := mac(o.sec.delivered, id)[:16]
	if done, err := o.store.OldEmailDelivered(ctx, seen, now); err != nil || done {
		return
	}
	// At most noticesPerDay in any 24 hours; a notice that is not stored
	// after all does not count.
	noticeKey := keyedName(o.sec.memory, "notice", person)
	event, ok, _ := o.om.notices.take(noticeKey, noticesPerDay, now)
	if !ok {
		return
	}
	stored := false
	defer func() {
		if !stored {
			o.om.notices.give(noticeKey, event)
		}
	}()
	wctx, cancel := context.WithTimeout(ctx, sealMemoryWait)
	defer cancel()
	select {
	case o.om.sealers <- struct{}{}:
	case <-wctx.Done():
		return
	}
	bundle, err := o.lastResortBundle(ctx, rec)
	if err != nil {
		<-o.om.sealers
		return
	}
	env, err := dearpost.SealOldEmail(dearpost.SealOldEmailOptions{
		Mail: dearpost.OldEmail{
			To:          to,
			Received:    uint64(now.Unix()) / 60 * 60,
			MailFrom:    shown,
			Undelivered: true,
		},
		EnvelopeID: id,
		OfficeKey:  o.key,
		Recipient:  bundle.Record,
		Prekeys:    bundle.Prekeys,
		Now:        now,
	})
	<-o.om.sealers
	if err != nil {
		o.log.Warn("seal old email notice", "err", err)
		return
	}
	// The notice is small and checked only against the whole cache.
	err = o.putOldEmail(ctx, rec, env, now, store.Quota{})
	if err != nil {
		if !errors.Is(err, store.ErrCacheFull) && !errors.Is(err, errNoDevices) {
			o.log.Warn("store old email notice", "err", err)
		}
		return
	}
	stored = true
	if err := o.store.MarkOldEmailDelivered(ctx, seen, now.Add(deliveredFor)); err != nil {
		o.log.Warn("remember old email notice", "err", err)
	}
}
