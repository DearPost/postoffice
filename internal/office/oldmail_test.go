package office

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// ----- a small SMTP and LMTP client for tests -----

type dialog struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func dialMail(t *testing.T, addr string) *dialog {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	t.Cleanup(func() { c.Close() })
	d := &dialog{t: t, c: c, r: bufio.NewReader(c)}
	if code, text := d.reply(); code != 220 {
		t.Fatalf("greeting %d %s", code, text)
	}
	return d
}

func (d *dialog) reply() (int, string) {
	d.t.Helper()
	var lines []string
	for {
		line, err := d.r.ReadString('\n')
		if err != nil {
			d.t.Fatalf("read reply: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 4 {
			d.t.Fatalf("bad reply line %q", line)
		}
		lines = append(lines, line[4:])
		if line[3] != '-' {
			code, _ := strconv.Atoi(line[:3])
			return code, strings.Join(lines, "\n")
		}
	}
}

func (d *dialog) cmd(line string, want int) string {
	d.t.Helper()
	if _, err := d.c.Write([]byte(line + "\r\n")); err != nil {
		d.t.Fatal(err)
	}
	code, text := d.reply()
	if code != want {
		d.t.Fatalf("%s: got %d %s, want %d", line, code, text, want)
	}
	return text
}

// send runs one transaction. It returns the replies after DATA: one per
// accepted recipient over LMTP, one over SMTP.
func (d *dialog) send(from string, rcpts []string, msg string, lmtp bool) []string {
	d.t.Helper()
	d.cmd("MAIL FROM:<"+from+">", 250)
	accepted := 0
	for _, r := range rcpts {
		d.cmd("RCPT TO:<"+r+">", 250)
		accepted++
	}
	d.cmd("DATA", 354)
	d.c.Write([]byte(strings.ReplaceAll(strings.TrimSuffix(msg, "\n"), "\n", "\r\n") + "\r\n.\r\n"))
	n := 1
	if lmtp {
		n = accepted
	}
	var out []string
	for i := 0; i < n; i++ {
		code, text := d.reply()
		out = append(out, strconv.Itoa(code)+" "+text)
	}
	return out
}

func (w *world) startReceiver(domain string, mode smtpd.Mode, tlsCfg *tls.Config) string {
	w.t.Helper()
	o := w.offices[domain]
	cfg := smtpd.Config{
		Mode:     mode,
		Hostname: domain,
		TLS:      tlsCfg,
		Backend:  o.OldMailBackend(),
		Memory:   o.om.memory,
		Now:      w.clk.Now,
	}
	if mode == smtpd.LMTP {
		cfg.Trusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	}
	srv, err := smtpd.NewServer(cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		w.t.Fatal(err)
	}
	go srv.Serve(ln)
	w.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})
	return ln.Addr().String()
}

const friendMessage = `From: Friend <friend@example.org>
To: anna@b.test
Subject: Hello
Message-ID: <1@example.org>

Dear Anna,
I write from my ordinary address.
`

// openOldEmail fetches the inbox and opens every old email in it.
func openOldEmail(t *testing.T, c *client.Client) []dearpost.OldEmail {
	t.Helper()
	ctx := context.Background()
	items, err := c.Inbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := c.OfficeKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []dearpost.OldEmail
	for _, it := range items {
		if it.Envelope == nil || it.Envelope.Kind != dearpost.EnvelopeKindOldEmail {
			continue
		}
		if it.ReportTag != nil {
			t.Error("old email carries a report tag")
		}
		if _, err := c.Device.Open(*it.Envelope); err == nil {
			t.Error("old email opens as a letter")
		}
		m, err := c.Device.OpenOldEmail(*it.Envelope, keys[0])
		for _, key := range keys[1:] {
			if err != nil {
				m, err = c.Device.OpenOldEmail(*it.Envelope, key)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	if len(items) > 0 {
		if err := c.Ack(ctx, items...); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestOldEmailOverLMTP(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	// The same message twice (a retry after a lost reply) is stored once.
	for i := 0; i < 2; i++ {
		if r := d.send("friend@example.org", []string{"anna@b.test"}, friendMessage, true); !strings.HasPrefix(r[0], "250 2.0.0") {
			t.Fatalf("delivery: %v", r)
		}
	}
	mails := openOldEmail(t, anna)
	if len(mails) != 1 {
		t.Fatalf("%d old emails", len(mails))
	}
	m := mails[0]
	if m.To != "anna@b.test" || m.MailFrom != "friend@example.org" || m.From != "Friend <friend@example.org>" || m.Office != "b.test" {
		t.Fatalf("fields %+v", m)
	}
	msg := string(m.Message)
	if !strings.HasPrefix(msg, "Return-Path: <friend@example.org>\r\nReceived: from front.b.test by b.test with LMTP;") ||
		!strings.HasSuffix(msg, "Dear Anna,\r\nI write from my ordinary address.\r\n") {
		t.Fatalf("message %q", msg)
	}
	if strings.Contains(msg, "127.0.0.1") {
		t.Fatal("the client IP is in the message")
	}
	if m.Received%60 != 0 {
		t.Fatal("receipt time is not rounded to the minute")
	}
	// A different message from the same sender is a new old email.
	d.send("friend@example.org", []string{"anna@b.test"}, friendMessage+"P.S.\n", true)
	if n := len(openOldEmail(t, anna)); n != 1 {
		t.Fatalf("%d old emails after the second message", n)
	}
}

func TestOldEmailRefusals(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	anna := w.user("anna@b.test")
	boris := w.user("boris@b.test")
	if _, err := boris.PutSettings(ctx, false, "ru", 1); err != nil {
		t.Fatal(err)
	}
	// Over SMTP the sender's own server is on the line: recipients are
	// refused at RCPT time, where the refusal reaches the sender.
	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	d.cmd("MAIL FROM:<friend@example.org>", 250)
	d.cmd("RCPT TO:<absent@b.test>", 550)
	d.cmd("RCPT TO:<anna@other.test>", 550)
	d.cmd("RCPT TO:<postmaster@b.test>", 550) // no postmaster here: the front server keeps it
	text := d.cmd("RCPT TO:<Boris@B.test>", 550)
	// In English: the page the link opens is in Russian.
	if !strings.HasPrefix(text, "5.7.1 boris@b.test receives letters only through DearPost") {
		t.Fatalf("refusal %q", text)
	}
	link := text[strings.Index(text, "https://"):]
	link = strings.ReplaceAll(link, "\n5.7.1 ", "")
	if !strings.HasPrefix(link, dearpost.InviteLinkBase+"?lang=ru#") {
		t.Fatalf("link %q", link)
	}
	inv, err := dearpost.ParseInvitationLink(link)
	if err != nil || inv.Address != "boris@b.test" || string(inv.IdentityFingerprint) != string(boris.Device.Identity.Public().Fingerprint()) || inv.Token != nil {
		t.Fatalf("invitation %+v %v", inv, err)
	}
	d.cmd("RSET", 250)
	d.cmd("MAIL FROM:<bounces+123@em.sendgrid.net>", 250)
	d.cmd("RCPT TO:<anna@b.test>", 550)
	d.cmd("RSET", 250)
	d.cmd("MAIL FROM:<anna@b.test>", 250)
	if text := d.cmd("RCPT TO:<anna@b.test>", 550); !strings.Contains(text, "forged") {
		t.Fatalf("forged sender: %q", text)
	}
	d.cmd("RSET", 250)
	d.cmd("MAIL FROM:<>", 250)
	if text := d.cmd("RCPT TO:<anna@b.test>", 550); !strings.HasPrefix(text, "5.7.1 Automatic") {
		t.Fatalf("null sender: %q", text)
	}
	d.cmd("RSET", 250)

	// Regression: over LMTP a refusal at RCPT made the front server
	// write a notice, often to a forged sender. The front server has
	// accepted the message already and checked the recipients during its
	// own session (section 12.7). Every
	// recipient is taken at RCPT time, and whatever is refused at DATA is
	// dropped with its reason, never bounced: a refusal would make the
	// front server write a notice, often to a forged sender.
	l := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	l.cmd("LHLO front.b.test", 250)
	r := l.send("friend@example.org", []string{"absent@b.test", "anna@other.test", "postmaster@b.test", "Boris@B.test", "anna@b.test"}, "From: <friend@example.org>\nSubject: hi\n\nhello", true)
	// Recipients that are not DearPost addresses were routed here by
	// mistake: the front server keeps their mail.
	for i, want := range []string{"", "", "", "boris@b.test receives letters only through DearPost", "Delivered"} {
		prefix := "250 2.0.0 Not delivered: " + want
		switch want {
		case "":
			prefix = "451 4.3.0 Not a DearPost address"
		case "Delivered":
			prefix = "250 2.0.0 Delivered"
		}
		if !strings.HasPrefix(r[i], prefix) {
			t.Fatalf("recipient %d: %q", i, r[i])
		}
	}
	for _, from := range []string{"bounces+123@em.sendgrid.net", "anna@b.test", ""} {
		if r := l.send(from, []string{"anna@b.test"}, "From: <friend@example.org>\nSubject: x\n\nhi", true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered") {
			t.Fatalf("sender %q: %v", from, r)
		}
	}
	bulk := "List-Unsubscribe: <mailto:u@example.org>\nSubject: News\n\nSale!"
	if r := l.send("news@example.org", []string{"anna@b.test"}, bulk, true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered: This address takes letters from people only") {
		t.Fatalf("bulk: %v", r)
	}
	auto := "Auto-Submitted: auto-replied\nSubject: Out of office\n\nAway."
	if r := l.send("friend@example.org", []string{"anna@b.test"}, auto, true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered") {
		t.Fatalf("auto reply: %v", r)
	}
	// Old email turned off after the front server's RCPT is dropped too.
	if _, err := anna.PutSettings(ctx, false, "en", 1); err != nil {
		t.Fatal(err)
	}
	if r := l.send("friend@example.org", []string{"anna@b.test"}, "From: <friend@example.org>\nSubject: x\n\nhi", true); !strings.Contains(r[0], "Not delivered: anna@b.test receives letters only through DearPost") {
		t.Fatalf("after settings change: %v", r)
	}
	if n := len(openOldEmail(t, anna)); n != 1 {
		t.Fatalf("%d messages delivered, want the one", n)
	}
	// Over SMTP the sender's own server is still on the line: the content
	// is refused, so the sender learns of it.
	w.user("cora@b.test")
	if r := d.send("news@example.org", []string{"cora@b.test"}, bulk, false); !strings.HasPrefix(r[0], "550 5.7.1 This address takes letters from people only") {
		t.Fatalf("smtp: %v", r)
	}
}

func TestPostmasterRouting(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	pm := w.user("holder@b.test")
	w.offices["b.test"].om.cfg.Postmaster = "holder@b.test"
	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	// Complaint reports are automatic mail, but the postmaster takes them.
	report := "Content-Type: multipart/report; report-type=feedback-report\nSubject: Abuse report\n\nreport"
	if r := d.send("fbl@example.org", []string{"abuse@b.test", "Postmaster"}, report, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("postmaster: %v", r)
	}
	if n := len(openOldEmail(t, pm)); n != 1 {
		t.Fatalf("%d messages for the postmaster", n)
	}
	d.cmd("MAIL FROM:<x@example.org>", 250)
	d.cmd("RCPT TO:<x@other.test>", 550) // no relaying
}

func selfSignedTLS(t *testing.T, host string) *tls.Config {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func TestOldEmailOverSMTPWithTLS(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, selfSignedTLS(t, "b.test")))
	d.cmd("EHLO mail.example.org", 250)
	d.cmd("STARTTLS", 220)
	tc := tls.Client(d.c, &tls.Config{ServerName: "b.test", InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	d.c, d.r = tc, bufio.NewReader(tc)
	d.cmd("EHLO mail.example.org", 250)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, friendMessage, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("delivery: %v", r)
	}
	mails := openOldEmail(t, anna)
	if len(mails) != 1 || !strings.Contains(string(mails[0].Message), "by b.test with ESMTPS;") {
		t.Fatalf("mails %+v", mails)
	}
}

func TestOldEmailCacheAndExpiry(t *testing.T) {
	w := newWorld(t, 256<<10, "b.test")
	ctx := context.Background()
	anna := w.user("anna@b.test")
	o := w.offices["b.test"]
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	// Old email may take only a quarter of the cache.
	big := "From: <friend@example.org>\nSubject: photos\n\n" + strings.Repeat("x", 60<<10)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, big, true); !strings.HasPrefix(r[0], "452 4.3.1") {
		t.Fatalf("over quota: %v", r)
	}
	if r := d.send("friend@example.org", []string{"anna@b.test"}, friendMessage, true); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("delivery: %v", r)
	}
	// It is charged to all old email together, which holds a quarter.
	if _, n, err := o.store.Charged(ctx, "", store.OldEmailParty, false); err != nil || n == 0 || n != charged(t, o) {
		t.Fatalf("old email charged %d of %d, %v", n, charged(t, o), err)
	}
	// Nobody picks it up: after 3 days it is deleted and nobody gets a
	// return (section 12.6).
	w.clk.Advance(defaultOldEmailTTL - time.Minute)
	o.Sweep(ctx)
	if used, _ := o.store.CacheUsed(ctx); used == 0 {
		t.Fatal("old email deleted too early")
	}
	w.clk.Advance(2 * time.Minute)
	o.Sweep(ctx)
	if used, _ := o.store.CacheUsed(ctx); used != 0 {
		t.Fatalf("cache holds %d bytes", used)
	}
	items, err := anna.Inbox(ctx)
	if err != nil || len(items) != 0 {
		t.Fatalf("inbox %v %v", items, err)
	}
	if due, _ := o.store.DueReturns(ctx, w.clk.Now(), 10); len(due) != 0 {
		t.Fatal("a return was queued for old email")
	}
}

func TestPolicyAndSocketmap(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	w.user("anna@b.test")
	boris := w.user("boris@b.test")
	if _, err := boris.PutSettings(ctx, false, "en", 1); err != nil {
		t.Fatal(err)
	}
	o := w.offices["b.test"]
	policy := o.PolicyHandler()
	ask := func(sender, rcpt, client string) string {
		return policy(ctx, map[string]string{
			"request": "smtpd_access_policy", "protocol_state": "RCPT",
			"sender": sender, "recipient": rcpt, "client_address": client,
		})
	}
	if a := ask("friend@example.org", "anna@b.test", "192.0.2.1"); a != "DUNNO" {
		t.Fatalf("accepted address: %q", a)
	}
	if a := ask("friend@example.org", "owner@other.test", "192.0.2.1"); a != "DUNNO" {
		t.Fatalf("other domain: %q", a)
	}
	if a := ask("friend@example.org", "postmaster@b.test", "192.0.2.1"); a != "DUNNO" {
		t.Fatalf("postmaster: %q", a)
	}
	a := ask("friend@example.org", "boris@b.test", "192.0.2.1")
	if !regexp.MustCompile(`^550 5\.7\.1 boris@b\.test receives letters only through DearPost, .* for free in DearPost: https://dearpost\.app/invite\?lang=en#[A-Za-z0-9_-]+$`).MatchString(a) {
		t.Fatalf("refusal: %q", a)
	}
	if a := ask("friend@example.org", "absent@b.test", "192.0.2.1"); !strings.HasPrefix(a, "550 5.1.1") {
		t.Fatalf("unknown: %q", a)
	}
	// A client that tries many unknown addresses is told to wait, for
	// every address, so it cannot tell which exist.
	for i := 0; i < 25; i++ {
		ask("x@example.org", "guess"+strconv.Itoa(i)+"@b.test", "198.51.100.7")
	}
	if a := ask("x@example.org", "anna@b.test", "198.51.100.7"); !strings.HasPrefix(a, "450 4.7.1") {
		t.Fatalf("harvesting network: %q", a)
	}
	if a := ask("friend@example.org", "anna@b.test", "192.0.2.1"); a != "DUNNO" {
		t.Fatalf("other network: %q", a)
	}
	if a := policy(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": "DATA", "recipient": "boris@b.test"}); a != "DUNNO" {
		t.Fatalf("DATA state: %q", a)
	}

	o.om.cfg.LMTPNextHop = "lmtp:inet:127.0.0.1:2424"
	sm := o.SocketmapHandler()
	for _, c := range []struct{ name, key, status, value string }{
		{"recipient", "anna@b.test", "OK", "dearpost"},
		{"recipient", "boris@b.test", "OK", "dearpost"},
		{"transport", "Anna@B.test", "OK", "lmtp:inet:127.0.0.1:2424"},
		{"recipient", "absent@b.test", "NOTFOUND", ""},
		{"recipient", "@b.test", "NOTFOUND", ""},
		{"transport", "b.test", "NOTFOUND", ""},
		{"recipient", "anna@other.test", "NOTFOUND", ""},
		{"virtual", "anna@b.test", "PERM", "unknown map"},
	} {
		if s, v := sm(ctx, c.name, c.key); s != c.status || v != c.value {
			t.Errorf("%s %s: %s %q", c.name, c.key, s, v)
		}
	}
}

func TestMixedDomainHasNoOldEmail(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	o := w.offices["b.test"]
	o.om.cfg.Domains = nil // b.test keeps its MX at another provider
	anna := w.user("anna@b.test")
	_, resp, err := anna.Settings(ctx)
	if err != nil || resp.OldEmailHere {
		t.Fatalf("settings %+v %v", resp, err)
	}
	if a := o.PolicyHandler()(ctx, map[string]string{"protocol_state": "RCPT", "recipient": "anna@b.test", "sender": "f@example.org"}); a != "DUNNO" {
		t.Fatalf("policy %q", a)
	}
}

func TestSettings(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	anna := w.user("anna@b.test")
	s, resp, err := anna.Settings(ctx)
	if err != nil || !s.OldEmail || s.Language != "en" || s.Version != 0 || !resp.OldEmailHere {
		t.Fatalf("defaults %+v %+v %v", s, resp, err)
	}
	if _, err := anna.PutSettings(ctx, false, "ru", 1); err != nil {
		t.Fatal(err)
	}
	s, _, err = anna.Settings(ctx)
	if err != nil || s.OldEmail || s.Language != "ru" || s.Version != 1 {
		t.Fatalf("stored %+v %v", s, err)
	}
	if _, err := anna.PutSettings(ctx, true, "ru", 1); !client.IsCode(err, dearpost.ErrCodeConflict) {
		t.Fatalf("same version, other content: %v", err)
	}
	if _, err := anna.PutSettings(ctx, true, "ru", 3); !client.IsCode(err, dearpost.ErrCodeConflict) {
		t.Fatalf("skipped version: %v", err)
	}
	if _, err := anna.PutSettings(ctx, true, "русский", 2); err == nil {
		t.Fatal("bad language tag accepted")
	}
	if _, err := anna.PutSettings(ctx, true, "en", 2); err != nil {
		t.Fatal(err)
	}
	// Settings signed for another address are refused.
	bob := w.user("bob@b.test")
	other := dearpost.AddressSettings{Address: "anna@b.test", Version: 3, OldEmail: false, Language: "en"}
	other.Sign(bob.Device.ID, bob.Device.Key)
	if status, e := signedCall(bob, "PUT", "/v0/settings", other); status != 403 || e.Error != dearpost.ErrCodeForbidden {
		t.Fatalf("foreign settings: %d %+v", status, e)
	}
}

// signedDo sends any object as a request signed by the client's device.
func signedCall(c *client.Client, method, path string, in any) (int, dearpost.ErrorResponse) {
	body := dearpost.MustMarshal(in)
	req, err := http.NewRequest(method, c.Base+path, bytes.NewReader(body))
	if err != nil {
		panic(err)
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		panic(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var e dearpost.ErrorResponse
	dearpost.Unmarshal(data, &e)
	return resp.StatusCode, e
}

func TestOldEmailKindOnlyFromOffice(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	env, err := alice.Send(ctx, "bob@b.test", "Hello", client.SendOptions{})
	if err != nil {
		t.Fatal(err)
	}
	env.Kind = dearpost.EnvelopeKindOldEmail
	env.EnvelopeID = make([]byte, dearpost.EnvelopeIDSize)
	if err := alice.Post(ctx, env); !client.IsCode(err, dearpost.ErrCodeBadRequest) {
		t.Fatalf("client old email: %v", err)
	}
	body := dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: "alice@a.test", SHA256: sumOf(env)})
	// Another post office hands over only role mail for its service
	// address (section 12.10): from a person, old email is refused.
	resp, _, err := w.offices["a.test"].fed.do(ctx, "b.test", "POST", "/v0/federation/envelopes", "a.test", body)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("federated old email: %v %v", resp, err)
	}
}

// Regression: old email used to take a one-time prekey of every device for
// every message, so anonymous senders emptied the stock. It is sealed to
// the last-resort prekey (section 12.5).
func TestOldEmailTakesNoOneTimePrekeys(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	anna := w.user("anna@b.test")
	o := w.offices["b.test"]
	before, _ := o.store.OneTimeCount(ctx, anna.Device.ID)
	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO spam.example", 250)
	// More than anna's stock, and what one network may send her an hour.
	const n = 20
	if before >= n {
		t.Fatalf("%d prekeys in stock", before)
	}
	for i := range n {
		msg := "From: x <x@example.org>\nSubject: " + strconv.Itoa(i) + "\n\nhello " + strconv.Itoa(i) + "\n"
		if r := d.send("x@example.org", []string{"anna@b.test"}, msg, false); !strings.HasPrefix(r[0], "250") {
			t.Fatalf("message %d: %v", i, r)
		}
	}
	if after, _ := o.store.OneTimeCount(ctx, anna.Device.ID); after != before {
		t.Fatalf("one-time prekeys %d -> %d", before, after)
	}
	if got := len(openOldEmail(t, anna)); got != n {
		t.Fatalf("%d old emails open", got)
	}
}

// Regression: mail from a served domain whose ordinary email lives at
// another provider was refused as forged. Only domains whose old email
// comes here, and that send none, are known not to send ordinary email.
func TestMixedDomainSenderIsNotForged(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	o := w.offices["b.test"]
	w.user("anna@b.test")
	o.cfg.Domains = append(o.cfg.Domains, "mixed.test") // envelopes only
	to, _ := smtpd.ParseAddress("anna@b.test")
	for _, c := range []struct {
		from  string
		own   []string
		code  int
		forge bool
	}{
		{"bob@mixed.test", nil, 250, false},
		{"bob@b.test", nil, 550, true},
		{"bob@b.test", []string{"b.test"}, 250, false},
		{"friend@example.org", nil, 250, false},
	} {
		o.om.cfg.OwnSenders = c.own
		from, _ := smtpd.ParseAddress(c.from)
		res := o.decideRcpt(ctx, from, to, 0, roomCheck{})
		if res.reply.Code != c.code || strings.Contains(res.reply.Text, "forged") != c.forge {
			t.Errorf("%s %v: %d %s", c.from, c.own, res.reply.Code, res.reply.Text)
		}
	}
}

// A message retried by its sending server after a lost reply is delivered
// once, also after the recipient took the first copy.
func TestOldEmailRetryDeliveredOnce(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	o := w.offices["b.test"]
	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, friendMessage, false); !strings.HasPrefix(r[0], "250") {
		t.Fatal(r)
	}
	if n := len(openOldEmail(t, anna)); n != 1 {
		t.Fatalf("%d old emails", n)
	}
	if r := d.send("friend@example.org", []string{"anna@b.test"}, friendMessage, false); !strings.HasPrefix(r[0], "250") {
		t.Fatal(r)
	}
	if n := len(openOldEmail(t, anna)); n != 0 {
		t.Fatalf("the retry was delivered again: %d", n)
	}
	// After a day the message is forgotten.
	w.clk.Advance(deliveredFor + time.Minute)
	o.Sweep(context.Background())
	d.send("friend@example.org", []string{"anna@b.test"}, friendMessage, false)
	if n := len(openOldEmail(t, anna)); n != 1 {
		t.Fatalf("%d old emails a day later", n)
	}
}

// Temporary limits are checked at RCPT time, so one recipient over its
// limit does not make the whole message fail for the others.
func TestOldEmailLimitsAtRcpt(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	bob := w.user("bob@b.test")
	o := w.offices["b.test"]
	o.om.cfg.AddressBytes = 40 << 10
	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	big := "From: <friend@example.org>\nSubject: photos\n\n" + strings.Repeat("x", 20<<10)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, big, false); !strings.HasPrefix(r[0], "250") {
		t.Fatal(r)
	}
	// Anna's share is full now: she is refused for a while, Bob is not.
	d.cmd("MAIL FROM:<friend@example.org> SIZE=2000", 250)
	if text := d.cmd("RCPT TO:<anna@b.test>", 452); !strings.HasPrefix(text, "4.2.2") {
		t.Fatalf("anna: %q", text)
	}
	d.cmd("RCPT TO:<bob@b.test>", 250)
	d.cmd("DATA", 354)
	d.c.Write([]byte("From: <friend@example.org>\r\nSubject: hi\r\n\r\nhi\r\n.\r\n"))
	if code, text := d.reply(); code != 250 {
		t.Fatalf("data: %d %s", code, text)
	}
	if n := len(openOldEmail(t, bob)); n != 1 {
		t.Fatalf("bob: %d", n)
	}
	if n := len(openOldEmail(t, anna)); n != 1 {
		t.Fatalf("anna: %d", n)
	}
	// A declared size over the limit is refused before the message comes.
	d.cmd("MAIL FROM:<friend@example.org> SIZE=2000", 250)
	o.om.cfg.MaxMessageBytes = 1000
	if text := d.cmd("RCPT TO:<bob@b.test>", 552); !strings.HasPrefix(text, "5.3.4") {
		t.Fatalf("size: %q", text)
	}
	d.cmd("RSET", 250)
	o.om.cfg.MaxMessageBytes = defaultOldMailMessage
	// Role addresses and DearPost addresses go in separate messages.
	o.om.cfg.Postmaster = "bob@b.test"
	d.cmd("MAIL FROM:<friend@example.org>", 250)
	d.cmd("RCPT TO:<postmaster@b.test>", 250)
	if text := d.cmd("RCPT TO:<anna@b.test>", 452); !strings.HasPrefix(text, "4.5.3") {
		t.Fatalf("mixed: %q", text)
	}
	d.cmd("RSET", 250)
}

// One client network may send only so much old email in three days.
func TestOldEmailNetworkBytes(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	bob := w.user("bob@b.test")
	o := w.offices["b.test"]
	o.om.cfg.NetworkBytes = 60 << 10
	d := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	d.cmd("EHLO mx.example.org", 250)
	big := "From: <friend@example.org>\nSubject: photos\n\n" + strings.Repeat("x", 25<<10)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, big, false); !strings.HasPrefix(r[0], "250") {
		t.Fatal(r)
	}
	d.cmd("MAIL FROM:<friend@example.org> SIZE=10000", 250)
	if text := d.cmd("RCPT TO:<bob@b.test>", 451); !strings.HasPrefix(text, "4.7.1") {
		t.Fatalf("network: %q", text)
	}
	d.cmd("RSET", 250)
	w.clk.Advance(dayWindow)
	d.cmd("MAIL FROM:<friend@example.org> SIZE=10000", 250)
	d.cmd("RCPT TO:<bob@b.test>", 451)
	d.cmd("RSET", 250)
	w.clk.Advance(defaultOldEmailTTL - dayWindow + time.Hour)
	bob.UploadPrekeys(context.Background(), 1, true)
	if r := d.send("friend@example.org", []string{"bob@b.test"}, big, false); !strings.HasPrefix(r[0], "250") {
		t.Fatalf("once the first has expired: %v", r)
	}
}

// Sealing takes its memory from a budget of its own, apart from the
// messages being received, and only once a sealer is free.
func TestOldEmailSealingMemory(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	ctx := context.Background()
	from, _ := smtpd.ParseAddress("friend@example.org")
	anna := o.targetOf(ctx, "anna@b.test")
	raw := []byte("From: <friend@example.org>\r\nSubject: hi\r\n\r\n" + strings.Repeat("x", 100<<10))
	o.om.memory = smtpd.NewBudget(0) // receiving has nothing left
	o.om.sealMemory = smtpd.NewBudget(200 << 10)
	if r := o.deliverOldEmail(ctx, anna, from, nil, raw, make([]byte, 32), arrival{}); r.Code != 452 || r.Status != "4.3.1" {
		t.Fatalf("over the budget: %v", r)
	}
	o.om.sealMemory = smtpd.NewBudget(1 << 20)
	if r := o.deliverOldEmail(ctx, anna, from, nil, raw, make([]byte, 32), arrival{}); r.Code != 250 {
		t.Fatalf("within the budget: %v", r)
	}
	if o.om.sealMemory.Available() != 1<<20 {
		t.Fatal("sealing memory not given back")
	}
	// Messages waiting for a sealer hold no sealing memory.
	for range cap(o.om.sealers) {
		o.om.sealers <- struct{}{}
	}
	done := make(chan smtpd.Reply)
	go func() {
		done <- o.deliverOldEmail(ctx, anna, from, nil, append(raw, 'y'), make([]byte, 32), arrival{})
	}()
	time.Sleep(100 * time.Millisecond)
	if o.om.sealMemory.Available() != 1<<20 {
		t.Fatal("a waiting message took sealing memory")
	}
	for range cap(o.om.sealers) {
		<-o.om.sealers
	}
	if r := <-done; r.Code != 250 {
		t.Fatalf("after the wait: %v", r)
	}
}

// The configuration must hold one message of the largest size, both to
// receive it and to seal it.
func TestOldMailMemoryFloor(t *testing.T) {
	for _, c := range []struct {
		recv, seal int64
		ok         bool
	}{
		{1<<20 + traceBytes, sealMemory(1<<20 + traceBytes), true},
		{1 << 20, sealMemory(1<<20 + traceBytes), false},
		{1<<20 + traceBytes, sealMemory(1 << 20), false},
	} {
		_, err := newOldMail(OldMailConfig{MaxMessageBytes: 1 << 20, Memory: smtpd.NewBudget(c.recv), SealMemory: smtpd.NewBudget(c.seal)}, nil)
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestPolicySizeAndEndOfMessage(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	w.user("anna@b.test")
	o := w.offices["b.test"]
	o.om.cfg.NetworkBytes = 110 << 10
	policy := o.PolicyHandler()
	ask := func(state, rcpt, size, count string) string {
		return policy(ctx, map[string]string{
			"request": "smtpd_access_policy", "protocol_state": state, "instance": "1a2b.3c", "queue_id": "4QP1",
			"sender": "friend@example.org", "recipient": rcpt, "client_address": "192.0.2.1",
			"size": size, "recipient_count": count,
		})
	}
	if a := ask("RCPT", "anna@b.test", strconv.Itoa(defaultOldMailMessage+1), "0"); !strings.HasPrefix(a, "552 5.3.4") {
		t.Fatalf("declared size: %q", a)
	}
	if a := ask("RCPT", "anna@b.test", "0", "0"); a != "DUNNO" {
		t.Fatalf("rcpt: %q", a)
	}
	// The real size counts against the client network at the end of data.
	if a := ask("END-OF-MESSAGE", "", strconv.Itoa(90<<10), "1"); a != "DUNNO" {
		t.Fatalf("end of message: %q", a)
	}
	if a := ask("RCPT", "anna@b.test", strconv.Itoa(20<<10), "0"); !strings.HasPrefix(a, "451 4.7.1") {
		t.Fatalf("network bytes: %q", a)
	}
	// A message with recipients of the front server too is never refused
	// at the end of data: its other recipients are not ours.
	o.om.cfg.NetworkBytes = 1 << 30
	o.om.cfg.MaxMessageBytes = 10
	ask("RCPT", "anna@b.test", "0", "0")
	ask("RCPT", "owner@other.test", "0", "0")
	if a := ask("END-OF-MESSAGE", "", "100", "2"); a != "DUNNO" {
		t.Fatalf("mixed message: %q", a)
	}
	// With DearPost recipients only it is refused, also when the front
	// server counts its recipients differently from us: one given twice,
	// or one refused by a later restriction.
	before, _ := o.om.holds.held("anna@b.test", w.clk.Now())
	ask("RCPT", "anna@b.test", "0", "0")
	ask("RCPT", "anna@b.test", "0", "0")
	if a := ask("END-OF-MESSAGE", "", "100", "1"); !strings.HasPrefix(a, "552 5.3.4") {
		t.Fatalf("too big: %q", a)
	}
	if after, _ := o.om.holds.held("anna@b.test", w.clk.Now()); after != before {
		t.Fatalf("a refused message keeps room: %d, was %d", after, before)
	}
}

// Room is reserved at the end of a message, with its real size, until the
// front server hands it over by LMTP, so that messages admitted at the
// same time cannot together take more than there is. RCPT reserves
// nothing.
func TestRoomReservedAtEndOfMessage(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	w.user("anna@b.test")
	o := w.offices["b.test"]
	o.om.cfg.AddressBytes = 100 << 10
	policy := o.PolicyHandler()
	ask := func(state, instance, queue, size string) string {
		return policy(ctx, map[string]string{
			"request": "smtpd_access_policy", "protocol_state": state, "instance": instance, "queue_id": queue,
			"sender": "friend@example.org", "recipient": "anna@b.test", "client_address": "192.0.2.1",
			"size": size, "recipient_count": "1",
		})
	}
	size := strconv.Itoa(50 << 10)
	for _, inst := range []string{"m1", "m2"} {
		if a := ask("RCPT", inst, "", size); a != "DUNNO" {
			t.Fatalf("rcpt %s: %q", inst, a)
		}
	}
	if mine, _ := o.om.holds.held("anna@b.test", w.clk.Now()); mine != 0 {
		t.Fatalf("RCPT reserved %d", mine)
	}
	if a := ask("END-OF-MESSAGE", "m1", "4AbC1", size); a != "DUNNO" {
		t.Fatalf("end: %q", a)
	}
	if a := ask("END-OF-MESSAGE", "m2", "4AbC2", size); !strings.HasPrefix(a, "452 4.2.2") {
		t.Fatalf("second while the first holds the room: %q", a)
	}
	// The front server hands the first message over: it uses its own room.
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	msg := frontReceived(w, "4AbC1", time.Minute) + "From: <friend@example.org>\nSubject: photos\n\n" + strings.Repeat("x", 50<<10-300)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, msg, true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
		t.Fatalf("delivery: %v", r)
	}
	if mine, _ := o.om.holds.held("anna@b.test", w.clk.Now()); mine != 0 {
		t.Fatalf("room still held: %d", mine)
	}
	// Over SMTP nothing is held at RCPT: the room is checked at DATA,
	// under the address's lock.
	o.om.cfg.AddressBytes = 240 << 10
	s1 := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	s1.cmd("EHLO mx.example.org", 250)
	s2 := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	s2.cmd("EHLO mx2.example.org", 250)
	body := "From: <friend@example.org>\nSubject: big\n\n" + strings.Repeat("y", 100<<10)
	s1.cmd("MAIL FROM:<friend@example.org> SIZE="+strconv.Itoa(100<<10), 250)
	s1.cmd("RCPT TO:<anna@b.test>", 250)
	s2.cmd("MAIL FROM:<friend2@example.org> SIZE="+strconv.Itoa(100<<10), 250)
	s2.cmd("RCPT TO:<anna@b.test>", 250)
	s1.cmd("DATA", 354)
	s1.c.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n") + "\r\n.\r\n"))
	if code, text := s1.reply(); code != 250 {
		t.Fatalf("first: %d %s", code, text)
	}
	s2.cmd("DATA", 354)
	s2.c.Write([]byte(strings.ReplaceAll(body+"z", "\n", "\r\n") + "\r\n.\r\n"))
	if code, text := s2.reply(); code != 452 {
		t.Fatalf("second without room: %d %s", code, text)
	}
}

// frontReceived is the Received field a front Postfix adds to a message
// it received age ago, with its queue id.
func frontReceived(w *world, queueID string, age time.Duration) string {
	return "Received: from mx.example.org (mx.example.org [192.0.2.1])\n\tby front.b.test (Postfix) with ESMTPS id " + queueID +
		"\n\tfor <anna@b.test>; " + w.clk.Now().Add(-age).Format(time.RFC1123Z) + " (UTC)\n"
}

// A message the front server has queued for 3 days ends instead of being
// deferred again (section 12.7): the recipient gets a notice, and the
// front server writes no notice to a sender that may be forged.
func TestQueuedTooLongEnds(t *testing.T) {
	w := newWorld(t, 256<<10, "b.test")
	anna := w.user("anna@b.test")
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	big := "From: Friend <friend@example.org>\nSubject: photos\n\n" + strings.Repeat("x", 60<<10)
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "Q1", time.Hour)+big, true); !strings.HasPrefix(r[0], "452 4.3.1") {
		t.Fatalf("fresh: %v", r)
	}
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "Q1", 71*time.Hour)+big, true); !strings.HasPrefix(r[0], "452 4.3.1") {
		t.Fatalf("queued less than 3 days: %v", r)
	}
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "Q1", 73*time.Hour)+big, true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered: Mailbox cache full") {
		t.Fatalf("queued 3 days: %v", r)
	}
	notes := openOldEmail(t, anna)
	if len(notes) != 1 || !notes[0].Undelivered || len(notes[0].Message) != 0 || notes[0].MailFrom != "" || notes[0].From != "" {
		t.Fatalf("notice: %+v", notes)
	}
	for _, v := range []string{"", "Received: by x; not a date\n", "Received: by x; " + w.clk.Now().Add(48*time.Hour).Format(time.RFC1123Z) + "\n"} {
		if r := d.send("friend@example.org", []string{"anna@b.test"}, v+big, true); !strings.HasPrefix(r[0], "452 4.3.1") {
			t.Fatalf("%q: %v", v, r)
		}
	}
}

// With the front server's authserv-id configured, a message it could not
// hand over for 3 days is bounced to a sender its Authentication-Results
// field shows genuine, and dropped otherwise; the recipient gets a notice
// either way, once per message and a bounded number a day.
func TestQueuedTooLongBouncesOnlyAuthenticated(t *testing.T) {
	w := newWorld(t, 256<<10, "b.test")
	anna := w.user("anna@b.test")
	o := w.offices["b.test"]
	o.om.cfg.AuthServID = "front.b.test"
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	big := "From: <friend@example.org>\nSubject: photos\n\n" + strings.Repeat("x", 60<<10)
	old := frontReceived(w, "Q2", 80*time.Hour)
	for i, c := range []struct {
		from, ar, want string
	}{
		{"friend@example.org", "Authentication-Results: front.b.test;\n\tspf=pass (sender SPF authorized) smtp.mailfrom=friend@example.org\n", "554 5.3.1"},
		// DMARC or DKIM alone vouches for the From field, not for the
		// envelope sender the notice would go to.
		{"friend@mail.example.org", "Authentication-Results: front.b.test; dkim=pass header.d=example.org;\n\tdmarc=pass (policy=reject) header.from=example.org\n", "250 2.0.0 Not delivered"},
		{"friend@example.org", "Authentication-Results: front.b.test; spf=pass smtp.mailfrom=other@example.net\n", "250 2.0.0 Not delivered"},
		{"friend@example.org", "Authentication-Results: front.b.test; spf=softfail smtp.mailfrom=friend@example.org\n", "250 2.0.0 Not delivered"},
		{"friend@example.org", "Authentication-Results: mx.attacker.test; spf=pass smtp.mailfrom=friend@example.org\n", "250 2.0.0 Not delivered"},
		{"friend@example.org", "Authentication-Results: front.b.test; spf=pass smtp.mailfrom=friend@example.org\nAuthentication-Results: front.b.test; none\n", "250 2.0.0 Not delivered"},
		{"friend@example.org", "", "250 2.0.0 Not delivered"},
	} {
		r := d.send(c.from, []string{"anna@b.test"}, old+c.ar+big+strconv.Itoa(i), true)
		if !strings.HasPrefix(r[0], c.want) {
			t.Errorf("case %d: %v, want %q", i, r, c.want)
		}
	}
	if notes := openOldEmail(t, anna); len(notes) != 7 {
		t.Fatalf("%d notices", len(notes))
	}
	// The same message again leaves no second notice; past the daily
	// bound none are left.
	d.send("friend@example.org", []string{"anna@b.test"}, old+big+"6", true)
	for i := 0; i < noticesPerDay; i++ {
		d.send("friend@example.org", []string{"anna@b.test"}, old+big+"n"+strconv.Itoa(i), true)
	}
	if notes := openOldEmail(t, anna); len(notes) != noticesPerDay-7 {
		t.Fatalf("%d more notices", len(notes))
	}
	// Without the authserv-id nothing is bounced.
	o.om.cfg.AuthServID = ""
	if r := d.send("friend@example.org", []string{"anna@b.test"}, old+"Authentication-Results: front.b.test; spf=pass smtp.mailfrom=friend@example.org\n"+big+"x", true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered") {
		t.Fatalf("no authserv-id: %v", r)
	}
}

func TestRefusalKeepsLinkWhole(t *testing.T) {
	for _, n := range []int{100, 300, 470, 600} {
		link := "https://dearpost.app/invite#" + strings.Repeat("A", n)
		text := refusalText("anna@b.test", link)
		if !strings.HasSuffix(text, link) || len(text) > maxRefusalText && text != link {
			t.Fatalf("link of %d: %q", n, text)
		}
		action := string(smtpd.FormatPolicyAction(smtpd.PolicyReply(smtpd.Reply{Code: 550, Status: "5.7.1", Text: text})))
		if len(text) <= maxRefusalText && !strings.Contains(action, link) {
			t.Fatalf("policy action cut the link of %d", n)
		}
	}
}

// The milter refuses, before the front server queues the message, what
// LMTP would otherwise have to drop, when every recipient is a DearPost
// address; a message for a mailbox of the front server too goes on.
func TestMilterDecisions(t *testing.T) {
	w := newWorld(t, 256<<10, "b.test")
	ctx := context.Background()
	w.user("anna@b.test")
	w.user("cora@b.test")
	boris := w.user("boris@b.test")
	if _, err := boris.PutSettings(ctx, false, "en", 1); err != nil {
		t.Fatal(err)
	}
	o := w.offices["b.test"]
	path := func(s string) smtpd.Path {
		p, err := smtpd.ParseAddress(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	msg := func(header string, size int64, rcpts ...string) *smtpd.MilterMessage {
		m := &smtpd.MilterMessage{From: path("friend@example.org"), Header: []byte(header), Size: size}
		for _, r := range rcpts {
			m.Rcpts = append(m.Rcpts, path(r))
		}
		return m
	}
	plain := "Subject: hi\r\nFrom: Friend <friend@example.org>\r\n"
	bulk := "List-Unsubscribe: <mailto:u@example.org>\r\nSubject: News\r\n"
	for _, c := range []struct {
		name string
		m    *smtpd.MilterMessage
		want string // reply prefix; "" goes on
	}{
		{"plain", msg(plain, 1000, "anna@b.test"), ""},
		{"bulk", msg(bulk, 1000, "anna@b.test", "cora@b.test"), "550 5.7.1 This address takes letters from people only"},
		{"bulk with a front mailbox", msg(bulk, 1000, "anna@b.test", "owner@other.test"), ""},
		{"too big", msg(plain, defaultOldMailMessage+1, "anna@b.test"), "552 5.3.4"},
		{"old email off", msg(plain, 1000, "boris@b.test"), "550 5.7.1 boris@b.test receives letters only through DearPost"},
		{"off for one of two", msg(plain, 1000, "boris@b.test", "anna@b.test"), ""},
		{"no room", msg(plain, 100<<10, "anna@b.test"), "452 4.3.1"},
		{"header too large", msg("X-Big: "+strings.Repeat("y", maxHeaderField)+"\r\n", maxHeaderField+100, "anna@b.test"), "552 5.3.4 Message header too large"},
	} {
		r := o.milterEnd(ctx, c.m)
		got := ""
		if r.Code != 0 {
			got = r.String()
		}
		if c.want == "" && got != "" || !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// A refused message gives back the room reserved for it at the end of
	// data, and only its own; an admitted one goes on.
	policy := o.PolicyHandler()
	admit := func(inst, queue string) {
		for _, state := range []string{"RCPT", "END-OF-MESSAGE"} {
			if a := policy(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": state, "instance": inst, "queue_id": queue,
				"sender": "friend@example.org", "recipient": "anna@b.test", "client_address": "192.0.2.1", "size": "1000"}); a != "DUNNO" {
				t.Fatalf("%s: %q", state, a)
			}
		}
	}
	admit("x1", "QA1")
	admit("x2", "QA2")
	mine, _ := o.om.holds.held("anna@b.test", w.clk.Now())
	if mine != 2*(1000+envelopeOverhead) {
		t.Fatalf("held %d", mine)
	}
	refused := msg(bulk, 1000, "anna@b.test")
	refused.QueueID = "QA2"
	if r := o.milterEnd(ctx, refused); r.Code != 550 {
		t.Fatalf("bulk: %v", r)
	}
	if mine, _ := o.om.holds.held("anna@b.test", w.clk.Now()); mine != 1000+envelopeOverhead {
		t.Fatalf("after a refusal: %d held", mine)
	}
	kept := msg(plain, 1000, "anna@b.test")
	kept.QueueID = "QA1"
	if r := o.milterEnd(ctx, kept); r.Code != 0 || !o.om.admitted.has(keyedName(o.sec.memory, "queue", "QA1"), "anna@b.test", w.clk.Now()) {
		t.Fatalf("admitted message: %v", r)
	}
	// An aborted message gives its room back too.
	o.MilterAbort()("QA1")
	if mine, _ := o.om.holds.held("anna@b.test", w.clk.Now()); mine != 0 {
		t.Fatalf("after an abort: %d held", mine)
	}
}
