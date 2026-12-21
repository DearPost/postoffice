package office

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Repeats and reused ids (PROTOCOL.md, section 13.3).

// A second envelope with the same recipient and id but other bytes was
// answered "stored" for a recipient who did not block its sender (the
// store found the item and stopped) and checked and charged for one who
// did: at a full share the sender learned who blocked it. Both now go the
// same way.
func TestReusedIDTellsNoBlock(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 4<<20, "a.test", "b.test")
	for _, home := range []string{"b.test", "a.test"} { // local sender, remote sender
		p := home[:1]
		s := w.user("sender@" + home)
		blocker := w.user("blocker" + p + "@b.test")
		w.user("control" + p + "@b.test")
		w.user("sink" + p + "@b.test")
		if err := blocker.Block(ctx, "sender@"+home); err != nil {
			t.Fatal(err)
		}
		x := sealFor(t, s, "blocker"+p+"@b.test", "hello")
		y := sealFor(t, s, "control"+p+"@b.test", "hello")
		if a, b := postStatus(t, s, x), postStatus(t, s, y); a != 202 || b != 202 {
			t.Fatalf("%s: first sends %d %d", home, a, b)
		}
		fillShare(t, s, "sink"+p+"@b.test")
		x2 := sealWithID(t, s, "blocker"+p+"@b.test", "hello again, a little longer", x.EnvelopeID)
		y2 := sealWithID(t, s, "control"+p+"@b.test", "hello again, a little longer", y.EnvelopeID)
		a, b := postStatus(t, s, x2), postStatus(t, s, y2)
		if a != b {
			t.Errorf("%s sender: an envelope reusing the id tells a block: blocker %d, control %d", home, a, b)
		}
		if b != http.StatusServiceUnavailable {
			t.Errorf("%s sender: another envelope at a full share: %d, want 503 like any new envelope", home, b)
		}
	}
}

// A sending post office puts a delivery tag of the day into each first
// letter it passes on, so an honest retry after midnight came in another
// body and was not a repeat: at a full share a blocked sender got 503 and
// anyone else 202. A repeat is now named by the envelope alone.
func TestMidnightRetryTellsNoBlock(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 4<<20, "a.test", "b.test")
	s := w.user("sender@a.test")
	blocker := w.user("blocker@b.test")
	w.user("control@b.test")
	w.user("sink@b.test")
	if err := blocker.Block(ctx, "sender@a.test"); err != nil {
		t.Fatal(err)
	}
	// To 30 minutes before a midnight, never back: the clock starts at
	// the wall clock's time, which may be later than that already.
	now := w.clk.Now().UTC()
	midnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
	ahead := midnight.Sub(now) - 30*time.Minute
	if ahead < 0 {
		ahead += 24 * time.Hour
	}
	w.clk.Advance(ahead)
	x := sealFor(t, s, "blocker@b.test", "hello")
	y := sealFor(t, s, "control@b.test", "hello")
	if a, b := postStatus(t, s, x), postStatus(t, s, y); a != 202 || b != 202 {
		t.Fatalf("first sends %d %d", a, b)
	}
	fillShare(t, s, "sink@b.test")
	w.clk.Advance(time.Hour) // past midnight: new delivery tags
	a, b := postStatus(t, s, x), postStatus(t, s, y)
	if a != 202 || b != 202 {
		t.Errorf("byte-for-byte retries after midnight at a full share: blocker %d, control %d, want 202 both", a, b)
	}
}

// Identical posts at the same moment all passed the repeat check: for a
// recipient who blocked the sender each was charged, for anyone else the
// store kept one. They now go one at a time, and the later ones get the
// first one's answer.
func TestConcurrentRepeatsTellNoBlock(t *testing.T) {
	ctx := context.Background()
	run := func(block bool) (ok, full, delivered int) {
		w := newWorld(t, 4<<20, "b.test")
		s := w.user("sender@b.test")
		r := w.user("rcpt@b.test")
		sink := w.user("sink@b.test")
		if block {
			if err := r.Block(ctx, "sender@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		fillShare(t, s, "sink@b.test")
		// Free room for fewer letters of 6 KiB than there are copies, so
		// that charging each identical post would run out.
		freeLargest(t, w.offices["b.test"], sink)
		env := sealFor(t, s, "rcpt@b.test", strings.Repeat("y", 6<<10))
		var mu sync.Mutex
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < uploadsPerSender; i++ { // as many as one sender may upload at once
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				st := 202
				if err := s.Post(ctx, env); err != nil {
					var ae *client.APIError
					if !asAPIError(err, &ae) {
						t.Error(err)
						return
					}
					st = ae.Status
				}
				mu.Lock()
				defer mu.Unlock()
				switch st {
				case 202:
					ok++
				case 503:
					full++
				}
			}()
		}
		close(start)
		wg.Wait()
		in, err := r.Inbox(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return ok, full, len(in)
	}
	bOK, bFull, _ := run(true)
	cOK, cFull, delivered := run(false)
	if bOK != uploadsPerSender || cOK != uploadsPerSender || bFull != 0 || cFull != 0 {
		t.Errorf("%d identical posts at once: blocker 202=%d 503=%d, control 202=%d 503=%d; want all accepted", uploadsPerSender, bOK, bFull, cOK, cFull)
	}
	if delivered != 1 {
		t.Errorf("the control got %d copies, want 1", delivered)
	}
}

type recordedWriter struct {
	status int
	header http.Header
	body   strings.Builder
}

func newRecordedWriter() *recordedWriter { return &recordedWriter{header: http.Header{}} }

func (r *recordedWriter) Header() http.Header { return r.header }
func (r *recordedWriter) WriteHeader(s int) {
	if r.status == 0 {
		r.status = s
	}
}
func (r *recordedWriter) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	return r.body.Write(b)
}

// First letters in flight (PROTOCOL.md, section 13.2).

// Two letters to the same new recipient at once: the one that counted the
// recipient failed later and gave the slot back while the other had been
// taken, so a sender could reach more new recipients than its budget.
func TestFailedLetterKeepsRecipientTakenMeanwhile(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	o := w.offices["b.test"]
	w.user("sender@b.test")
	next := 0
	letter := func() (bool, func(bool)) {
		_, settle, ok := o.admitLetter(httptest.NewRecorder(), ctx, envelopeSender{address: "sender@b.test", person: "sender@b.test"}, "v"+strconv.Itoa(next)+"@b.test")
		return ok, settle
	}
	for ; next < 19; next++ { // 19 of 20
		ok, settle := letter()
		if !ok {
			t.Fatal("budget")
		}
		settle(true)
	}
	taken := 19
	for round := 0; round < 10; round++ {
		okA, settleA := letter() // counts the recipient
		okB, settleB := letter() // same recipient, in flight
		if !okA || !okB {
			break
		}
		settleB(true)  // B is taken
		settleA(false) // A fails later
		next++
		taken++
	}
	if taken > 20 {
		t.Errorf("%d first letters to distinct recipients taken, budget 20", taken)
	}
}

// End to end at one post office: a letter too large for the sender's
// share and a small one to the same new recipient, posted at once.
func TestConcurrentFailedFirstLettersLocal(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 8<<20, "b.test")
	s := w.user("sender@b.test")
	big := strings.Repeat("z", 512<<10) // above the sender's share alone
	small := 0
	for i := 0; i < 40; i++ {
		v := "victim" + strconv.Itoa(i) + "@b.test"
		w.user(v)
		a, b := sealFor(t, s, v, big), sealFor(t, s, v, "hi")
		var wg sync.WaitGroup
		var errB error
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; s.Post(ctx, a) }()
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(time.Duration(i%20) * 500 * time.Microsecond)
			errB = s.Post(ctx, b)
		}()
		close(start)
		wg.Wait()
		if errB == nil {
			small++
		}
	}
	if small > 20 {
		t.Errorf("%d first letters to distinct new recipients taken, budget 20", small)
	}
}

// Recipients abroad: the failing letter held the slot for a federation
// round trip, and every small letter got through.
func TestConcurrentFailedFirstLettersRemote(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 8<<20, "a.test", "b.test")
	s := w.user("sender@a.test")
	w.setTap(func(domain string, r *http.Request, body []byte) {
		if domain == "b.test" && r.URL.Path == "/v0/federation/envelopes" {
			time.Sleep(50 * time.Millisecond)
		}
	})
	big := strings.Repeat("z", 512<<10) // above the sender's share there
	small := 0
	for i := 0; i < 30; i++ {
		v := "victim" + strconv.Itoa(i) + "@b.test"
		w.user(v)
		a, b := sealFor(t, s, v, big), sealFor(t, s, v, "hi")
		var wg sync.WaitGroup
		var errB error
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; s.Post(ctx, a) }()
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(25 * time.Millisecond)
			errB = s.Post(ctx, b)
		}()
		close(start)
		wg.Wait()
		if errB == nil {
			small++
		}
		w.clk.Advance(time.Minute)
	}
	if small != 20 {
		t.Errorf("%d first letters abroad to distinct new recipients taken, want the budget, 20", small)
	}
}

// A person's own lookups of missing addresses (PROTOCOL.md, section 13.5).

// Misses were taken before the other post office answered and held during
// the round trip: a few letters at once to existing addresses abroad got
// 429 with a wait of hours.
func TestOwnLettersInFlightDoNotWait(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	s := w.user("sender@a.test")
	var envs []dearpost.Envelope
	for i := 0; i < uploadsPerSender; i++ { // as many as one sender may upload at once
		to := "friend" + strconv.Itoa(i) + "@b.test"
		w.user(to)
		envs = append(envs, sealFor(t, s, to, "hi"))
	}
	w.setTap(func(domain string, r *http.Request, body []byte) {
		if domain == "b.test" && r.URL.Path == "/v0/federation/envelopes" {
			time.Sleep(400 * time.Millisecond)
		}
	})
	sts := make([]int, len(envs))
	var wg sync.WaitGroup
	for i, env := range envs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sts[i] = postStatus(t, s, env)
		}()
	}
	wg.Wait()
	for i, st := range sts {
		if st != http.StatusAccepted {
			t.Errorf("letter %d of %d at once to existing addresses abroad: %d", i, len(envs), st)
		}
	}
}

// Misses were counted across all post offices: three typos at one locked
// the person out of every other for hours.
func TestOwnMissesPerPostOffice(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test", "c.test")
	s := w.user("sender@a.test")
	w.user("friend@c.test")
	for i := 0; i < writerMissesBurst; i++ {
		if _, err := s.Lookup(ctx, "typo"+strconv.Itoa(i)+"@b.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Fatalf("typo %d: %v", i, err)
		}
	}
	if _, err := s.Lookup(ctx, "typo9@b.test"); !isCode(err, dearpost.ErrCodeRateLimited) {
		t.Errorf("a miss past the burst at the same post office: %v, want rate-limited", err)
	}
	if _, err := s.Lookup(ctx, "friend@c.test"); err != nil {
		t.Errorf("an existing address at another post office after misses at b.test: %v", err)
	}
}

// Only an answer no-such-address counts; misses in flight at once pass
// the limit by less than the requests one person may have in flight.
func TestOwnMissesCountedOnAnswer(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	s := w.user("sender@a.test")
	w.user("friend@b.test")
	w.setTap(func(domain string, r *http.Request, body []byte) {
		if domain == "b.test" {
			time.Sleep(100 * time.Millisecond)
		}
	})
	var mu sync.Mutex
	missing, limited := 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 3*ownRequestsInFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Lookup(ctx, "absent"+strconv.Itoa(i)+"@b.test")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case isCode(err, dearpost.ErrCodeNoSuchAddress):
				missing++
			case isCode(err, dearpost.ErrCodeRateLimited):
				limited++
			default:
				t.Errorf("lookup: %v", err)
			}
		}()
	}
	wg.Wait()
	if missing >= writerMissesBurst+ownRequestsInFlight {
		t.Errorf("%d misses answered at once, limit %d plus fewer than %d in flight", missing, writerMissesBurst, ownRequestsInFlight)
	}
	// Once the limit is spent, requests to that post office wait, for
	// existing addresses too, so the answers tell nothing.
	w.setTap(nil)
	for _, a := range []string{"nobody-else@b.test", "friend@b.test"} {
		if _, err := s.Lookup(ctx, a); !isCode(err, dearpost.ErrCodeRateLimited) {
			t.Errorf("%s after the limit: %v", a, err)
		}
	}
}

// Handing items over (PROTOCOL.md, section 8.2).

// A letter passed directly to a connected device skipped the cache and so
// the sender's share: at a full share a new letter told whether its
// recipient was online. Letters are now stored first, and a connected
// device gets them from the cache.
func TestPresenceAtFullShare(t *testing.T) {
	w := newWorld(t, 4<<20, "b.test")
	s := w.user("sender@b.test")
	online := w.user("online@b.test")
	w.user("offline@b.test")
	w.user("sink@b.test")
	st := ackStream(t, online)
	defer st.Close()
	fillShare(t, s, "sink@b.test")
	a := postStatus(t, s, sealFor(t, s, "online@b.test", "hello there"))
	b := postStatus(t, s, sealFor(t, s, "offline@b.test", "hello there"))
	if a != b {
		t.Errorf("a new letter at a full share tells presence: online %d, offline %d", a, b)
	}
}

// Old email checks its room before it is handed over, so a recipient with
// a device online gets the same answer as one without.
func TestOldEmailRoomTellsNoPresence(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	online := w.user("online@b.test")
	w.user("offline@b.test")
	st := ackStream(t, online)
	defer st.Close()
	o := w.offices["b.test"]
	o.om.cfg.AddressBytes = 1 // no room for any message
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	msg := frontReceived(w, "QPRESENCE1", time.Minute) + "From: <friend@sender.example>\nSubject: hi\n\nhello\n"
	r := d.send("friend@sender.example", []string{"online@b.test", "offline@b.test"}, msg, true)
	if len(r) != 2 || r[0] != r[1] || !strings.HasPrefix(r[0], "4") {
		t.Errorf("replies for an online and an offline recipient: %q", r)
	}
}

// ackStream opens a stream for c and acknowledges what it gets.
func ackStream(t *testing.T, c *client.Client) *client.Stream {
	t.Helper()
	ctx := context.Background()
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			m, err := st.Next(ctx)
			if err != nil {
				return
			}
			if m.Item != nil {
				st.Ack(ctx, *m.Item)
			}
		}
	}()
	return st
}

// The front server asks the socketmap about every recipient it does not
// know; it refused mail for postmaster@ and abuse@ although the post
// office takes it for its postmaster (section 12.7).
func TestSocketmapKnowsRoleAddresses(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	w.user("anna@b.test")
	o := w.offices["b.test"]
	o.om.cfg.LMTPNextHop = "lmtp:inet:127.0.0.1:2424"
	sm := o.SocketmapHandler()
	for _, key := range []string{"postmaster@b.test", "Abuse@B.test"} {
		if s, v := sm(ctx, "recipient", key); s != "NOTFOUND" {
			t.Errorf("%s without a postmaster: %s %q", key, s, v)
		}
	}
	o.om.cfg.Postmaster = "anna@b.test"
	for _, c := range []struct{ name, key, status, value string }{
		{"recipient", "postmaster@b.test", "OK", "dearpost"},
		{"recipient", "Abuse@B.test", "OK", "dearpost"},
		{"transport", "noc@b.test", "OK", "lmtp:inet:127.0.0.1:2424"},
		{"recipient", "postmaster@other.test", "NOTFOUND", ""},
		{"recipient", "absent@b.test", "NOTFOUND", ""},
	} {
		if s, v := sm(ctx, c.name, c.key); s != c.status || v != c.value {
			t.Errorf("%s %s: %s %q, want %s %q", c.name, c.key, s, v, c.status, c.value)
		}
	}
}

// Header lines too long (section 12.7).

// A field name longer than 998 characters, which Postfix folds over LMTP
// by default, cut the header section short for the post office, so that
// List-* fields the front server's filters saw counted as body: mass mail
// got through. A header line longer than RFC 5322 allows is now refused,
// over LMTP and SMTP and by the milter alike.
func TestLongHeaderLineRefused(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	anna := w.user("anna@b.test")
	o := w.offices["b.test"]
	name := "X-" + strings.Repeat("a", 1200)
	folded := name[:smtpd.MaxLineLength] + "\n " + name[smtpd.MaxLineLength:] + ": 1\n" // as Postfix passes it on
	bulk := "From: <news@news.example>\nSubject: newsletter\n" + folded +
		"List-Unsubscribe: <mailto:unsub@news.example>\nPrecedence: bulk\n\nBuy now\n"
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	msg := frontReceived(w, "QLONG1", time.Minute) + bulk
	if r := d.send("news@news.example", []string{"anna@b.test"}, msg, true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered") {
		t.Errorf("folded long field name over LMTP: %v", r)
	}
	long := "From: <friend@example.org>\nSubject: " + strings.Repeat("s", 1000) + "\n\nhello\n"
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "QLONG2", time.Minute)+long, true); !strings.HasPrefix(r[0], "250 2.0.0 Not delivered: Message header line longer") {
		t.Errorf("long field over LMTP: %v", r)
	}
	s := dialMail(t, w.startReceiver("b.test", smtpd.SMTP, nil))
	s.cmd("EHLO mx.example.org", 250)
	if r := s.send("friend@example.org", []string{"anna@b.test"}, long, false); !strings.HasPrefix(r[0], "550 5.6.0") {
		t.Errorf("long field over SMTP: %v", r)
	}
	to, err := smtpd.ParseAddress("anna@b.test")
	if err != nil {
		t.Fatal(err)
	}
	m := &smtpd.MilterMessage{From: smtpd.ParseSender("friend@example.org"), Rcpts: []smtpd.Path{to},
		Header: []byte("Subject: " + strings.Repeat("s", 1000) + "\r\nFrom: <friend@example.org>\r\n"), Size: 2000}
	if r := o.milterEnd(ctx, m); r.Code != 550 || r.Status != "5.6.0" {
		t.Errorf("long field at the milter: %v", r)
	}
	// Lines up to 998 characters, and long lines in the body, are fine.
	ok := "From: <friend@example.org>\nSubject: " + strings.Repeat("s", 998-len("Subject: ")) + "\n\n" + strings.Repeat("b", 5000) + "\n"
	if r := d.send("friend@example.org", []string{"anna@b.test"}, frontReceived(w, "QLONG3", time.Minute)+ok, true); !strings.HasPrefix(r[0], "250 2.0.0 Delivered") {
		t.Errorf("a line of 998 characters: %v", r)
	}
	if got := openOldEmail(t, anna); len(got) != 1 {
		t.Errorf("%d messages delivered, want 1", len(got))
	}
}
