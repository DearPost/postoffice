package office

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Shares and blocks (PROTOCOL.md, section 13.4).

// sealMany claims prekeys once and seals n letters with them, as a client
// that writes several letters at once does.
func sealMany(t *testing.T, c *client.Client, to, body string, n int, id []byte) []dearpost.Envelope {
	t.Helper()
	b, err := c.Claim(context.Background(), to)
	if err != nil {
		t.Fatal(err)
	}
	var out []dearpost.Envelope
	for i := 0; i < n; i++ {
		env, err := dearpost.Seal(dearpost.SealOptions{
			Letter:     dearpost.Letter{Type: dearpost.LetterTypeLetter, From: c.Device.Address, To: to, Written: uint64(c.Now().Unix()) / 60 * 60, Body: body + strconv.Itoa(i)},
			SenderCert: c.Device.Cert,
			SenderKey:  c.Device.Key,
			Recipient:  b.Record,
			Prekeys:    b.Prekeys,
			Now:        c.Now(),
			EnvelopeID: id,
		})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, env)
	}
	return out
}

// side opens a second connection to an office's database, for reading
// what it holds.
func side(t *testing.T, o *testOffice) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(o.cfg.DataDir, "postoffice.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// storedBytes returns the bytes of items the cache holds for devices.
func storedBytes(t *testing.T, o *testOffice) int64 {
	t.Helper()
	n, err := o.store.CacheUsed(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// freeLargest ends the charge of the largest small letter that waits for
// c, one that fillShare sealed after its large letters, as its expiry
// would, which makes room in its sender's share: a letter taken by its
// recipient stays charged until it expires. The charges of a party are
// kept by the hour they end in; the letter's comes off every party charged
// at that hour with as many bytes: its sender's, its domain's and the
// whole cache's, and in a few tests a share already filled before.
func freeLargest(t *testing.T, o *testOffice, c *client.Client) {
	t.Helper()
	db := side(t, o)
	var charge, expires int64
	if err := db.QueryRow(`SELECT charge, expires FROM items WHERE address = ? AND kind = 'envelope' AND state = 1 AND size < 65536 ORDER BY size DESC LIMIT 1`, c.Device.Address).Scan(&charge, &expires); err != nil {
		t.Fatalf("nothing to free: %v", err)
	}
	res, err := db.Exec(`UPDATE cache_charges SET bytes = bytes - ?1, items = items - 1
		WHERE bytes >= ?1 AND until = (SELECT MIN(until) FROM cache_charges WHERE until >= ?2)`, charge, expires)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		t.Fatal("no charge to end")
	}
}

// postAll posts envs at once and counts those taken.
func postAll(c *client.Client, envs []dearpost.Envelope) int {
	var mu sync.Mutex
	var wg sync.WaitGroup
	taken := 0
	start := make(chan struct{})
	for _, env := range envs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if c.Post(context.Background(), env) == nil {
				mu.Lock()
				taken++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	return taken
}

// charged is what the office counts against the cache: letters whose 7
// days have not passed, picked up and discarded ones included.
func charged(t *testing.T, o *testOffice) int64 {
	t.Helper()
	st, err := o.store.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st.Charged
}

// Distinct letters at once to someone who blocked their sender were each
// checked against the share and charged after it, with nothing held in
// between, while letters to anyone else were checked and stored in one
// step: at the edge of its share a sender got more letters taken by a
// recipient who blocked it than by one who did not, and went past its
// share. Letters to both now take exactly the room there is, for senders
// here and at other post offices, and for envelopes that reuse an id.
func TestLettersAtOnceTakeTheRoomAlike(t *testing.T) {
	ctx := context.Background()
	type mode struct {
		name   string
		home   string // the sender's domain
		body   string // a letter's text
		n      int    // letters at once
		reuse  bool   // envelopes that reuse the id of one already taken
		rounds int
	}
	// As many letters at once as one sender may upload at once, more
	// than the room freed for them.
	modes := []mode{
		{"sender here", "b.test", strings.Repeat("q", 1500), uploadsPerSender, false, 20},
		{"sender abroad", "a.test", strings.Repeat("y", 15<<10), uploadsPerSender, false, 8},
		{"reused ids", "b.test", strings.Repeat("q", 1500), uploadsPerSender, true, 8},
	}
	run := func(t *testing.T, m mode, block bool) int {
		w := newWorld(t, 4<<20, "a.test", "b.test")
		o := w.offices["b.test"]
		s := w.user("sender@" + m.home)
		r := w.user("rcpt@b.test")
		sink := w.user("sink@b.test")
		if block {
			if err := r.Block(ctx, "sender@"+m.home); err != nil {
				t.Fatal(err)
			}
		}
		var id []byte
		if m.reuse {
			first := sealFor(t, s, "rcpt@b.test", "first")
			if st := postStatus(t, s, first); st != http.StatusAccepted {
				t.Fatalf("first letter: %d", st)
			}
			id = first.EnvelopeID
		}
		fillShare(t, s, "sink@b.test")
		freeLargest(t, o, sink)
		envs := sealMany(t, s, "rcpt@b.test", m.body, m.n, id)
		taken := postAll(s, envs)
		if used, share := charged(t, o), o.quota("b.test").SenderShare; used > share {
			t.Errorf("%s, blocked %v: %d bytes charged, past the share of %d", m.name, block, used, share)
		}
		return taken
	}
	for _, m := range modes {
		for round := 0; round < m.rounds; round++ {
			// A test of its own, whose post offices are gone after it: all
			// of them together would take 18 GB of the disk.
			t.Run(fmt.Sprintf("%s, round %d", m.name, round), func(t *testing.T) {
				b, c := run(t, m, true), run(t, m, false)
				if b != c || c == 0 {
					t.Errorf("%d letters at once at the edge of the share: blocker took %d, control %d", m.n, b, c)
				}
			})
		}
	}
}

// The same, one level down: discard at once takes exactly what it takes
// one call after the other.
func TestDiscardAtOnce(t *testing.T) {
	ctx := context.Background()
	setup := func() (*testOffice, dearpost.AddressRecord, []dearpost.Envelope) {
		w := newWorld(t, 4<<20, "b.test")
		o := w.offices["b.test"]
		s := w.user("sender@b.test")
		w.user("rcpt@b.test")
		sink := w.user("sink@b.test")
		fillShare(t, s, "sink@b.test")
		freeLargest(t, o, sink)
		rec, err := o.localRecord(ctx, "rcpt@b.test")
		if err != nil {
			t.Fatal(err)
		}
		return o, rec, sealMany(t, s, "rcpt@b.test", strings.Repeat("q", 1500), 64, nil)
	}
	charge := func(o *testOffice, rec dearpost.AddressRecord, env dearpost.Envelope) bool {
		data := dearpost.MustMarshal(env)
		it := store.Item{Kind: dearpost.ItemEnvelope, ID: env.EnvelopeID, Address: rec.Address, Sender: "sender@b.test",
			Data: data, Expires: o.cfg.Now().Add(dearpost.EnvelopeTTL).Unix(), Discard: true}
		return o.store.PutItem(ctx, it, activeDeviceIDs(rec, o.cfg.Now()), o.quota("b.test")) == nil
	}
	o, rec, envs := setup()
	var mu sync.Mutex
	var wg sync.WaitGroup
	atOnce := 0
	start := make(chan struct{})
	for _, env := range envs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if charge(o, rec, env) {
				mu.Lock()
				atOnce++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	o2, rec2, envs2 := setup()
	oneByOne := 0
	for _, env := range envs2 {
		if charge(o2, rec2, env) {
			oneByOne++
		}
	}
	if atOnce != oneByOne || oneByOne == 0 {
		t.Errorf("letters to someone who blocked their sender: %d charged at once, %d one after the other", atOnce, oneByOne)
	}
	if used, share := charged(t, o), o.quota("b.test").SenderShare; used > share {
		t.Errorf("%d bytes charged, past the share of %d", used, share)
	}
}

// A discarded letter to someone who blocked its sender was charged per
// UTC day and released at a midnight a week later, while a letter in the
// cache leaves its share with the sweep at its expiry: the moment room came
// back told a block. Both now count until the same full hour after their
// expiry.
func TestBlockedChargeLastsAsTheEnvelope(t *testing.T) {
	ctx := context.Background()
	run := func(block bool) (before, after int) {
		w := newWorld(t, 4<<20, "b.test")
		o := w.offices["b.test"]
		s := w.user("sender@b.test")
		r := w.user("rcpt@b.test")
		if block {
			if err := r.Block(ctx, "sender@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		fillShare(t, s, "rcpt@b.test")
		// The charges end at the full hour after the letters expire
		// (section 13.4).
		end := chargeEnds(w.clk.Now().Add(dearpost.EnvelopeTTL))
		w.clk.Advance(end.Add(-time.Second).Sub(w.clk.Now()))
		if _, err := r.UploadPrekeys(ctx, 10, true); err != nil { // as a device does
			t.Fatal(err)
		}
		o.Sweep(ctx)
		before = postStatus(t, s, sealFor(t, s, "rcpt@b.test", "one second early"))
		w.clk.Advance(time.Second)
		o.Sweep(ctx)
		after = postStatus(t, s, sealFor(t, s, "rcpt@b.test", "when the charges end"))
		return before, after
	}
	for _, block := range []bool{true, false} {
		before, after := run(block)
		if before != http.StatusServiceUnavailable || after != http.StatusAccepted {
			t.Errorf("blocked %v: a letter at the full share a second before its letters' charges end got %d, when they end %d; want 503 and 202", block, before, after)
		}
	}
}

// A person's requests to other post offices (PROTOCOL.md, section 13.5).

// count is how many requests are counted for key.
func (f *flightCounts) count(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.m[key]; c != nil {
		return c.n
	}
	return 0
}

// gateTap holds requests to domain on path until the returned function is
// called.
func gateTap(w *world, domain, path string) (release func()) {
	gate := make(chan struct{})
	w.setTap(func(d string, r *http.Request, body []byte) {
		if d == domain && strings.HasPrefix(r.URL.Path, path) {
			<-gate
		}
	})
	var once sync.Once
	return func() { once.Do(func() { close(gate) }) }
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

// Requests waiting for their turn at a slow post office held a place among
// the person's requests in flight: 3 in flight there and 5 waiting locked
// the person out of every other post office. A request now takes its place
// in flight only with its turn.
func TestSlowOfficeKeepsOthersOpen(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test", "c.test")
	o := w.offices["a.test"]
	s := w.user("sender@a.test")
	w.user("friend@c.test")
	// A sender has uploadsPerSender letters in the post office at once;
	// lookups make up the rest of the person's requests to the slow one.
	var envs []dearpost.Envelope
	var lookups []string
	for i := 0; i < ownRequestsInFlight; i++ {
		to := "friend" + strconv.Itoa(i) + "@b.test"
		w.user(to)
		if i < uploadsPerSender {
			envs = append(envs, sealFor(t, s, to, "hi"))
		} else {
			lookups = append(lookups, to)
		}
	}
	gate := make(chan struct{})
	w.setTap(func(d string, r *http.Request, body []byte) {
		if d == "b.test" && (strings.HasPrefix(r.URL.Path, "/v0/federation/envelopes") || strings.HasPrefix(r.URL.Path, "/v0/federation/address/")) {
			<-gate
		}
	})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	defer release()
	var wg sync.WaitGroup
	for _, env := range envs {
		wg.Add(1)
		go func() { defer wg.Done(); s.Post(ctx, env) }()
	}
	for _, to := range lookups {
		wg.Add(1)
		go func() { defer wg.Done(); s.Lookup(ctx, to) }()
	}
	flight := keyedName(o.sec.memory, "own-flight", "sender@a.test")
	waiting := keyedName(o.sec.memory, "own-wait", "sender@a.test")
	waitUntil(t, "requests in flight and waiting", func() bool {
		return o.ab.ownFlights.count(flight) == writerMissesBurst && o.ab.ownWaiting.count(waiting) == ownRequestsInFlight-writerMissesBurst
	})
	if _, err := s.Lookup(ctx, "friend@c.test"); err != nil {
		t.Errorf("a lookup at another post office while %d requests wait for a slow one: %v", ownRequestsInFlight-writerMissesBurst, err)
	}
	release()
	wg.Wait()
}

// Requests waiting for their turn are bounded per person: beyond
// ownRequestsWaiting they are answered at once. One device has at most
// deviceRequests requests at once, fewer than that, so the person's
// requests come from two devices.
func TestOwnRequestsWaitingBounded(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	o := w.offices["a.test"]
	s := w.user("sender@a.test")
	mac := client.New(o.base, addDevice(t, s, w.clk.Now()))
	mac.Now = w.clk.Now
	devices := []*client.Client{s, mac}
	w.user("friend@b.test")
	// The post office is found first, so that the requests below wait
	// only for their turn there.
	if _, err := s.Lookup(ctx, "friend@b.test"); err != nil {
		t.Fatal(err)
	}
	release := gateTap(w, "b.test", "/v0/federation/address/")
	defer release()
	const extra = 4
	n := writerMissesBurst + ownRequestsWaiting + extra
	var mu sync.Mutex
	var wg sync.WaitGroup
	found, limited := 0, 0
	lookup := func(i int) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := devices[i%2].Lookup(ctx, "friend@b.test")
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				found++
			case isCode(err, dearpost.ErrCodeRateLimited):
				limited++
			default:
				t.Errorf("lookup: %v", err)
			}
		}()
	}
	// The first ones take their turns; the rest wait or are refused.
	for i := 0; i < writerMissesBurst; i++ {
		lookup(i)
	}
	flight := keyedName(o.sec.memory, "own-flight", "sender@a.test")
	waitUntil(t, "requests in flight", func() bool { return o.ab.ownFlights.count(flight) == writerMissesBurst })
	for i := writerMissesBurst; i < n; i++ {
		lookup(i)
	}
	waiting := keyedName(o.sec.memory, "own-wait", "sender@a.test")
	waitUntil(t, "requests waiting and refused", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return o.ab.ownWaiting.count(waiting) == ownRequestsWaiting && limited == extra
	})
	release()
	wg.Wait()
	if found != n-extra || limited != extra {
		t.Errorf("%d lookups at once to a slow post office: %d answered, %d refused; want %d and %d", n, found, limited, n-extra, extra)
	}
}

// Envelopes travel unchanged (PROTOCOL.md, sections 9.5 and 10.2).

// postRaw posts body as an envelope of c, with a DearPost-Meta header if
// meta is not empty.
func postRaw(t *testing.T, c *client.Client, body []byte, meta string) (int, dearpost.ErrorResponse) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, c.Base+"/v0/envelopes", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	if meta != "" {
		req.Header.Set(dearpost.HeaderMeta, meta)
	}
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var e dearpost.ErrorResponse
	dearpost.Unmarshal(data, &e)
	return resp.StatusCode, e
}

// paddedMeta encodes fields with a field of this version does not know,
// padded so that the encoding is exactly n bytes.
func paddedMeta(t *testing.T, fields map[string]any, n int) []byte {
	t.Helper()
	for k := n; k >= 0; k-- {
		m := map[string]any{"x-later": make([]byte, k)}
		for f, v := range fields {
			m[f] = v
		}
		if b := dearpost.MustMarshal(m); len(b) == n {
			return b
		}
	}
	t.Fatalf("no meta of %d bytes", n)
	return nil
}

// A reply carried the acceptances inside the envelope, and each post
// office took some out: the recipient's devices got other bytes than the
// sender's device posted, so no hash named the envelope from end to end.
// The acceptances now travel next to the envelope, in the header of the
// post and in the delivery's meta, and the envelope is passed on and
// stored as posted, the last field of the delivery.
func TestReplyEnvelopeTravelsUnchanged(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	alice, bob := w.user("alice@a.test"), w.user("bob@b.test")
	var mu sync.Mutex
	var deliveries [][]byte
	w.setTap(func(d string, r *http.Request, body []byte) {
		if r.URL.Path == "/v0/federation/envelopes" {
			mu.Lock()
			deliveries = append(deliveries, body)
			mu.Unlock()
		}
	})
	check := func(c *client.Client, env dearpost.Envelope, first bool, acceptances int) []dearpost.Acceptance {
		t.Helper()
		posted := dearpost.MustMarshal(env)
		mu.Lock()
		d := deliveries[len(deliveries)-1]
		mu.Unlock()
		if !bytes.HasSuffix(d, append([]byte("\x68envelope"), posted...)) {
			t.Fatal("the delivery does not end with the envelope as posted")
		}
		var del dearpost.Delivery
		if err := dearpost.Unmarshal(d, &del); err != nil {
			t.Fatal(err)
		}
		meta, err := del.DecodeMeta()
		if err != nil || meta.Acceptance == nil || (meta.ReportTag != nil) != first || len(meta.Acceptances) != acceptances {
			t.Fatalf("meta %+v, %v", meta, err)
		}
		items, err := c.Inbox(ctx)
		if err != nil || len(items) != 1 {
			t.Fatalf("%d items, %v", len(items), err)
		}
		got := dearpost.MustMarshal(*items[0].Envelope)
		if sha256.Sum256(got) != sha256.Sum256(posted) || (items[0].ReportTag != nil) != first {
			t.Fatal("the devices got another envelope than the sender posted")
		}
		_, held, err := c.OpenLetter(items[0], nil)
		if err != nil || len(held) != 2 {
			t.Fatalf("%d acceptances kept, %v", len(held), err)
		}
		c.Ack(ctx, items...)
		return held
	}
	first := sealFor(t, bob, "alice@a.test", "Dear Alice")
	if err := bob.Post(ctx, first); err != nil {
		t.Fatal(err)
	}
	held := check(alice, first, true, 0)
	reply := sealFor(t, alice, "bob@b.test", "Dear Bob")
	if err := alice.Post(ctx, reply, held...); err != nil {
		t.Fatal(err)
	}
	check(bob, reply, false, 1) // a.test passes on b.test's acceptance only
}

// The meta of a delivery and of a post may take up to dearpost.MaxMeta
// bytes, and fields a post office does not know; more is refused.
func TestMetaAtItsLimit(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	b := w.offices["b.test"]
	w.user("alice@a.test")
	bob := w.user("bob@b.test")
	// A post meta says something: it carries at least one acceptance.
	acc := dearpost.Acceptance{V: dearpost.Version, From: "alice@a.test", To: "bob@b.test", Office: "b.test",
		Expires: dearpost.AcceptanceExpiry(w.clk.Now()), Tag: make([]byte, dearpost.MaxAcceptanceTag)}
	for _, c := range []struct {
		size   int
		status int
	}{{dearpost.MaxMeta, http.StatusAccepted}, {dearpost.MaxMeta + 1, http.StatusBadRequest}} {
		env := sealFor(t, bob, "alice@a.test", "hello")
		meta := paddedMeta(t, map[string]any{"report_tag": []byte("tag")}, c.size)
		d := dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: "bob@b.test", Meta: meta, SHA256: sumOf(env)})
		resp, _, err := b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/envelopes", "b.test", d)
		if err != nil || resp.StatusCode != c.status {
			t.Fatalf("delivery with a meta of %d bytes: %v %v, want %d", c.size, resp, err, c.status)
		}
		env = sealFor(t, bob, "alice@a.test", "hello")
		post := paddedMeta(t, map[string]any{"acceptances": []dearpost.Acceptance{acc}}, c.size)
		h := base64.RawURLEncoding.EncodeToString(post)
		if status, e := postRaw(t, bob, dearpost.MustMarshal(env), h); status != c.status {
			t.Fatalf("post with a meta of %d bytes: %d %+v, want %d", c.size, status, e, c.status)
		}
	}
	env := sealFor(t, bob, "alice@a.test", "hello")
	for _, h := range []string{"not base64!", base64.RawURLEncoding.EncodeToString([]byte{0xa1})} {
		if status, _ := postRaw(t, bob, dearpost.MustMarshal(env), h); status != http.StatusBadRequest {
			t.Fatalf("post with meta %q: %d", h, status)
		}
	}
}

// An envelope is passed on and stored as its deterministic encoding, so a
// post or a delivery whose bytes are not that encoding would reach the
// devices changed: it is refused.
func TestEnvelopeBytesAsPosted(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	b := w.offices["b.test"]
	w.user("alice@a.test")
	bob := w.user("bob@b.test")
	env := sealFor(t, bob, "alice@a.test", "hello")
	good := dearpost.MustMarshal(env)
	if good[0] != 0xa6 {
		t.Fatalf("envelope map head %x", good[0])
	}
	// One more field, after the others.
	extra := append(append([]byte{0xa7}, good[1:]...), 0x61, 'z', 0x01)
	// The same fields with a longer head than needed.
	long := append([]byte{0xb8, 6}, good[1:]...)
	for _, body := range [][]byte{extra, long} {
		if status, e := postRaw(t, bob, body, ""); status != http.StatusBadRequest {
			t.Fatalf("post of other bytes: %d %+v", status, e)
		}
	}
	sum := dearpost.MustMarshal(sumOf(env))
	// Deliveries with the envelope before the sender, and before the meta
	// and the hash.
	key := func(k string) []byte { return dearpost.MustMarshal(k) }
	from := dearpost.MustMarshal("bob@b.test")
	meta := dearpost.MustMarshal(dearpost.MustMarshal(dearpost.DeliveryMeta{ReportTag: []byte("tag")}))
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	// An envelope small enough to fit into a meta: shaped right, sealed to
	// nobody.
	small := dearpost.MustMarshal(dearpost.Envelope{V: dearpost.Version, EnvelopeID: bytes.Repeat([]byte{9}, dearpost.EnvelopeIDSize),
		To: "alice@a.test", Keys: []dearpost.SealedKey{{DeviceID: make([]byte, dearpost.DeviceIDSize)}}, Nonce: make([]byte, 12), Ciphertext: []byte("x")})
	for _, d := range [][]byte{
		cat([]byte{0xa3}, key("envelope"), good, key("from"), from, key("sha256"), sum),
		cat([]byte{0xa4}, key("from"), from, key("sha256"), sum, key("envelope"), good, key("meta"), meta),
		// The meta last, ending in a field "envelope" with the envelope.
		cat([]byte{0xa4}, key("from"), from, key("sha256"), dearpost.MustMarshal(sumOf(dearpost.Envelope{})), key("envelope"), small, key("meta"),
			dearpost.MustMarshal(cat([]byte{0xa1}, key("envelope"), small))),
	} {
		resp, _, err := b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/envelopes", "b.test", d)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("delivery with the envelope not last: %v %v", resp, err)
		}
	}
	if d := cat([]byte{0xa4}, key("from"), from, key("meta"), meta, key("sha256"), sum, key("envelope"), good); !bytes.Equal(d,
		dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: "bob@b.test", Meta: dearpost.MustMarshal(dearpost.DeliveryMeta{ReportTag: []byte("tag")}), SHA256: sumOf(env)})) {
		t.Fatal("deliveries are not encoded as from, meta, sha256, envelope")
	}
	if status, e := postRaw(t, bob, good, ""); status != http.StatusAccepted {
		t.Fatalf("post as encoded: %d %+v", status, e)
	}
}

// A different envelope that reuses a recipient and an id is dropped only
// while the first one is held (PROTOCOL.md, section 13.3); once the
// devices picked the first one up, the post office no longer knows the id
// and stores the second like any envelope.
func TestReusedIDAfterPickupIsStored(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	sender, rcpt := w.user("sender@b.test"), w.user("rcpt@b.test")
	first := sealFor(t, sender, "rcpt@b.test", "first")
	if err := sender.Post(ctx, first); err != nil {
		t.Fatal(err)
	}
	held := sealWithID(t, sender, "rcpt@b.test", "while held", first.EnvelopeID)
	if err := sender.Post(ctx, held); err != nil {
		t.Fatal(err)
	}
	items, err := rcpt.Inbox(ctx)
	if err != nil || len(items) != 1 {
		t.Fatalf("while the first is held: %d items, %v", len(items), err)
	}
	rcpt.Ack(ctx, items...)
	after := sealWithID(t, sender, "rcpt@b.test", "after pickup", first.EnvelopeID)
	if err := sender.Post(ctx, after); err != nil {
		t.Fatal(err)
	}
	items, err = rcpt.Inbox(ctx)
	if err != nil || len(items) != 1 || !bytes.Equal(dearpost.MustMarshal(*items[0].Envelope), dearpost.MustMarshal(after)) {
		t.Fatalf("after pickup: %d items, %v", len(items), err)
	}
}

// The other post office takes one of a writer's misses in advance for
// each request, so after two typos there it has room for one request at
// once: three letters at once to people who exist got 429 there for an
// hour or more. The writer's post office now sends at once only as many
// requests as misses are left there, and the others wait for their turn.
func TestOwnRequestsAtOnceWithinMissesLeft(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	s := w.user("sender@a.test")
	for i := 0; i < writerMissesBurst-1; i++ {
		if _, err := s.Lookup(ctx, "typo"+strconv.Itoa(i)+"@b.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Fatalf("typo: %v", err)
		}
	}
	// As many letters at once as a sender may upload, up to the misses left.
	var envs []dearpost.Envelope
	for i := 0; i < min(writerMissesBurst, uploadsPerSender); i++ {
		to := "friend" + strconv.Itoa(i) + "@b.test"
		w.user(to)
		envs = append(envs, sealFor(t, s, to, "hi"))
	}
	w.setTap(func(d string, r *http.Request, body []byte) {
		if d == "b.test" && r.URL.Path == "/v0/federation/envelopes" {
			time.Sleep(200 * time.Millisecond)
		}
	})
	errs := make([]error, len(envs))
	var wg sync.WaitGroup
	for i, env := range envs {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = s.Post(ctx, env) }()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("letter %d of %d at once to people who exist, after %d typos: %v", i, len(envs), writerMissesBurst-1, err)
		}
	}
	w.setTap(nil)
	// With no miss left, a request is answered at once with the wait.
	if _, err := s.Lookup(ctx, "typo@b.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("last typo: %v", err)
	}
	start := time.Now()
	var ae *client.APIError
	if _, err := s.Lookup(ctx, "friend0@b.test"); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeRateLimited || ae.RetryAfter < time.Minute {
		t.Fatalf("with no miss left: %v", err)
	}
	if time.Since(start) > ownFlightWait {
		t.Fatalf("with no miss left, the answer took %s", time.Since(start))
	}
}
