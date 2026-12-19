package office

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Discarded letters and the shares (PROTOCOL.md, section 13.4).

// statusOf is the status a post answered, without failing the test from
// another goroutine.
func statusOf(err error) int {
	if err == nil {
		return http.StatusAccepted
	}
	var ae *client.APIError
	if asAPIError(err, &ae) {
		return ae.Status
	}
	return -1
}

// fillCache stores items from other senders for sink until room bytes are
// left in the whole cache, or until it takes no more.
func fillCache(t *testing.T, w *world, o *testOffice, sink *client.Client, room int64) {
	t.Helper()
	ctx := context.Background()
	n := int64(4 << 20)
	for i := 0; ; i++ {
		used, err := o.store.CacheUsed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n = min(n, o.cfg.CacheBytes-room-used); n <= 0 {
			return
		}
		err = o.store.PutItem(ctx, store.Item{Kind: dearpost.ItemEnvelope, ID: []byte(fmt.Sprintf("filler %d", i)), Address: sink.Device.Address,
			Sender: fmt.Sprintf("filler%d@b.test", i), Expires: w.clk.Now().Add(dearpost.EnvelopeTTL).Unix(), Data: dearpost.RandomBytes(int(n))},
			[][]byte{sink.Device.ID}, store.Quota{Total: o.cfg.CacheBytes})
		var full *store.FullError
		switch {
		case errors.As(err, &full) && n > 1<<10:
			n /= 2 // the cache keeps room for its own records
		case errors.As(err, &full):
			return
		case err != nil:
			t.Fatal(err)
		}
	}
}

// The whole cache was checked for a discarded letter apart from the charge
// that followed, with only its sender's share held: letters at once from
// many senders, at the edge of the cache, were taken more often by someone
// who blocked them, and went past the cache. A discarded letter is now
// checked and charged in the same write as a stored one.
func TestLettersAtOnceAtTheEdgeOfTheCache(t *testing.T) {
	ctx := context.Background()
	const senders = 16
	run := func(block bool) int {
		w := newWorld(t, store.MinAreaBytes, "b.test")
		o := w.offices["b.test"]
		sink := w.user("sink@b.test")
		r := w.user("rcpt@b.test")
		var cs []*client.Client
		var envs []dearpost.Envelope
		for i := range senders {
			s := w.user(fmt.Sprintf("sender%02d@b.test", i))
			if block {
				if err := r.Block(ctx, s.Device.Address); err != nil {
					t.Fatal(err)
				}
			}
			cs = append(cs, s)
			envs = append(envs, sealFor(t, s, "rcpt@b.test", strings.Repeat("z", 15<<10)))
		}
		// Room for three and a half letters.
		fillCache(t, w, o, sink, int64(len(dearpost.MustMarshal(envs[0])))*7/2)
		res := make(chan int, senders)
		start := make(chan struct{})
		for i := range cs {
			go func() {
				<-start
				res <- statusOf(cs[i].Post(ctx, envs[i]))
			}()
		}
		close(start)
		taken := 0
		for range cs {
			if <-res == http.StatusAccepted {
				taken++
			}
		}
		if used := charged(t, o); used > o.cfg.CacheBytes {
			t.Errorf("blocked %v: %d bytes charged, past the cache of %d", block, used, o.cfg.CacheBytes)
		}
		return taken
	}
	for round := range 20 {
		if b, c := run(true), run(false); b != c || c != 3 {
			t.Errorf("round %d: %d letters at once from %d senders at the edge of the cache: blocker took %d, control %d, want 3", round, senders, senders, b, c)
		}
	}
}

// Charges for discarded letters were kept in memory only: a restart gave a
// blocked sender its share back while letters waiting in the cache kept
// theirs. They are now rows of the store.
func TestRestartKeepsDiscardedLetters(t *testing.T) {
	ctx := context.Background()
	run := func(block bool) (used int64, status int) {
		w := newWorld(t, 4<<20, "b.test")
		s := w.user("sender@b.test")
		r := w.user("rcpt@b.test")
		if block {
			if err := r.Block(ctx, "sender@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		fillShare(t, s, "rcpt@b.test")
		w.restart("b.test", nil)
		o := w.offices["b.test"]
		return charged(t, o), postStatus(t, s, sealFor(t, s, "rcpt@b.test", "after a restart"))
	}
	bu, bs := run(true)
	cu, cs := run(false)
	if bu != cu || bs != cs || cs != http.StatusServiceUnavailable {
		t.Errorf("after a restart: blocker %d bytes charged and %d for one more letter, control %d and %d", bu, bs, cu, cs)
	}
}

// A blocked sender's week: its share stays full across a restart in the
// middle of the week and while other senders' letters are discarded, until
// the charges of its letters end, at the full hour after their expiry,
// exactly as for letters that wait.
func TestBlockedWeekAcrossARestart(t *testing.T) {
	ctx := context.Background()
	run := func(block bool) [3]int {
		w := newWorld(t, 4<<20, "b.test")
		s := w.user("sender@b.test")
		r := w.user("rcpt@b.test")
		if block {
			if err := r.Block(ctx, "sender@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		fillShare(t, s, "rcpt@b.test")
		end := chargeEnds(w.clk.Now().Add(dearpost.EnvelopeTTL))
		// Others write to people who blocked them meanwhile.
		for i := range 8 {
			other := w.user(fmt.Sprintf("other%d@b.test", i))
			if err := r.Block(ctx, other.Device.Address); err != nil {
				t.Fatal(err)
			}
			if st := postStatus(t, other, sealFor(t, other, "rcpt@b.test", "meanwhile")); st != http.StatusAccepted {
				t.Fatalf("another sender: %d", st)
			}
		}
		w.clk.Advance(3 * 24 * time.Hour)
		w.restart("b.test", nil)
		o := w.offices["b.test"]
		if _, err := r.UploadPrekeys(ctx, 10, true); err != nil { // as a device does
			t.Fatal(err)
		}
		o.Sweep(ctx)
		var got [3]int
		got[0] = postStatus(t, s, sealFor(t, s, "rcpt@b.test", "mid-week"))
		w.clk.Advance(end.Add(-time.Second).Sub(w.clk.Now()))
		if _, err := r.UploadPrekeys(ctx, 10, true); err != nil {
			t.Fatal(err)
		}
		o.Sweep(ctx)
		got[1] = postStatus(t, s, sealFor(t, s, "rcpt@b.test", "one second early"))
		w.clk.Advance(time.Second)
		o.Sweep(ctx)
		got[2] = postStatus(t, s, sealFor(t, s, "rcpt@b.test", "when the charges end"))
		return got
	}
	want := [3]int{http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusAccepted}
	for _, block := range []bool{true, false} {
		if got := run(block); got != want {
			t.Errorf("blocked %v: a letter at the full share mid-week after a restart, a second before its letters' charges end and when they end got %v, want %v", block, got, want)
		}
	}
}

// A letter passed directly to a connected device skipped the share check:
// at a full share a sender got 202 for a connected recipient and 503 for
// one away or one who blocked it. Every letter is now checked and stored
// first, and a connected device gets it from the cache.
func TestDirectPassMeetsTheShare(t *testing.T) {
	ctx := context.Background()
	run := func(online, block, full bool) int {
		w := newWorld(t, 4<<20, "b.test")
		o := w.offices["b.test"]
		s := w.user("sender@b.test")
		r := w.user("rcpt@b.test")
		w.user("sink@b.test")
		if block {
			if err := r.Block(ctx, "sender@b.test"); err != nil {
				t.Fatal(err)
			}
		}
		if full {
			fillShare(t, s, "sink@b.test")
		}
		if online {
			st := ackStream(t, r)
			defer st.Close()
			for !o.hub.connected("rcpt@b.test") {
				time.Sleep(5 * time.Millisecond)
			}
		}
		return postStatus(t, s, sealFor(t, s, "rcpt@b.test", "a letter"))
	}
	for _, full := range []bool{true, false} {
		want := http.StatusAccepted
		if full {
			want = http.StatusServiceUnavailable
		}
		on, off, onBlocked := run(true, false, full), run(false, false, full), run(true, true, full)
		if on != want || off != want || onBlocked != want {
			t.Errorf("full share %v: connected %d, away %d, connected but blocked %d; want %d", full, on, off, onBlocked, want)
		}
	}
}

// No device lists a discarded letter, after a restart either, and none is
// ever returned: at their expiry the blocked sender gets no return.
func TestNoDeviceListsADiscardedLetter(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "b.test")
	blocked, other, rcpt := w.user("blocked@b.test"), w.user("other@b.test"), w.user("rcpt@b.test")
	if err := rcpt.Block(ctx, "blocked@b.test"); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := blocked.Post(ctx, sealFor(t, blocked, "rcpt@b.test", fmt.Sprintf("blocked %d", i))); err != nil {
			t.Fatal(err)
		}
	}
	first := sealFor(t, other, "rcpt@b.test", "first")
	if err := other.Post(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := other.Post(ctx, sealWithID(t, other, "rcpt@b.test", "reused", first.EnvelopeID)); err != nil {
		t.Fatal(err)
	}
	inbox := func(c *client.Client) []dearpost.InboxItem {
		t.Helper()
		items, err := c.Inbox(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	for _, when := range []string{"before", "after"} {
		if when == "after" {
			w.restart("b.test", nil)
		}
		items := inbox(rcpt)
		if len(items) != 1 || !bytes.Equal(dearpost.MustMarshal(*items[0].Envelope), dearpost.MustMarshal(first)) {
			t.Fatalf("%s a restart the recipient lists %d items, want the first letter only", when, len(items))
		}
	}
	if used := charged(t, w.offices["b.test"]); used <= int64(len(dearpost.MustMarshal(first)))*4 {
		t.Fatalf("%d bytes charged: the discarded letters are not charged", used)
	}
	w.clk.Advance(dearpost.EnvelopeTTL)
	w.offices["b.test"].Sweep(ctx)
	if items := inbox(blocked); len(items) != 0 {
		t.Fatalf("the blocked sender got %d items at the expiry of its letters", len(items))
	}
	if items := inbox(other); len(items) != 1 || items[0].Kind != dearpost.ItemReturn {
		t.Fatalf("the other sender got %d items, want the return of its first letter", len(items))
	}
	if used, _ := w.offices["b.test"].store.CacheUsed(ctx); used > 1<<10 {
		t.Fatalf("%d bytes held after the expiry", used)
	}
}

// postMetas posts body with the given DearPost-Meta header lines.
func postMetas(t *testing.T, c *client.Client, body []byte, metas ...string) (int, dearpost.ErrorResponse) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, c.Base+"/v0/envelopes", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	for _, m := range metas {
		req.Header.Add(dearpost.HeaderMeta, m)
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

// A meta is accepted only in its one deterministic encoding, with at
// least one field, and once: a post meta that was empty, out of order or
// twice, and a delivery meta that was not deterministic, were taken
// (PROTOCOL.md, sections 9.5 and 10.2). Fields a post office does not
// know are ignored, keys in another case among them, even when the meta
// holds nothing else.
func TestMetaOnlyInItsEncoding(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	b := w.offices["b.test"]
	w.user("alice@a.test")
	bob := w.user("bob@b.test")
	enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	acc := dearpost.Acceptance{V: dearpost.Version, From: "alice@a.test", To: "bob@b.test", Office: "b.test",
		Expires: dearpost.AcceptanceExpiry(w.clk.Now()), Tag: make([]byte, dearpost.MaxAcceptanceTag)}
	good := dearpost.MustMarshal(dearpost.PostMeta{Acceptances: []dearpost.Acceptance{acc}})
	// A refused request takes nothing: one envelope serves every case.
	env := sealFor(t, bob, "alice@a.test", "hello")
	for _, c := range []struct {
		name  string
		metas []string
	}{
		{"empty header", []string{""}},
		{"empty map", []string{enc([]byte{0xa0})}},
		{"empty acceptances", []string{enc(dearpost.MustMarshal(map[string]any{"acceptances": []any{}}))}},
		{"keys out of order", []string{enc(append(append([]byte{0xa2}, good[1:]...), 0x61, 'a', 0x01))}},
		{"long-form length", []string{enc(append([]byte{0xb8, 0x01}, good[1:]...))}},
		{"padded", []string{enc(good) + "=="}},
		{"two headers", []string{enc(good), enc(good)}},
	} {
		if st, e := postMetas(t, bob, dearpost.MustMarshal(env), c.metas...); st != http.StatusBadRequest {
			t.Errorf("post meta %s: %d %s, want 400", c.name, st, e.Message)
		}
	}
	if st, e := postMetas(t, bob, dearpost.MustMarshal(env), enc(good)); st != http.StatusAccepted {
		t.Fatalf("one header in its encoding: %d %s", st, e.Message)
	}
	for name, fields := range map[string]map[string]any{
		"unknown fields only": {"x-later": 1},
		"Acceptances":         {"Acceptances": []dearpost.Acceptance{acc}},
	} {
		if st, e := postMetas(t, bob, dearpost.MustMarshal(sealFor(t, bob, "alice@a.test", name)), enc(dearpost.MustMarshal(fields))); st != http.StatusAccepted {
			t.Errorf("post meta %s: %d %s, want 202", name, st, e.Message)
		}
	}
	tag := dearpost.MustMarshal(map[string]any{"report_tag": []byte("tag")})
	env = sealFor(t, bob, "alice@a.test", "to deliver")
	for _, c := range []struct {
		name string
		meta []byte
	}{
		{"empty map", []byte{0xa0}},
		{"empty report tag", dearpost.MustMarshal(map[string]any{"report_tag": []byte{}})},
		{"empty acceptances", append(append([]byte{0xa2}, tag[1:]...), append([]byte{0x6b}, "acceptances\x80"...)...)},
		{"keys out of order", append(append([]byte{0xa2}, tag[1:]...), 0x61, 'a', 0x01)},
		{"long-form length", append([]byte{0xb8, 0x01}, tag[1:]...)},
		{"indefinite map", append(append([]byte{0xbf}, tag[1:]...), 0xff)},
	} {
		d := dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: "bob@b.test", Meta: c.meta, SHA256: sumOf(env)})
		resp, _, err := b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/envelopes", "b.test", d)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("delivery meta %s: %v %v, want 400", c.name, resp, err)
		}
	}
	d := dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: "bob@b.test", Meta: tag, SHA256: sumOf(env)})
	if resp, _, err := b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/envelopes", "b.test", d); err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("a delivery meta in its encoding: %v %v", resp, err)
	}
	for name, fields := range map[string]map[string]any{
		"unknown fields only": {"x-later": 1},
		"Report_Tag":          {"Report_Tag": []byte("tag")},
	} {
		env := sealFor(t, bob, "alice@a.test", name)
		d := dearpost.MustMarshal(dearpost.Delivery{Envelope: env, From: "bob@b.test", Meta: dearpost.MustMarshal(fields), SHA256: sumOf(env)})
		if resp, _, err := b.fed.do(ctx, "a.test", http.MethodPost, "/v0/federation/envelopes", "b.test", d); err != nil || resp.StatusCode != http.StatusAccepted {
			t.Errorf("delivery meta %s: %v %v, want 202", name, resp, err)
		}
	}
}

// Envelope bodies in any other encoding than the deterministic one of
// their fields are refused.
func TestNonCanonicalEnvelopes(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	w.user("alice@a.test")
	bob := w.user("bob@b.test")
	env := sealFor(t, bob, "alice@a.test", "hello")
	good := dearpost.MustMarshal(env)
	cases := map[string][]byte{
		"trailing byte":    append(append([]byte{}, good...), 0x00),
		"indefinite map":   append(append([]byte{0xbf}, good[1:]...), 0xff),
		"tag 24 around it": append([]byte{0xd8, 0x18}, good...),
		"acceptances":      append(append(append([]byte{0xa7}, good[1:]...), append([]byte{0x6b}, "acceptances"...)...), 0x80),
	}
	k := append([]byte{0x69}, "prekey_id"...)
	if i := bytes.Index(good, k); i >= 0 && good[i+len(k)] < 0x18 {
		j := i + len(k)
		cases["long-form integer"] = append(append(append([]byte{}, good[:j]...), 0x18, good[j]), good[j+1:]...)
	}
	ck := append([]byte{0x6a}, "ciphertext"...)
	if i := bytes.Index(good, ck); i >= 0 {
		ct := dearpost.MustMarshal(env.Ciphertext)
		j := i + len(ck)
		ind := append([]byte{0x5f}, dearpost.MustMarshal(env.Ciphertext[:1])...)
		ind = append(append(ind, dearpost.MustMarshal(env.Ciphertext[1:])...), 0xff)
		cases["indefinite ciphertext"] = append(append(append([]byte{}, good[:j]...), ind...), good[j+len(ct):]...)
	}
	if len(cases) != 6 {
		t.Fatalf("%d cases built, want 6", len(cases))
	}
	for name, body := range cases {
		if st, e := postRaw(t, bob, body, ""); st != http.StatusBadRequest {
			t.Errorf("%s posted as an envelope: %d %s", name, st, e.Message)
		}
	}
}
