package office

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Conformance and behaviour of the one-time prekey stock (PROTOCOL.md,
// sections 6.3 and 9.10).

// answer is an HTTP status and body.
type httpAnswer struct {
	code int
	body []byte
}

// post sends body to path, signed by the client's device.
func post(t *testing.T, c *client.Client, path string, body []byte) httpAnswer {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, c.Base+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return httpAnswer{resp.StatusCode, out}
}

func status(t *testing.T, a httpAnswer) dearpost.PrekeysStatus {
	t.Helper()
	if a.code != http.StatusOK {
		t.Fatalf("status %d: %s", a.code, a.body)
	}
	var st dearpost.PrekeysStatus
	if err := dearpost.Unmarshal(a.body, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// claimID claims a prekey of address's only device and returns its id and
// kind.
func claimID(t *testing.T, c *client.Client, address string, acceptances ...dearpost.Acceptance) (uint64, string) {
	t.Helper()
	b, err := c.Claim(context.Background(), address, acceptances...)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Prekeys) != 1 {
		t.Fatalf("%d prekeys", len(b.Prekeys))
	}
	return b.Prekeys[0].PrekeyID, b.Prekeys[0].Kind
}

// correspondents makes each claimer someone owner wrote to, and returns
// the acceptances that say so, which the claimer sends with its claims.
// A correspondent's claims take one-time prekeys down to the last one; a
// stranger's stop at a reserve (PROTOCOL.md, section 13.5). It also lifts
// the delays for claims that no letter follows: these tests are about the
// order and the stock of prekeys, not about those limits.
func correspondents(t *testing.T, w *world, owner *client.Client, claimers ...*client.Client) map[*client.Client][]dearpost.Acceptance {
	t.Helper()
	ctx := context.Background()
	for _, o := range w.offices {
		o.ab.claims = newClaimGuard(1 << 20)
	}
	acc := map[*client.Client][]dearpost.Acceptance{}
	for _, c := range claimers {
		if _, err := owner.Send(ctx, c.Device.Address, "hello", client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
		letters, items := inboxLetters(t, c)
		if acc[c] = heldFrom(c, letters, items, owner.Device.Address); len(acc[c]) == 0 {
			t.Fatalf("%s holds no acceptance from %s", c.Device.Address, owner.Device.Address)
		}
		if err := c.Ack(ctx, items...); err != nil {
			t.Fatal(err)
		}
	}
	return acc
}

// signedPrekey makes a prekey of the device with any id, signed by key.
func signedPrekey(t *testing.T, d *dearpost.Device, key *dearpost.SigningKey, id uint64, kind string, expires time.Time) dearpost.Prekey {
	t.Helper()
	pair, err := dearpost.PrekeyPairFromSeed(dearpost.RandomBytes(dearpost.KEMSeedSize))
	if err != nil {
		t.Fatal(err)
	}
	p := dearpost.Prekey{DeviceID: d.ID, PrekeyID: id, Kind: kind, Public: pair.Public}
	if kind == dearpost.PrekeyLastResort {
		p.Expires = uint64(expires.Unix())
	}
	if err := p.Sign(key); err != nil {
		t.Fatal(err)
	}
	return p
}

func oneTimeRange(t *testing.T, d *dearpost.Device, from, to uint64) []dearpost.Prekey {
	var out []dearpost.Prekey
	for id := from; id <= to; id++ {
		out = append(out, signedPrekey(t, d, d.Key, id, dearpost.PrekeyOneTime, time.Time{}))
	}
	return out
}

func TestPrekeyHandOutOrder(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test", "b.test")
	ctx := context.Background()
	bob := w.user("bob@b.test")      // one-time 1..10, last-resort 11
	local := w.user("carol@b.test")  // claims on bob's post office
	remote := w.user("alice@a.test") // claims through federation (section 10.3)
	claimers := []*client.Client{local, remote}
	acc := correspondents(t, w, bob, claimers...)

	var got []uint64
	claim := func(n int) {
		for i := 0; i < n; i++ {
			c := claimers[len(got)%2]
			id, kind := claimID(t, c, "bob@b.test", acc[c]...)
			if kind != dearpost.PrekeyOneTime {
				t.Fatalf("claim %d: %s prekey %d", len(got), kind, id)
			}
			got = append(got, id)
		}
	}
	claim(4)
	// An upload adds higher ids; the lower ones still go first.
	if _, err := bob.UploadPrekeys(ctx, 5, false); err != nil { // 12..16
		t.Fatal(err)
	}
	claim(8)
	want := append([]uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, 12, 13)
	if !slices.Equal(got, want) {
		t.Fatalf("hand-out order %v, want %v", got, want)
	}
	st, err := bob.PrekeyStatus(ctx)
	if err != nil || st.OneTimeLeft != 3 || st.NextPrekeyID != 17 {
		t.Fatalf("status %+v, %v", st, err)
	}
	if v := bob.Device.Stock(); !slices.Equal(v.Held, []uint64{14, 15, 16}) || len(v.Gone) != 12 {
		t.Fatalf("device stock %+v", v)
	}

	// A replace drops 14..16; the new stock goes out lowest first.
	st, err = bob.ReplacePrekeys(ctx, 4) // 17..20, last-resort 21
	if err != nil || st.OneTimeLeft != 4 || st.NextPrekeyID != 22 {
		t.Fatalf("replace %+v, %v", st, err)
	}
	got = nil
	claim(4)
	if !slices.Equal(got, []uint64{17, 18, 19, 20}) {
		t.Fatalf("after the replace %v", got)
	}
	// Then the newest last-resort prekey, again and again.
	for i := 0; i < 2; i++ {
		if id, kind := claimID(t, local, "bob@b.test", acc[local]...); kind != dearpost.PrekeyLastResort || id != 21 {
			t.Fatalf("got %s prekey %d, want last-resort 21", kind, id)
		}
	}
	st, err = bob.PrekeyStatus(ctx)
	if err != nil || st.OneTimeLeft != 0 || st.NextPrekeyID != 22 {
		t.Fatalf("status %+v, %v", st, err)
	}
	if v := bob.Device.Stock(); len(v.Held) != 0 || v.LostTrack {
		t.Fatalf("device stock %+v", v)
	}
}

func TestPrekeyReplaceIdempotent(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	bob := w.user("bob@b.test")
	carol := w.user("carol@b.test")
	path := dearpost.PathPrekeysReplace
	acc := correspondents(t, w, bob, carol)[carol]

	first, err := bob.Device.MakeReplace(5, w.clk.Now()) // 12..16, last-resort 17
	if err != nil {
		t.Fatal(err)
	}
	if st := status(t, post(t, bob, path, first)); st.OneTimeLeft != 5 || st.NextPrekeyID != 18 {
		t.Fatalf("first %+v", st)
	}
	claimID(t, carol, "bob@b.test", acc...)
	claimID(t, carol, "bob@b.test", acc...)
	// The same bytes again, with new headers, change nothing, also far
	// past the limit.
	for i := 0; i < 20; i++ {
		if st := status(t, post(t, bob, path, first)); st.OneTimeLeft != 3 || st.NextPrekeyID != 18 {
			t.Fatalf("repeat %d: %+v", i, st)
		}
	}
	if id, _ := claimID(t, carol, "bob@b.test", acc...); id != 14 {
		t.Fatalf("a repeat brought claimed prekeys back: got %d", id)
	}
	// The device learns the outcome from the repeat.
	if !bob.Device.ReplaceAccepted(dearpost.PrekeysStatus{OneTimeLeft: 2, NextPrekeyID: 18}, w.clk.Now()) {
		t.Fatal("device refused the status")
	}

	// A newer replace, then the older one again: refused by its ids.
	second, err := bob.Device.MakeReplace(3, w.clk.Now()) // 18..20, last-resort 21
	if err != nil {
		t.Fatal(err)
	}
	status(t, post(t, bob, path, second))
	if a := post(t, bob, path, first); a.code != http.StatusConflict || !strings.Contains(string(a.body), dearpost.ErrCodeConflict) {
		t.Fatalf("older replace: %d %s", a.code, a.body)
	}
	if st := status(t, post(t, bob, dearpost.PathPrekeys, dearpost.MustMarshal(dearpost.PrekeysUpload{}))); st.OneTimeLeft != 3 || st.NextPrekeyID != 22 {
		t.Fatalf("after the older replace %+v", st)
	}
}

func TestPrekeyReplaceLimit(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	bob := w.user("bob@b.test")
	ctx := context.Background()
	for i := 0; i < 12; i++ {
		if _, err := bob.ReplacePrekeys(ctx, 2); err != nil {
			t.Fatalf("replace %d: %v", i, err)
		}
	}
	_, err := bob.ReplacePrekeys(ctx, 2)
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.RetryAfter <= 0 {
		t.Fatalf("13th replace: %v", err)
	}
	if bob.Device.PendingReplace() == nil {
		t.Fatal("a rate-limited replace must stay pending")
	}
	w.clk.Advance(time.Hour)
	// The same bytes go again and succeed.
	pending := bob.Device.PendingReplace()
	st, err := bob.ReplacePrekeys(ctx, 2)
	if err != nil || st.OneTimeLeft != 2 {
		t.Fatalf("after an hour: %+v, %v", st, err)
	}
	// Retries of the applied replace do not count.
	for i := 0; i < 5; i++ {
		status(t, post(t, bob, dearpost.PathPrekeysReplace, pending))
	}
	if _, err := bob.ReplacePrekeys(ctx, 2); !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests {
		t.Fatalf("limit after an hour's token: %v", err)
	}
}

func TestPrekeyRefusals(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	bob := w.user("bob@b.test") // 1..10, last-resort 11
	carol := w.user("carol@b.test")
	d := bob.Device
	now := w.clk.Now()
	upload := func(keys ...dearpost.Prekey) httpAnswer {
		return post(t, bob, dearpost.PathPrekeys, dearpost.MustMarshal(dearpost.PrekeysUpload{Prekeys: keys}))
	}
	replace := func(r dearpost.PrekeyReplace) httpAnswer {
		return post(t, bob, dearpost.PathPrekeysReplace, dearpost.MustMarshal(r))
	}
	unchanged := func(what string) {
		t.Helper()
		if st := status(t, upload()); st.OneTimeLeft != 10 || st.NextPrekeyID != 12 {
			t.Fatalf("%s changed the stock: %+v", what, st)
		}
	}
	lr := func(id uint64) dearpost.Prekey {
		return signedPrekey(t, d, d.Key, id, dearpost.PrekeyLastResort, now.Add(7*24*time.Hour))
	}
	cases := []struct {
		name string
		code int
		send func() httpAnswer
	}{
		{"upload: an id below next_prekey_id", 409, func() httpAnswer { return upload(oneTimeRange(t, d, 11, 12)...) }},
		{"upload: a claimed id again", 409, func() httpAnswer { return upload(oneTimeRange(t, d, 1, 1)...) }},
		{"upload: over the stock limit", 409, func() httpAnswer { return upload(oneTimeRange(t, d, 12, 202)...) }},
		{"upload: more than the limit at once", 400, func() httpAnswer { return upload(oneTimeRange(t, d, 12, 212)...) }},
		{"upload: a repeated id", 400, func() httpAnswer { return upload(append(oneTimeRange(t, d, 12, 13), lr(13))...) }},
		{"upload: an id of 2^53", 400, func() httpAnswer { return upload(oneTimeRange(t, d, 1<<53, 1<<53)...) }},
		{"replace: an id below next_prekey_id", 409, func() httpAnswer {
			return replace(dearpost.PrekeyReplace{Address: d.Address, Prekeys: oneTimeRange(t, d, 11, 13)})
		}},
		{"replace: another address", 400, func() httpAnswer {
			return replace(dearpost.PrekeyReplace{Address: "carol@b.test", Prekeys: oneTimeRange(t, d, 12, 13)})
		}},
		{"replace: no one-time prekey", 400, func() httpAnswer {
			return replace(dearpost.PrekeyReplace{Address: d.Address, Prekeys: []dearpost.Prekey{lr(12)}})
		}},
		{"replace: two last-resort prekeys", 400, func() httpAnswer {
			return replace(dearpost.PrekeyReplace{Address: d.Address, Prekeys: append(oneTimeRange(t, d, 12, 12), lr(13), lr(14))})
		}},
		{"replace: an expired last-resort prekey", 400, func() httpAnswer {
			p := signedPrekey(t, d, d.Key, 13, dearpost.PrekeyLastResort, now.Add(-time.Minute))
			return replace(dearpost.PrekeyReplace{Address: d.Address, Prekeys: append(oneTimeRange(t, d, 12, 12), p)})
		}},
		{"replace: a prekey signed by another key", 400, func() httpAnswer {
			p := signedPrekey(t, d, carol.Device.Key, 12, dearpost.PrekeyOneTime, time.Time{})
			return replace(dearpost.PrekeyReplace{Address: d.Address, Prekeys: []dearpost.Prekey{p}})
		}},
		{"replace: a prekey of another device", 400, func() httpAnswer {
			p := signedPrekey(t, carol.Device, carol.Device.Key, 12, dearpost.PrekeyOneTime, time.Time{})
			return replace(dearpost.PrekeyReplace{Address: d.Address, Prekeys: []dearpost.Prekey{p}})
		}},
		{"replace: more than 200 one-time prekeys", 400, func() httpAnswer {
			return replace(dearpost.PrekeyReplace{Address: d.Address, Prekeys: oneTimeRange(t, d, 12, 212)})
		}},
	}
	for _, c := range cases {
		if a := c.send(); a.code != c.code {
			t.Errorf("%s: %d %s, want %d", c.name, a.code, a.body, c.code)
		}
		unchanged(c.name)
	}
	// A replace from another device is answered with carol's stock, never
	// bob's: the address in the body must be the signer's.
	if a := post(t, carol, dearpost.PathPrekeysReplace, dearpost.MustMarshal(dearpost.PrekeyReplace{Address: d.Address, Prekeys: oneTimeRange(t, d, 12, 12)})); a.code != http.StatusBadRequest {
		t.Errorf("replace signed by another device: %d", a.code)
	}
	unchanged("a replace signed by another device")

	// The largest replace fits the 1 MiB body limit.
	big := append(oneTimeRange(t, d, 12, 211), lr(212))
	body := dearpost.MustMarshal(dearpost.PrekeyReplace{Address: d.Address, Prekeys: big})
	if len(body) > maxSmallBody {
		t.Fatalf("a full replace is %d bytes", len(body))
	}
	if st := status(t, post(t, bob, dearpost.PathPrekeysReplace, body)); st.OneTimeLeft != 200 || st.NextPrekeyID != 213 {
		t.Fatalf("full replace %+v", st)
	}
	// An upload over a full stock is refused whole.
	if a := upload(oneTimeRange(t, d, 213, 213)...); a.code != http.StatusConflict {
		t.Fatalf("upload over a full stock: %d", a.code)
	}
	if st := status(t, upload()); st.OneTimeLeft != 200 || st.NextPrekeyID != 213 {
		t.Fatalf("after the refused upload %+v", st)
	}
	// Bodies over 1 MiB are refused before anything is read into the store.
	if a := post(t, bob, dearpost.PathPrekeysReplace, make([]byte, maxSmallBody+1)); a.code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %d", a.code)
	}
}

// TestPrekeyRestoredDevice: a device restored from a backup has lost its
// private parts and its ids. Its first replace is refused by its ids, it
// learns next_prekey_id, replaces its stock and receives letters again.
func TestPrekeyRestoredDevice(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	bob := w.user("bob@b.test")
	alice := w.user("alice@b.test")
	if _, err := bob.UploadPrekeys(ctx, 5, false); err != nil {
		t.Fatal(err)
	}

	restored := client.New(bob.Base, dearpost.RestoreDevice(bob.Device.Identity, bob.Device.Key, bob.Device.Cert))
	restored.Now = w.clk.Now
	if !restored.Device.NeedsReplace(w.clk.Now()) {
		t.Fatal("a restored device must replace its stock")
	}
	if err := restored.MaintainPrekeys(ctx, 10, 5); err != nil {
		t.Fatal(err)
	}
	if v := restored.Device.Stock(); len(v.Held) != 10 || v.Held[0] < 17 || v.LostTrack {
		t.Fatalf("restored stock %+v", v)
	}
	if _, err := alice.Send(ctx, "bob@b.test", "Welcome back.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if letters := openAll(t, restored); len(letters) != 1 || letters[0].Letter.Body != "Welcome back." {
		t.Fatalf("letters %+v", letters)
	}
}

// TestPrekeyReplaceKeepsLettersInFlight: a letter sealed to a prekey of the
// old stock still opens after a replace; the private part goes PrekeyGrace
// later.
func TestPrekeyReplaceKeepsLettersInFlight(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	bob := w.user("bob@b.test")
	alice := w.user("alice@b.test")
	if _, err := alice.Send(ctx, "bob@b.test", "Sealed to prekey 1.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.ReplacePrekeys(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if !bob.Device.HasPrekey(2) {
		t.Fatal("old private parts deleted at the replace")
	}
	if letters := openAll(t, bob); len(letters) != 1 {
		t.Fatalf("%d letters", len(letters))
	}
	w.clk.Advance(dearpost.PrekeyGrace)
	if err := bob.MaintainPrekeys(ctx, 10, 5); err != nil {
		t.Fatal(err)
	}
	for id := uint64(1); id <= 11; id++ {
		if bob.Device.HasPrekey(id) {
			t.Fatalf("private part %d kept past the grace", id)
		}
	}
	// The weekly rotation replaced the stock again.
	if v := bob.Device.Stock(); len(v.Held) != 10 || v.Held[0] < 23 {
		t.Fatalf("stock after rotation %+v", v)
	}
}

// TestPrekeyLastResortNeverLapses: a device that checks its stock once a
// day, and misses the check on the day its rotation falls due, still
// rotates before its last-resort prekey expires, so a sender always gets a
// prekey.
// A device with the usual stock of 10 replaces it every week, and the
// answer is lost each time, with a claim before it asks again: the repeat
// says what the first request did, the claimed prekey does not come back,
// and the limit on replaces never holds it up, for any number of weeks.
func TestPrekeyWeeklyReplaceWithLostAnswers(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	bob, carol := w.user("bob@b.test"), w.user("carol@b.test")
	acc := correspondents(t, w, bob, carol)[carol]
	for week := range 10 {
		w.clk.Advance(6 * 24 * time.Hour)
		body, err := bob.Device.MakeReplace(10, w.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		first := status(t, post(t, bob, dearpost.PathPrekeysReplace, body)) // which bob never sees
		if first.OneTimeLeft != 10 {
			t.Fatalf("week %d: %+v", week, first)
		}
		if _, kind := claimID(t, carol, "bob@b.test", acc...); kind != dearpost.PrekeyOneTime {
			t.Fatalf("week %d: claimed a %s prekey", week, kind)
		}
		w.clk.Advance(time.Minute)
		again := status(t, post(t, bob, dearpost.PathPrekeysReplace, body))
		if again.OneTimeLeft != 9 || again.NextPrekeyID != first.NextPrekeyID {
			t.Fatalf("week %d: %+v after %+v", week, again, first)
		}
		if !bob.Device.ReplaceAccepted(again, w.clk.Now()) {
			t.Fatalf("week %d: the device lost track of its stock", week)
		}
	}
}

func TestPrekeyLastResortNeverLapses(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	bob := w.user("bob@b.test")
	alice := w.user("alice@b.test")
	// Claims that no letter follows, every 3 hours for weeks: the delays
	// for them (section 13.5) are not what this test is about.
	w.offices["b.test"].ab.claims = newClaimGuard(1 << 20)
	for day := 1; day <= 24; day++ {
		// Claims every 3 hours keep the small one-time stock empty most
		// of the day, so the last-resort prekey is what alice gets.
		for h := 3; h <= 24; h += 3 {
			w.clk.Advance(3 * time.Hour)
			if _, err := alice.Claim(ctx, "bob@b.test"); err != nil {
				t.Fatalf("day %d, hour %d: no prekey: %v", day, h, err)
			}
		}
		if day%7 == 6 {
			continue // the check on the day the rotation falls due is missed
		}
		if err := bob.MaintainPrekeys(ctx, 2, 1); err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
	}
}

// TestPrekeyPruneWaitsForAGoodClock: a device clock far ahead deletes no
// private part; the post office refuses its requests until it is right.
func TestPrekeyPruneWaitsForAGoodClock(t *testing.T) {
	w := newWorld(t, 1<<30, "b.test")
	ctx := context.Background()
	bob := w.user("bob@b.test")
	alice := w.user("alice@b.test")
	acc := correspondents(t, w, bob, alice)[alice]
	for i := 0; i < 3; i++ { // prekeys 1 to 3 are claimed; no letter comes
		claimID(t, alice, "bob@b.test", acc...)
	}
	if err := bob.MaintainPrekeys(ctx, 10, 5); err != nil {
		t.Fatal(err)
	}
	kept := func(want bool) {
		t.Helper()
		for id := uint64(1); id <= 3; id++ {
			if bob.Device.HasPrekey(id) != want {
				t.Fatalf("private part %d kept: %v, want %v", id, !want, want)
			}
		}
	}
	bob.Now = func() time.Time { return w.clk.Now().Add(30 * 24 * time.Hour) }
	if err := bob.MaintainPrekeys(ctx, 10, 5); err == nil {
		t.Fatal("a clock 30 days ahead passed the request check")
	}
	kept(true)
	bob.Now = w.clk.Now
	w.clk.Advance(dearpost.PrekeyGrace - time.Hour)
	if err := bob.MaintainPrekeys(ctx, 10, 5); err != nil {
		t.Fatal(err)
	}
	kept(true)
	w.clk.Advance(time.Hour)
	if err := bob.MaintainPrekeys(ctx, 10, 5); err != nil {
		t.Fatal(err)
	}
	kept(false)
}
