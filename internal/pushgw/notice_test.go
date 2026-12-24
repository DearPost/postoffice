package pushgw

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

func (x *gwTest) notice(o testOffice, notice string, handles ...[]byte) []dearpost.SignalResult {
	x.t.Helper()
	r, err := x.trySignalNotice(o, notice, handles...)
	if err != nil {
		x.t.Fatal(err)
	}
	return r
}

func (r *recorder) shown() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.notices)
}

func withTexts(t dearpost.PushToken) dearpost.PushToken {
	t.Notice = true
	return t
}

// What each device gets for each notice. An app that did not say it has the
// texts, among them every one released before they existed, would show the
// name of a text instead of it, so it gets the ordinary push.
func TestNoticeOnlyForAppsWithTexts(t *testing.T) {
	x := newGWTest(t, nil)
	o := x.office("main.example")
	x.list(o)
	old := x.mustRegister(o, apnsToken)
	tok := withTexts(apnsToken)
	tok.Token = []byte("another device 32 bytes long....")
	iphone := x.mustRegister(o, tok)
	android := x.mustRegister(o, withTexts(fcmToken))
	for _, c := range []struct {
		notice string
		apns   []string // for old, iphone
		fcm    string
	}{
		{"", []string{"", ""}, ""},
		{dearpost.NoticeLetters, []string{"", dearpost.NoticeLetters}, ""},
		{dearpost.NoticeSecurity, []string{"", dearpost.NoticeSecurity}, dearpost.NoticeSecurity},
		{"something new", []string{"", ""}, ""},
	} {
		na, nf := x.apns.count(), x.fcm.count()
		for _, h := range [][]byte{old, iphone, android} {
			if r := x.notice(o, c.notice, h); r[0].Status != dearpost.SignalSent {
				t.Fatalf("%q: %+v", c.notice, r)
			}
		}
		if got := x.apns.shown()[na:]; !slices.Equal(got, c.apns) {
			t.Errorf("%q: Apple got %q, want %q", c.notice, got, c.apns)
		}
		if got := x.fcm.shown()[nf:]; !slices.Equal(got, []string{c.fcm}) {
			t.Errorf("%q: Google got %q, want %q", c.notice, got, c.fcm)
		}
		x.clk.Advance(20 * time.Minute)
	}
}

// Whatever a post office asks for, a person sees one notice about letters
// and three about security in 24 hours from it. Above that the device is
// still woken, so nothing is lost, only not shown.
func TestNoticesAreBounded(t *testing.T) {
	x := newGWTest(t, nil)
	o, b := x.office("main.example"), x.office("example.org")
	x.list(o, b)
	h := x.mustRegister(o, withTexts(apnsToken))
	start := x.clk.Now()
	seen := map[string]int{}
	for x.clk.Now().Sub(start) < 24*time.Hour-time.Minute {
		for _, n := range []string{dearpost.NoticeLetters, dearpost.NoticeSecurity} {
			had := x.apns.count()
			if r := x.notice(o, n, h); r[0].Status != dearpost.SignalSent {
				t.Fatalf("%+v", r)
			}
			seen[x.apns.shown()[had]]++
			x.clk.Advance(20 * time.Minute)
		}
	}
	if seen[dearpost.NoticeLetters] != 1 || seen[dearpost.NoticeSecurity] != 3 || seen[""] != 72-4 {
		t.Fatalf("within a day: %v", seen)
	}
	// Another post office has its own bound: the first cannot use up the
	// warning of the person's other address, nor learn that it was given.
	hb := x.mustRegister(b, withTexts(apnsToken))
	x.notice(b, dearpost.NoticeSecurity, hb)
	if got := x.apns.shown(); got[len(got)-1] != dearpost.NoticeSecurity {
		t.Fatalf("the other post office's warning became %q", got[len(got)-1])
	}
	// A handle registered again is the same device.
	x.notice(o, dearpost.NoticeLetters, x.mustRegister(o, withTexts(apnsToken)))
	if got := x.apns.shown(); got[len(got)-1] != dearpost.NoticeLetters {
		t.Fatalf("a day later: %q", got[len(got)-1])
	}
	x.clk.Advance(20 * time.Minute)
	x.notice(o, dearpost.NoticeLetters, x.mustRegister(o, withTexts(apnsToken)))
	if got := x.apns.shown(); got[len(got)-1] != "" {
		t.Fatalf("20 minutes after a notice: %q", got[len(got)-1])
	}
}

// A notice that did not go out, by the window or because Apple did not take
// it, is not one the person saw: the next attempt shows it.
func TestNoticeThatDidNotGoOut(t *testing.T) {
	x := newGWTest(t, nil)
	o := x.office("main.example")
	x.list(o)
	h := x.mustRegister(o, withTexts(apnsToken))
	if r := x.notice(o, "", h); r[0].Status != dearpost.SignalSent {
		t.Fatal(r)
	}
	r := x.notice(o, dearpost.NoticeLetters, h)
	if r[0].Status != dearpost.SignalLater || r[0].RetryAfter != 1200 {
		t.Fatalf("within the window: %+v", r)
	}
	x.clk.Advance(20 * time.Minute)
	x.apns.setOutcome(func(Target) Outcome { return Outcome{Result: Retry, Reason: "TooManyRequests"} })
	if r := x.notice(o, dearpost.NoticeLetters, h); r[0].Status != dearpost.SignalLater {
		t.Fatalf("%+v", r)
	}
	x.apns.setOutcome(nil)
	x.clk.Advance(time.Hour)
	if r := x.notice(o, dearpost.NoticeLetters, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("%+v", r)
	}
	if got := x.apns.shown(); !slices.Equal(got, []string{"", dearpost.NoticeLetters}) {
		t.Fatalf("shown %q", got)
	}
}

// Gateways and post offices are updated on their own. A gateway of an
// earlier version reads the signal of a new post office as an ordinary one,
// and a post office of an earlier version never has anything shown.
func TestOldOfficeNewGateway(t *testing.T) {
	var old struct {
		Handles [][]byte `cbor:"handles"` // the SignalRequest before the notice
	}
	if err := dearpost.Unmarshal(dearpost.MustMarshal(dearpost.SignalRequest{Handles: [][]byte{{1}}, Notice: dearpost.NoticeLetters}), &old); err != nil || len(old.Handles) != 1 {
		t.Fatalf("an old gateway reads %+v: %v", old, err)
	}
	x := newGWTest(t, nil)
	o := x.office("main.example")
	x.list(o)
	h := x.mustRegister(o, withTexts(apnsToken))
	var out dearpost.SignalResponse
	if status, e := x.call(o, "/v0/signal", map[string]any{"handles": [][]byte{h}}, &out); status != http.StatusOK || out.Results[0].Status != dearpost.SignalSent {
		t.Fatalf("%d %+v", status, e)
	}
	if got := x.apns.shown(); !slices.Equal(got, []string{""}) {
		t.Fatalf("shown %q", got)
	}
}
