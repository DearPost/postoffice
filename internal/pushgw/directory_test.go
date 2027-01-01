package pushgw

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/pushgw/pushtest"
	"github.com/DearPost/protocol/go/dearpost"
)

func listed(offices ...testOffice) []pushtest.Listed {
	var out []pushtest.Listed
	for _, o := range offices {
		out = append(out, pushtest.Listed{Domain: o.domain, Key: o.key.Public()})
	}
	return out
}

// list gives the gateway a directory that lists offices.
func (x *gwTest) list(offices ...testOffice) *pushtest.Directory {
	x.t.Helper()
	dir := pushtest.NewDirectory(x.t)
	dir.Publish(x.clk.Now(), listed(offices...)...)
	x.open(dir, filepath.Join(x.t.TempDir(), "directory.cbor"))
	return dir
}

// open gives the gateway the directory a server serves, as at its start.
func (x *gwTest) open(dir *pushtest.Directory, file string) {
	x.t.Helper()
	d, err := OpenDirectory(context.Background(), DirectoryConfig{URL: dir.URL, Keys: dir.Keys, File: file, Now: x.clk.Now, Logger: x.cfg.Logger})
	if err != nil {
		x.t.Fatal(err)
	}
	x.cfg.Directory, x.gw.cfg.Directory = d, d
}

// look moves the clock and lets the gateway look at the directory, as Run
// does every minute.
func (x *gwTest) look(d time.Duration) {
	x.clk.Advance(d)
	x.gw.cfg.Directory.refresh(context.Background())
}

// wantNotice asks for a security warning on a new device of o and checks
// whether it was shown.
func (x *gwTest) wantNotice(what string, o testOffice, want bool) {
	x.t.Helper()
	tok := withTexts(apnsToken)
	tok.Token = dearpost.RandomBytes(32)
	h := x.mustRegister(o, tok)
	if r := x.notice(o, dearpost.NoticeSecurity, h); r[0].Status != dearpost.SignalSent {
		x.t.Fatalf("%s: %+v", what, r)
	}
	if got := x.apns.shown(); (got[len(got)-1] == dearpost.NoticeSecurity) != want {
		x.t.Fatalf("%s: Apple got %q, want a notice: %v", what, got[len(got)-1], want)
	}
}

// Any post office wakes the apps of its people, and only one the directory
// lists shows them something. The other one is not told.
func TestNoticeOnlyOfListedOffices(t *testing.T) {
	x := newGWTest(t, nil)
	in, out := x.office("main.example"), x.office("example.org")
	dir := x.list(in)
	type device struct{ apns, fcm []byte }
	devices := map[string]device{}
	for _, o := range []testOffice{in, out} {
		a, f := withTexts(apnsToken), withTexts(fcmToken)
		a.Token, f.Token = dearpost.RandomBytes(32), []byte("a-phone-of-"+o.domain)
		devices[o.domain] = device{x.mustRegister(o, a), x.mustRegister(o, f)}
	}
	for _, c := range []struct {
		notice        string
		apple, google string // what they get for the listed one
	}{
		{"", "", ""},
		{dearpost.NoticeLetters, dearpost.NoticeLetters, ""},
		{dearpost.NoticeSecurity, dearpost.NoticeSecurity, dearpost.NoticeSecurity},
	} {
		var answers [][]dearpost.SignalResult
		for _, o := range []testOffice{in, out} {
			d := devices[o.domain]
			answers = append(answers, x.notice(o, c.notice, d.apns, d.fcm))
		}
		if !slices.Equal(answers[0], answers[1]) || answers[1][0].Status != dearpost.SignalSent || answers[1][1].Status != dearpost.SignalSent {
			t.Fatalf("%q: the answers differ: %+v", c.notice, answers)
		}
		a, f := x.apns.shown(), x.fcm.shown()
		if got := a[len(a)-2:]; !slices.Equal(got, []string{c.apple, ""}) {
			t.Errorf("%q: Apple got %q", c.notice, got)
		}
		if got := f[len(f)-2:]; !slices.Equal(got, []string{c.google, ""}) {
			t.Errorf("%q: Google got %q", c.notice, got)
		}
		x.clk.Advance(20 * time.Minute)
	}
	if n := x.gw.Stats.NoticesUnlisted.Load(); n != 4 {
		t.Errorf("%d notices of post offices outside the directory counted", n)
	}
	// Once the directory lists it, its notices are shown.
	x.wantNotice("before", out, false)
	dir.Publish(x.clk.Now(), listed(in, out)...)
	x.look(time.Hour)
	x.wantNotice("listed", out, true)
}

// The key decides, not the name.
func TestNoticeGoesByTheDomainKey(t *testing.T) {
	x := newGWTest(t, nil)
	o := x.office("main.example")
	x.list(o)
	// A domain hosted for its owner is signed for with the key of the post
	// office that hosts it.
	x.publish("family.example.net", o.key)
	x.wantNotice("a hosted domain", testOffice{"family.example.net", o.key}, true)
	x.wantNotice("the listed domain", o, true)
	// Whoever takes over the listed name has another key. The gateway takes
	// it for this domain, as it must, but shows nothing for it.
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	x.publish(o.domain, key)
	x.clk.Advance(time.Hour)
	x.wantNotice("the listed name with another key", testOffice{o.domain, key}, false)
	x.wantNotice("the post office's own key, still accepted", o, true)
}

// A post office taken off the list loses its notices within about an hour.
// Nothing else takes them: not a directory that nobody confirmed for long or
// whose validity ended, nor one that cannot be fetched, is older or is not
// signed by two keys, nor a restart.
func TestDirectoryIsLookedAtEveryHour(t *testing.T) {
	x := newGWTest(t, nil)
	a, b := x.office("main.example"), x.office("example.org")
	file := filepath.Join(t.TempDir(), "directory.cbor")
	dir := pushtest.NewDirectory(t)
	start := x.clk.Now()
	dir.Publish(start, listed(a, b)...)
	x.open(dir, file)

	x.look(59 * time.Minute)
	if full, same, _ := dir.Requests(); full != 1 || same != 0 {
		t.Fatalf("within the hour: %d and %d requests", full, same)
	}
	x.look(time.Minute)
	if full, same, _ := dir.Requests(); full != 1 || same != 1 {
		t.Fatalf("after an hour: %d and %d requests, want a conditional one", full, same)
	}

	// What does not count changes nothing. Each lists only a.
	other := pushtest.NewDirectory(t)
	for _, c := range []struct {
		what string
		doc  []byte
	}{
		{"signed by one key", dir.Sign(x.clk.Now(), []int{2}, listed(a)...)},
		{"signed by keys of others", other.Sign(x.clk.Now(), []int{0, 1, 2}, listed(a)...)},
		{"older", dir.Sign(start.Add(-time.Hour), []int{0, 1}, listed(a)...)},
		{"of the future", dir.Sign(x.clk.Now().Add(30*24*time.Hour), []int{0, 1}, listed(a)...)},
		{"damaged", []byte("<html>")},
	} {
		dir.Serve(c.doc, 0)
		before, _, _ := dir.Requests()
		x.look(time.Hour)
		if after, _, _ := dir.Requests(); after != before+1 {
			t.Fatalf("a directory %s was not fetched", c.what)
		}
		x.wantNotice("a directory "+c.what, b, true)
	}

	// Long after it counted as the newest and after its validity, with a
	// server that is down, and restarted.
	dir.Serve(nil, http.StatusBadGateway)
	for _, c := range []struct {
		what string
		wait time.Duration
	}{{"no longer fresh", 40 * 24 * time.Hour}, {"no longer valid", 400 * 24 * time.Hour}} {
		x.look(c.wait)
		x.wantNotice(c.what, b, true)
		x.restart()
		x.open(dir, file)
		x.wantNotice(c.what+", after a restart", b, true)
	}

	// Delisted: at the next look, and for good.
	dir.Publish(x.clk.Now(), listed(a)...)
	x.look(time.Hour)
	x.wantNotice("delisted", b, false)
	x.wantNotice("still listed", a, true)
	dir.Serve(dir.Sign(x.clk.Now().Add(-2*time.Hour), []int{0, 1}, listed(a, b)...), 0)
	x.look(time.Hour)
	x.wantNotice("an older list again", b, false)
	x.restart()
	x.open(dir, file)
	x.wantNotice("delisted, after a restart", b, false)
}

// A gateway without a directory shows nothing and wakes apps as usual.
func TestNoDirectoryNoNotices(t *testing.T) {
	var log bytes.Buffer
	x := newGWTest(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
	o := x.office("main.example")
	x.wantNotice("none set", o, false)

	// Set, but never fetched: asked again a minute later, and logged once.
	dir := pushtest.NewDirectory(t)
	file := filepath.Join(t.TempDir(), "directory.cbor")
	x.open(dir, file)
	x.wantNotice("none fetched yet", o, false)
	for range 5 {
		x.look(time.Minute)
	}
	if _, _, failed := dir.Requests(); failed != 6 {
		t.Fatalf("%d attempts in 5 minutes", failed)
	}
	if n := strings.Count(log.String(), "cannot be fetched"); n != 1 {
		t.Fatalf("said %d times:\n%s", n, log.String())
	}
	dir.Publish(x.clk.Now(), listed(o)...)
	x.look(time.Minute)
	x.wantNotice("fetched", o, true)

	// What is kept on disk counts only with its signatures.
	forged := pushtest.NewDirectory(t)
	if err := os.WriteFile(file, forged.Sign(x.clk.Now(), []int{0, 1, 2}, listed(o)...), 0o600); err != nil {
		t.Fatal(err)
	}
	dir.Serve(nil, http.StatusBadGateway)
	x.open(dir, file)
	x.wantNotice("a file signed by others", o, false)

	// Nor is a signed directory without the form of an answer, which older
	// versions kept: it is fetched again and takes that file's place.
	signed, err := dearpost.ParseConfirmedDirectory(dir.Sign(x.clk.Now(), []int{0, 1}, listed(o)...))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, signed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	x.open(dir, file)
	x.wantNotice("a file of an older version", o, false)
	dir.Publish(x.clk.Now(), listed(o)...)
	x.open(dir, file)
	x.wantNotice("fetched in its place", o, true)
	dir.Serve(nil, http.StatusBadGateway)
	x.open(dir, file)
	x.wantNotice("and kept", o, true)

	if _, err := OpenDirectory(context.Background(), DirectoryConfig{URL: dir.URL, Keys: dir.Keys[:1], File: file}); err == nil {
		t.Fatal("one key is enough")
	}
}

// Run looks at the directory at once, not only an hour after the start.
func TestRunLooksAtTheDirectory(t *testing.T) {
	x := newGWTest(t, nil)
	o, other := x.office("main.example"), x.office("example.org")
	file := filepath.Join(t.TempDir(), "directory.cbor")
	dir := pushtest.NewDirectory(t)
	if err := os.WriteFile(file, dir.Sign(x.clk.Now().Add(-time.Hour), []int{0, 2}, listed(other)...), 0o600); err != nil {
		t.Fatal(err)
	}
	dir.Publish(x.clk.Now(), listed(o)...)
	x.open(dir, file)
	d := x.gw.cfg.Directory
	if !d.lists(other.key.Public()) || d.lists(o.key.Public()) {
		t.Fatal("the kept directory does not count at the start")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { x.gw.Run(ctx); close(done) }()
	for deadline := time.Now().Add(10 * time.Second); !d.lists(o.key.Public()); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not fetched")
		}
	}
	cancel()
	<-done
	if d.lists(other.key.Public()) {
		t.Fatal("the old list still counts")
	}
}
