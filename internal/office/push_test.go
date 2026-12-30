package office

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/pushgw"
	"github.com/DearPost/postoffice/internal/pushgw/pushtest"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

const (
	pushIOSApp     = "app.dearpost.ios"
	pushAndroidApp = "app.dearpost.android"
)

// pushWorld is a world of post offices that signal through one push
// gateway, which delivers to fake APNs and FCM services. Everything runs
// on the fake clock.
type pushWorld struct {
	*world
	gwURL  string
	gwSrv  *httptest.Server
	pinned dearpost.HybridPublicKey
	apns   *pushtest.APNs
	fcm    *pushtest.FCM
	dns    *fakeDNS // of domains hosted for their owners

	descMu      sync.Mutex
	descHold    chan struct{} // if set, descriptor requests wait for it to close
	descFail    bool          // if set, descriptor requests fail
	descFetches int
	calls       []http.Header // headers of the signed requests, in order
}

// newPushWorld starts the post offices of domains, all listed in the
// directory the gateway goes by. The first one can host testHostedName.
func newPushWorld(t *testing.T, domains ...string) *pushWorld {
	t.Helper()
	w := &world{t: t, clk: &clock{t: time.Now()}, offices: map[string]*testOffice{}}
	w.clk.moved = w.closeDueEpochs
	pw := &pushWorld{world: w, apns: pushtest.NewAPNs(t), fcm: pushtest.NewFCM(t), dns: newFakeDNS()}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	pw.gwSrv = httptest.NewUnstartedServer(nil)
	pw.gwURL = "http://" + pw.gwSrv.Listener.Addr().String()
	peers := map[string]string{}
	srvs := map[string]*httptest.Server{}
	for _, d := range domains {
		srv := httptest.NewUnstartedServer(nil)
		srvs[d] = srv
		peers[d] = "http://" + srv.Listener.Addr().String()
	}
	// Others find the hosted domain there, as through its SRV record.
	peers[testHostedName] = peers[domains[0]]
	var listed []pushtest.Listed
	for _, d := range domains {
		o, err := New(Config{
			Domains:      []string{d},
			APIBase:      peers[d],
			DataDir:      t.TempDir(),
			CacheBytes:   64 << 20,
			Registration: RegistrationOpen,
			PushGateways: []string{pw.gwURL},
			Peers:        peers,
			DNS:          pw.dns,
			LookupDNS:    pw.dns,
			Now:          w.clk.Now,
			Logger:       discard,
			noFullFsync:  true,
		})
		if err != nil {
			t.Fatal(err)
		}
		listed = append(listed, pushtest.Listed{Domain: d, Key: o.DomainKey()})
		o.registerLimit = newNetLimiter(1e6, 1000, 1e6, 1000, 1e6)
		o.challengeLimit = newNarrowLimiter(1e6, 1000, 1e6)
		srvs[d].Config.Handler = o.Handler()
		srvs[d].Start()
		t.Cleanup(func() { srvs[d].Close(); o.Close() })
		w.offices[d] = &testOffice{Office: o, base: peers[d], srv: srvs[d]}
	}

	sign, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	rand.Read(master)
	keys, err := pushgw.NewKeys(sign, master)
	if err != nil {
		t.Fatal(err)
	}
	pw.pinned = keys.Public()
	apns, err := pushgw.NewAPNs(pushgw.APNsConfig{
		KeyPEM: pw.apns.KeyPEM, KeyID: pw.apns.KeyID, TeamID: pw.apns.TeamID,
		Topics: []string{pushIOSApp}, AllowSandbox: true,
		ProductionURL: pw.apns.URL, SandboxURL: pw.apns.URL + pushtest.SandboxPrefix,
		HTTPClient: pw.apns.Client(), Now: w.clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	fcm, err := pushgw.NewFCM(pushgw.FCMConfig{CredentialsJSON: pw.fcm.Credentials, Apps: []string{pushAndroidApp}, Endpoint: pw.fcm.URL, Now: w.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	dir := pushtest.NewDirectory(t)
	dir.Publish(w.clk.Now(), listed...)
	directory, err := pushgw.OpenDirectory(context.Background(), pushgw.DirectoryConfig{URL: dir.URL, Keys: dir.Keys, File: filepath.Join(t.TempDir(), "directory.cbor"), Now: w.clk.Now, Logger: discard})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := pushgw.New(pushgw.Config{
		URL:       pw.gwURL,
		Keys:      keys,
		Resolver:  &Resolver{Client: &http.Client{Timeout: 10 * time.Second}, Overrides: peers, CacheFor: time.Hour, Now: w.clk.Now},
		Providers: map[string]pushgw.Provider{dearpost.PushPlatformAPNs: apns, dearpost.PushPlatformFCM: fcm},
		Directory: directory,
		Now:       w.clk.Now,
		Logger:    discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := gw.Handler()
	pw.gwSrv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v0/descriptor" {
			pw.descMu.Lock()
			pw.calls = append(pw.calls, r.Header.Clone())
			pw.descMu.Unlock()
		}
		if r.URL.Path == "/v0/descriptor" {
			pw.descMu.Lock()
			pw.descFetches++
			hold, fail := pw.descHold, pw.descFail
			pw.descMu.Unlock()
			if hold != nil {
				<-hold
			}
			if fail {
				http.Error(w, "down", http.StatusBadGateway)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
	pw.gwSrv.Start()
	t.Cleanup(pw.gwSrv.Close)
	return pw
}

func randomToken(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// stocked registers an address whose device keeps a full stock of
// prekeys, as a running app does, so prekey refills do not wake it.
func (pw *pushWorld) stocked(address string) *client.Client {
	pw.t.Helper()
	c := pw.user(address)
	if _, err := c.UploadPrekeys(context.Background(), 40, false); err != nil {
		pw.t.Fatal(err)
	}
	return c
}

// iphone registers an address whose device has an APNs token.
func (pw *pushWorld) iphone(address string) (*client.Client, []byte) {
	pw.t.Helper()
	return pw.registerAPNs(pw.stocked(address))
}

func (pw *pushWorld) registerAPNs(c *client.Client) (*client.Client, []byte) {
	pw.t.Helper()
	tok := randomToken(32)
	exp, err := c.RegisterPush(context.Background(), pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: tok, App: pushIOSApp})
	if err != nil {
		pw.t.Fatalf("register push: %v", err)
	}
	if d := exp.Sub(pw.clk.Now()); d < 29*24*time.Hour || d > 31*24*time.Hour {
		pw.t.Fatalf("handle lives %v", d)
	}
	return c, tok
}

// android registers an address whose device has an FCM token.
func (pw *pushWorld) android(address string) (*client.Client, string) {
	pw.t.Helper()
	c := pw.stocked(address)
	tok := "fcm:" + hex.EncodeToString(randomToken(40))
	if _, err := c.RegisterPush(context.Background(), pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformFCM, Token: []byte(tok), App: pushAndroidApp}); err != nil {
		pw.t.Fatalf("register push: %v", err)
	}
	return c, tok
}

// dueAfter is when a wait from now ends as the store keeps it: in whole
// seconds, rounded up, so never before now+wait.
func dueAfter(now time.Time, wait time.Duration) time.Time {
	t := now.Add(wait)
	if r := t.Truncate(time.Second); r.Before(t) {
		return r.Add(time.Second)
	}
	return t
}

// toNextDue advances the clock to when the next wake-up of an office is due.
func (pw *pushWorld) toNextDue(domain string) {
	pw.t.Helper()
	next, ok, err := pw.offices[domain].store.NextPushDue(context.Background())
	if err != nil || !ok {
		pw.t.Fatalf("no wake-up due: %v", err)
	}
	pw.clk.Advance(next.Sub(pw.clk.Now()))
}

// flush runs the push sender of an office once.
func (pw *pushWorld) flush(domain string) {
	pw.t.Helper()
	if err := pw.offices[domain].sendPushes(context.Background()); err != nil {
		pw.t.Fatal(err)
	}
}

func (pw *pushWorld) outbox(domain string) int {
	pw.t.Helper()
	n, err := pw.offices[domain].store.PushOutboxSize(context.Background())
	if err != nil {
		pw.t.Fatal(err)
	}
	return n
}

func (pw *pushWorld) apnsFor(tok []byte) int {
	n := 0
	for _, p := range pw.apns.Pushes() {
		if p.Token == hex.EncodeToString(tok) {
			n++
		}
	}
	return n
}

func send(t *testing.T, from *client.Client, to, body string) {
	t.Helper()
	if _, err := from.Send(context.Background(), to, body, client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestPushWakesSleepingDevices(t *testing.T) {
	pw := newPushWorld(t, "a.test", "b.test")
	alice := pw.user("alice@a.test")
	bob, bobTok := pw.iphone("bob@b.test")
	carol, carolTok := pw.android("carol@b.test")

	send(t, alice, "bob@b.test", "Dear Bob.")
	send(t, alice, "carol@b.test", "Dear Carol.")
	if pw.outbox("b.test") != 2 {
		t.Fatalf("outbox %d", pw.outbox("b.test"))
	}
	pw.flush("b.test")
	if pw.apnsFor(bobTok) != 1 {
		t.Fatalf("bob woken %d times", pw.apnsFor(bobTok))
	}
	if f := pw.fcm.Pushes(); len(f) != 1 || f[0].Token != carolTok || f[0].App != pushAndroidApp {
		t.Fatalf("carol: %+v", f)
	}
	if pw.outbox("b.test") != 0 {
		t.Fatal("outbox not empty after the signals")
	}
	// The push carries nothing; the letters wait in the office.
	if l := openAll(t, bob); len(l) != 1 || l[0].Letter.Body != "Dear Bob." {
		t.Fatalf("bob's letters: %+v", l)
	}
	if l := openAll(t, carol); len(l) != 1 {
		t.Fatalf("carol's letters: %+v", l)
	}
	// The sending office signals nobody.
	if pw.outbox("a.test") != 0 {
		t.Fatal("sender's office queued a wake-up")
	}
}

func TestPushCoalescesWithinWindow(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	alice := pw.user("alice@a.test")
	bob, tok := pw.iphone("bob@a.test")

	send(t, alice, "bob@a.test", "One.")
	pw.flush("a.test")
	pw.clk.Advance(time.Minute)
	send(t, alice, "bob@a.test", "Two.")
	send(t, alice, "bob@a.test", "Three.")
	pw.flush("a.test")
	if pw.apnsFor(tok) != 1 {
		t.Fatal("pushed again within the window")
	}
	next, ok, _ := pw.offices["a.test"].store.NextPushDue(context.Background())
	if !ok || next.Sub(pw.clk.Now()) < 18*time.Minute || next.Sub(pw.clk.Now()) > 20*time.Minute {
		t.Fatalf("trailing signal due %v from now", next.Sub(pw.clk.Now()))
	}
	pw.clk.Advance(10 * time.Minute)
	pw.flush("a.test")
	if pw.apnsFor(tok) != 1 {
		t.Fatal("signal sent before it was due")
	}
	pw.clk.Advance(10 * time.Minute)
	pw.flush("a.test")
	if pw.apnsFor(tok) != 2 {
		t.Fatal("no trailing push after the window")
	}

	// A letter arrives, bob opens the app on his own before the window
	// ends: no push is needed any more.
	send(t, alice, "bob@a.test", "Four.")
	pw.flush("a.test")
	if l := openAll(t, bob); len(l) != 4 {
		t.Fatalf("%d letters", len(l))
	}
	pw.toNextDue("a.test") // the end of the window
	pw.flush("a.test")
	if pw.apnsFor(tok) != 2 || pw.outbox("a.test") != 0 {
		t.Fatalf("pushed for letters already picked up: %d, outbox %d", pw.apnsFor(tok), pw.outbox("a.test"))
	}
}

func TestPushNotForStreamedLetter(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	alice := pw.user("alice@a.test")
	bob, tok := pw.iphone("bob@a.test")
	st, err := bob.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for !pw.offices["a.test"].hub.connected("bob@a.test") {
		time.Sleep(5 * time.Millisecond)
	}
	got := make(chan struct{}, 1)
	go func() {
		for {
			m, err := st.Next(ctx)
			if err != nil {
				return
			}
			if m.T == dearpost.StreamItem {
				st.Ack(ctx, *m.Item)
				got <- struct{}{}
			}
		}
	}()
	send(t, alice, "bob@a.test", "Straight to you.")
	<-got
	// The letter was stored and its wake-up queued; the stream took it,
	// and once its acknowledgement is written the wake-up goes unsent.
	deadline := time.Now().Add(10 * time.Second)
	for pw.flush("a.test"); pw.outbox("a.test") != 0; pw.flush("a.test") {
		if time.Now().After(deadline) {
			t.Fatal("wake-up kept for a letter the stream delivered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pw.apnsFor(tok) != 0 {
		t.Fatal("push for a letter the stream delivered")
	}
}

func TestPushAfterStreamGrace(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	o := pw.offices["a.test"]
	alice := pw.user("alice@a.test")
	bob, tok := pw.iphone("bob@a.test")
	// Bob's phone went to sleep with its stream half open: the office
	// still sees the connection, but nothing is read from it.
	dead := &streamConn{address: "bob@a.test", deviceID: bob.Device.ID, wake: make(chan struct{}, 1), quit: make(chan struct{})}
	if !o.hub.add(dead) {
		t.Fatal("hub closed")
	}
	defer o.hub.done()
	defer o.hub.remove(dead)

	start := pw.clk.Now()
	send(t, alice, "bob@a.test", "Are you there?")
	pw.flush("a.test")
	if pw.apnsFor(tok) != 0 {
		t.Fatal("pushed while the stream may still deliver")
	}
	next, ok, _ := o.store.NextPushDue(context.Background())
	if want := dueAfter(start, pushStreamGrace); !ok || !next.Equal(want) {
		t.Fatalf("due at %v, want %v", next, want)
	}
	pw.toNextDue("a.test")
	pw.flush("a.test")
	if pw.apnsFor(tok) != 1 {
		t.Fatal("no push after the grace period")
	}
}

func TestPushGoneDropsHandle(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	alice := pw.user("alice@a.test")
	bob, tok := pw.iphone("bob@a.test")
	pw.apns.SetAnswer(func(token string) (int, string) {
		return http.StatusGone, `{"reason":"Unregistered"}`
	})
	send(t, alice, "bob@a.test", "Hello?")
	pw.flush("a.test")
	if _, _, _, err := pw.offices["a.test"].store.PushHandle(ctx, bob.Device.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("dead handle kept")
	}
	if pw.outbox("a.test") != 0 {
		t.Fatal("wake-up kept for a dead handle")
	}
	// No handle, no wake-ups.
	send(t, alice, "bob@a.test", "Hello again.")
	if pw.outbox("a.test") != 0 {
		t.Fatal("wake-up queued without a handle")
	}
	// The app registers again with a new token.
	pw.apns.SetAnswer(nil)
	tok2 := randomToken(32)
	if _, err := bob.RegisterPush(ctx, pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: tok2, App: pushIOSApp}); err != nil {
		t.Fatal(err)
	}
	send(t, alice, "bob@a.test", "Third time.")
	pw.flush("a.test")
	if pw.apnsFor(tok2) != 1 || pw.apnsFor(tok) != 0 {
		t.Fatal("new token not woken")
	}
}

func TestPushRefillWake(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	o := pw.offices["a.test"]
	bob, tok := pw.registerAPNs(pw.user("bob@a.test")) // a stock of 10
	n := 0
	claim := func() {
		t.Helper()
		n++
		if _, err := pw.user(fmt.Sprintf("writer%d@a.test", n)).Claim(ctx, "bob@a.test"); err != nil {
			t.Fatal(err)
		}
		pw.flush("a.test")
	}
	// Not after every letter.
	for range 10 - lowPrekeys {
		if claim(); pw.apnsFor(tok) != 0 {
			t.Fatalf("woken after %d claims", n)
		}
	}
	if claim(); pw.apnsFor(tok) != 1 {
		t.Fatal("device with few prekeys not woken")
	}
	// Claims do not spend the device's push window, which its letters
	// need: one signal an hour asks for prekeys.
	for range 3 {
		if claim(); pw.apnsFor(tok) != 1 {
			t.Fatal("woken again within the hour")
		}
	}
	pw.clk.Advance(time.Hour)
	if claim(); pw.apnsFor(tok) != 2 {
		t.Fatal("not woken again an hour later")
	}
	// Weeks later it has no last-resort prekey and strangers get nothing
	// once its stock is down to the last ones: such a claim wakes it too.
	pw.clk.Advance(21 * 24 * time.Hour)
	for {
		left, err := o.store.OneTimeCount(ctx, bob.Device.ID)
		if err != nil {
			t.Fatal(err)
		}
		if left <= silentReserve {
			break
		}
		if _, err := o.store.ClaimPrekey(ctx, bob.Device.ID, pw.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	before := pw.apnsFor(tok)
	if _, err := pw.user("late@a.test").Claim(ctx, "bob@a.test"); !client.IsCode(err, dearpost.ErrCodeNoPrekeys) {
		t.Fatalf("claim from a silent device: %v", err)
	}
	if pw.flush("a.test"); pw.apnsFor(tok) != before+1 {
		t.Fatal("a claim that got nothing did not wake the device")
	}
	// Bob refills before the next claim's signal goes out: no push.
	pw.clk.Advance(time.Hour)
	if _, err := bob.ReplacePrekeys(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := pw.user("later@a.test").Claim(ctx, "bob@a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.UploadPrekeys(ctx, 50, false); err != nil {
		t.Fatal(err)
	}
	if pw.flush("a.test"); pw.apnsFor(tok) != before+1 || pw.outbox("a.test") != 0 {
		t.Fatal("woken although the prekeys were refilled")
	}
}

func TestPushGatewayDown(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	alice := pw.user("alice@a.test")
	bob, tok := pw.iphone("bob@a.test")
	pw.gwSrv.Close()

	send(t, alice, "bob@a.test", "Hello.")
	pw.flush("a.test")
	if pw.apnsFor(tok) != 0 || pw.outbox("a.test") != 1 {
		t.Fatal("wake-up lost while the gateway is down")
	}
	next, ok, _ := pw.offices["a.test"].store.NextPushDue(ctx)
	if !ok || next.Sub(pw.clk.Now()) < pushBackoffBase/2 {
		t.Fatalf("no backoff: due in %v", next.Sub(pw.clk.Now()))
	}
	_, err := bob.RegisterPush(ctx, pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: tok, App: pushIOSApp})
	if !client.IsCode(err, dearpost.ErrCodePushUnavailable) {
		t.Fatalf("registration while the gateway is down: %v", err)
	}
	// A descriptor fetched earlier is still offered while it is valid.
	pw.clk.Advance(2 * time.Hour)
	if gws, err := bob.PushGateways(ctx); err != nil || len(gws) != 1 {
		t.Fatalf("cached descriptor: %d %v", len(gws), err)
	}
	// Undeliverable for a day: given up.
	send(t, alice, "bob@a.test", "Hello again.")
	pw.clk.Advance(pushMaxAge - time.Hour)
	pw.flush("a.test")
	if n := openAll(t, bob); len(n) != 2 {
		t.Fatalf("%d letters", len(n))
	}
	send(t, alice, "bob@a.test", "And again.")
	pw.flush("a.test")
	due := func() []store.PushTarget {
		t.Helper()
		r, err := pw.offices["a.test"].store.DuePushes(ctx, pw.clk.Now().Add(pushLaterCap), lowPrekeys, 10)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := due(); len(r) != 1 || r[0].Notice != "" {
		t.Fatalf("%+v", r)
	}
	pw.clk.Advance(pushMaxAge - time.Minute)
	pw.flush("a.test")
	// But the notice that is due then waits for the gateway as long as the
	// letter does: nothing else reaches an app that is closed.
	for range 5 {
		pw.clk.Advance(pushMaxAge + pushPruneEvery)
		pw.flush("a.test")
		if r := due(); len(r) != 1 || r[0].Notice != dearpost.NoticeLetters {
			t.Fatalf("%+v", r)
		}
	}
	pw.clk.Advance(2 * pushMaxAge)
	pw.offices["a.test"].Sweep(ctx)
	pw.flush("a.test")
	if pw.outbox("a.test") != 0 {
		t.Fatal("wake-up kept for a letter that went back")
	}
}

func TestPushGatewaysUnreachable(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	pw.gwSrv.Close() // before any descriptor was fetched
	bob := pw.user("bob@a.test")
	if _, err := bob.PushGateways(context.Background()); !client.IsCode(err, dearpost.ErrCodePushUnavailable) {
		t.Fatalf("no reachable gateway: %v", err)
	}
}

func TestPushRegistration(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	alice := pw.user("alice@a.test")
	bob := pw.user("bob@a.test")

	gws, err := bob.PushGateways(ctx)
	if err != nil || len(gws) != 1 || gws[0].URL != pw.gwURL || gws[0].VerifyPinned(pw.pinned, pw.clk.Now()) != nil {
		t.Fatalf("gateways: %+v %v", gws, err)
	}
	// An app whose gateway key differs finds no gateway it trusts.
	other, _ := dearpost.NewSigningKey()
	if _, err := bob.RegisterPush(ctx, other.Public(), dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: randomToken(32), App: pushIOSApp}); !errors.Is(err, client.ErrNoPinnedGateway) {
		t.Fatalf("unpinned gateway: %v", err)
	}
	// The gateway does not serve this app: its answer reaches the device.
	_, err = bob.RegisterPush(ctx, pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: randomToken(32), App: "com.example.other"})
	if !client.IsCode(err, dearpost.ErrCodeForbidden) {
		t.Fatalf("foreign app: %v", err)
	}
	// A gateway this office does not use.
	tok := dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: randomToken(32), App: pushIOSApp, Time: uint64(pw.clk.Now().Unix())}
	sealed, _ := dearpost.SealPushToken(gws[0], "a.test", tok)
	var resp dearpost.PushRegistered
	err = bobDo(bob, ctx, "/v0/push", dearpost.PushRegistration{Gateway: "https://push.example.org", Sealed: sealed}, &resp)
	if !client.IsCode(err, dearpost.ErrCodeBadRequest) {
		t.Fatalf("unknown gateway: %v", err)
	}
	// A token sealed for another office's domain is refused by the gateway.
	sealed, _ = dearpost.SealPushToken(gws[0], "b.test", tok)
	err = bobDo(bob, ctx, "/v0/push", dearpost.PushRegistration{Gateway: pw.gwURL, Sealed: sealed}, &resp)
	if !client.IsCode(err, dearpost.ErrCodeBadRequest) {
		t.Fatalf("token for another domain: %v", err)
	}

	// Register, then remove: no more wake-ups.
	if _, err := bob.RegisterPush(ctx, pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: randomToken(32), App: pushIOSApp}); err != nil {
		t.Fatal(err)
	}
	if err := bob.RemovePush(ctx); err != nil {
		t.Fatal(err)
	}
	send(t, alice, "bob@a.test", "Quiet.")
	if pw.outbox("a.test") != 0 || len(pw.apns.Pushes()) != 0 {
		t.Fatal("removed handle still used")
	}

	// Registrations per device are limited.
	limited := 0
	for range 30 {
		_, err := bob.RegisterPush(ctx, pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: randomToken(32), App: pushIOSApp})
		if client.IsCode(err, dearpost.ErrCodeRateLimited) {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("no limit on registrations")
	}
}

// bobDo makes a signed device request outside the client's helpers.
func bobDo(c *client.Client, ctx context.Context, path string, in, out any) error {
	body := dearpost.MustMarshal(in)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		var e dearpost.ErrorResponse
		dearpost.Unmarshal(data, &e)
		return &client.APIError{Status: resp.StatusCode, Code: e.Error, Message: e.Message}
	}
	return dearpost.Unmarshal(data, out)
}

func TestPushHandleExpires(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	alice := pw.user("alice@a.test")
	bob, _ := pw.iphone("bob@a.test")
	pw.clk.Advance(dearpost.MaxPushHandleTTL + time.Hour)
	pw.flush("a.test")
	if _, _, _, err := pw.offices["a.test"].store.PushHandle(ctx, bob.Device.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("expired handle kept")
	}
	send(t, alice, "bob@a.test", "Late.")
	if pw.outbox("a.test") != 0 {
		t.Fatal("wake-up for an expired handle")
	}
}

func TestPushLoopSendsWhenItemsArrive(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	alice := pw.user("alice@a.test")
	_, tok := pw.iphone("bob@a.test")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.offices["a.test"].Run(ctx)
	}()
	send(t, alice, "bob@a.test", "Wake up.")
	deadline := time.Now().Add(10 * time.Second)
	for pw.apnsFor(tok) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if pw.apnsFor(tok) != 1 {
		t.Fatal("the push loop did not send the signal")
	}
}

func TestLaterDelayGrows(t *testing.T) {
	ra := 30 * time.Second
	for attempts := range pushLaterFree {
		if d := laterDelay(ra, attempts); d != ra {
			t.Fatalf("attempt %d: %v", attempts, d)
		}
	}
	prev := time.Duration(0)
	for attempts := pushLaterFree; attempts < pushLaterFree+12; attempts++ {
		d := laterDelay(ra, attempts)
		floor := min(pushBackoffBase<<attempts, pushBackoffCap) / 2
		if d < max(ra, floor) || d > pushLaterCap {
			t.Fatalf("attempt %d: %v", attempts, d)
		}
		prev = max(prev, d)
	}
	if prev < pushBackoffCap/2 {
		t.Fatalf("never grew past %v", prev)
	}
	// A long retry_after is honoured, up to the cap.
	if d := laterDelay(3*time.Hour, 0); d != pushLaterCap {
		t.Fatalf("capped: %v", d)
	}
	if d := laterDelay(0, 0); d != time.Second {
		t.Fatalf("floor: %v", d)
	}
}

// A push service outage answered "later" again and again must not keep the
// office signalling every few seconds for a day.
func TestPushLaterBacksOff(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	alice := pw.user("alice@a.test")
	_, tok := pw.iphone("bob@a.test")
	pw.apns.SetAnswer(func(string) (int, string) {
		return http.StatusServiceUnavailable, pushtest.APNsError("ServiceUnavailable")
	})
	send(t, alice, "bob@a.test", "Hello.")

	var waits []time.Duration
	for range 8 {
		pw.flush("a.test")
		next, ok, err := pw.offices["a.test"].store.NextPushDue(ctx)
		if err != nil || !ok {
			t.Fatal("wake-up lost during the outage")
		}
		waits = append(waits, next.Sub(pw.clk.Now()))
		pw.clk.Advance(next.Sub(pw.clk.Now()))
	}
	if pw.apnsFor(tok) != 0 {
		t.Fatal("pushed during the outage")
	}
	for i, w := range waits[:pushLaterFree] {
		if w < 29*time.Second || w > time.Minute { // due times are whole seconds
			t.Fatalf("later %d: waited %v (%v)", i, w, waits)
		}
	}
	if last := waits[len(waits)-1]; last < 15*time.Minute {
		t.Fatalf("still signalling every %v after %d later answers (%v)", last, len(waits), waits)
	}
	// The service is back: the device is woken at the next try.
	pw.apns.SetAnswer(nil)
	pw.flush("a.test")
	if pw.apnsFor(tok) != 1 {
		t.Fatal("no push after the outage")
	}
}

// Each round of the sender reads the clock again: rows that fall due while
// earlier rounds run are sent in the same pass.
func TestPushRoundsReadTheClock(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	alice := pw.user("alice@a.test")
	_, tokA := pw.iphone("amy@a.test")
	_, tokB := pw.iphone("bob@a.test")

	// Bob was just woken: his next signal waits for the end of the window.
	send(t, alice, "bob@a.test", "One.")
	pw.flush("a.test")
	send(t, alice, "bob@a.test", "Two.")
	pw.flush("a.test")
	if pw.apnsFor(tokB) != 1 {
		t.Fatal("setup: bob not woken once")
	}
	bobDue, ok, _ := pw.offices["a.test"].store.NextPushDue(ctx)
	if !ok {
		t.Fatal("setup: no trailing signal")
	}
	pw.clk.Advance(bobDue.Sub(pw.clk.Now()) - time.Minute)
	send(t, alice, "amy@a.test", "Hi.")

	// One row per round; sending Amy's push takes two minutes.
	pw.offices["a.test"].push.roundSize = 1
	pw.apns.SetAnswer(func(token string) (int, string) {
		if token == hex.EncodeToString(tokA) {
			pw.clk.Advance(2 * time.Minute)
		}
		return http.StatusOK, ""
	})
	pw.flush("a.test")
	if pw.apnsFor(tokA) != 1 || pw.apnsFor(tokB) != 2 {
		t.Fatalf("amy %d, bob %d pushes", pw.apnsFor(tokA), pw.apnsFor(tokB))
	}
}

// fetches returns the descriptor requests the gateway received, once no
// fetch of the office is running.
func (pw *pushWorld) fetches(domain string) int {
	pw.t.Helper()
	o := pw.offices[domain]
	for {
		o.push.descMu.Lock()
		running := false
		for _, st := range o.push.descs {
			running = running || st.fetching != nil
		}
		o.push.descMu.Unlock()
		if !running {
			break
		}
		time.Sleep(time.Millisecond)
	}
	pw.descMu.Lock()
	defer pw.descMu.Unlock()
	return pw.descFetches
}

func TestPushGatewayDescriptorRefreshesInBackground(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	ctx := context.Background()
	bob := pw.user("bob@a.test")
	if gws, err := bob.PushGateways(ctx); err != nil || len(gws) != 1 {
		t.Fatalf("first: %d %v", len(gws), err)
	}
	first := pw.fetches("a.test")

	// Due for a refresh while the gateway hangs: devices get the cached
	// descriptor at once, and one fetch runs for all of them.
	hold := make(chan struct{})
	pw.descMu.Lock()
	pw.descHold = hold
	pw.descMu.Unlock()
	pw.clk.Advance(gatewayDescRefresh + time.Minute)
	start := time.Now()
	for range 3 {
		if gws, err := bob.PushGateways(ctx); err != nil || len(gws) != 1 {
			t.Fatalf("during the refresh: %d %v", len(gws), err)
		}
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("devices waited for the refresh")
	}
	pw.descMu.Lock()
	pw.descHold = nil
	pw.descFail = true
	pw.descMu.Unlock()
	close(hold)
	if n := pw.fetches("a.test"); n != first+1 {
		t.Fatalf("%d fetches for one refresh", n-first)
	}

	// A failed fetch is not repeated at once, but after a growing wait.
	pw.clk.Advance(gatewayDescRefresh + time.Minute)
	bob.PushGateways(ctx)
	failed := pw.fetches("a.test")
	for range 3 {
		if gws, err := bob.PushGateways(ctx); err != nil || len(gws) != 1 {
			t.Fatalf("after a failed refresh: %d %v", len(gws), err)
		}
	}
	if n := pw.fetches("a.test"); n != failed {
		t.Fatalf("%d fetches right after a failure", n-failed)
	}
	pw.clk.Advance(gatewayRetryMin + gatewayRetryMin/4 + time.Second)
	bob.PushGateways(ctx)
	if n := pw.fetches("a.test"); n != failed+1 {
		t.Fatalf("no fetch after the wait: %d", n-failed)
	}
	// The second failure waits twice as long.
	pw.clk.Advance(gatewayRetryMin + gatewayRetryMin/4 + time.Second)
	bob.PushGateways(ctx)
	if n := pw.fetches("a.test"); n != failed+1 {
		t.Fatalf("the wait did not grow: %d", n-failed)
	}
}

// The office names the hash of its body in every gateway request, so that
// the gateway checks it before reading the body, and sends back the ticket
// the gateway gave, also after a restart.
func TestPushGatewayTickets(t *testing.T) {
	pw := newPushWorld(t, "a.test", "b.test")
	alice := pw.user("alice@a.test")
	pw.iphone("bob@b.test")
	send(t, alice, "bob@b.test", "Dear Bob.")
	pw.flush("b.test")
	pw.clk.Advance(time.Hour)
	send(t, alice, "bob@b.test", "Dear Bob, again.")
	pw.flush("b.test")

	pw.descMu.Lock()
	calls := slices.Clone(pw.calls)
	pw.descMu.Unlock()
	if len(calls) < 2 {
		t.Fatalf("%d gateway calls", len(calls))
	}
	for i, h := range calls {
		if h.Get(dearpost.HeaderBodySHA256) == "" {
			t.Fatalf("call %d without %s", i, dearpost.HeaderBodySHA256)
		}
		if (h.Get(dearpost.HeaderTicket) == "") != (i == 0) {
			t.Fatalf("call %d: ticket %q", i, h.Get(dearpost.HeaderTicket))
		}
	}
	o := pw.offices["b.test"]
	stored, err := o.store.PushTicket(context.Background(), pw.gwURL, "b.test")
	if err != nil || stored == "" || stored != calls[len(calls)-1].Get(dearpost.HeaderTicket) {
		t.Fatalf("stored ticket %q, %v", stored, err)
	}

	// After a restart the ticket comes from the store.
	o.push.ticketMu.Lock()
	clear(o.push.tickets)
	o.push.ticketMu.Unlock()
	pw.clk.Advance(time.Hour)
	send(t, alice, "bob@b.test", "Dear Bob, once more.")
	pw.flush("b.test")
	pw.descMu.Lock()
	last := pw.calls[len(pw.calls)-1]
	pw.descMu.Unlock()
	if last.Get(dearpost.HeaderTicket) != stored {
		t.Fatal("the stored ticket was not sent after a restart")
	}

	// A ticket that does not fit a header is not kept.
	which := gatewayDomain{pw.gwURL, "b.test"}
	for _, bad := range []string{strings.Repeat("A", dearpost.MaxTicketSize+1), "a b", "a\x00b", "é"} {
		o.keepGatewayTicket(context.Background(), which, bad)
		if o.gatewayTicket(context.Background(), which) != stored {
			t.Fatalf("kept %q", bad)
		}
	}
}
