package pushgw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// recorder is a Provider that records sends and answers what it is told.
type recorder struct {
	mu      sync.Mutex
	sent    [][]byte
	notices []string // of sent
	outcome func(Target) Outcome
	block   chan struct{} // if set, Send waits for it
	apps    []string
}

func (r *recorder) Send(ctx context.Context, t Target) Outcome {
	r.mu.Lock()
	block := r.block
	r.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return Outcome{Result: Retry, Reason: "timeout"}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.outcome != nil {
		if o := r.outcome(t); o.Result != Delivered {
			return o
		}
	}
	r.sent = append(r.sent, append([]byte(nil), t.Token...))
	r.notices = append(r.notices, t.Notice)
	return Outcome{Result: Delivered}
}

func (r *recorder) setOutcome(f func(Target) Outcome) {
	r.mu.Lock()
	r.outcome = f
	r.mu.Unlock()
}

func (r *recorder) setBlock(ch chan struct{}) {
	r.mu.Lock()
	r.block = ch
	r.mu.Unlock()
}

func (r *recorder) Accepts(app string, sandbox bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return contains(r.apps, app)
}

func (r *recorder) setApps(apps ...string) {
	r.mu.Lock()
	r.apps = apps
	r.mu.Unlock()
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sent)
}

// offices is an OfficeResolver over fixed descriptors.
type offices struct {
	mu      sync.Mutex
	descs   map[string]dearpost.OfficeDescriptor
	calls   int
	hold    chan struct{}     // if set, lookups wait for it to close
	holdIf  func(string) bool // if set, only these domains wait
	started chan string       // if set, receives each held domain
}

func (o *offices) Descriptor(ctx context.Context, domain string) (dearpost.OfficeDescriptor, error) {
	o.mu.Lock()
	o.calls++
	hold, started := o.hold, o.started
	if o.holdIf != nil && !o.holdIf(domain) {
		hold, started = nil, nil
	}
	o.mu.Unlock()
	if started != nil {
		started <- domain
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return dearpost.OfficeDescriptor{}, ctx.Err()
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	d, ok := o.descs[domain]
	if !ok {
		return d, errors.New("no post office")
	}
	return d, nil
}

func (o *offices) lookups() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

// holdLookups makes lookups wait until the returned function is called.
func (o *offices) holdLookups() (started chan string, release func()) {
	return o.holdLookupsOf(nil)
}

// holdLookupsOf holds only the lookups of domains for which match is true.
func (o *offices) holdLookupsOf(match func(string) bool) (started chan string, release func()) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.hold, o.holdIf, o.started = make(chan struct{}), match, make(chan string, 256)
	hold := o.hold
	return o.started, func() {
		o.mu.Lock()
		o.hold, o.holdIf, o.started = nil, nil, nil
		o.mu.Unlock()
		close(hold)
	}
}

func (o *offices) Forget(string) {}

type testOffice struct {
	domain string
	key    *dearpost.SigningKey
}

type gwTest struct {
	t    *testing.T
	clk  *clock
	cfg  Config
	gw   *Gateway
	srv  *httptest.Server
	apns *recorder
	fcm  *recorder
	offs *offices
}

func newGWTest(t *testing.T, mutate func(*Config)) *gwTest {
	t.Helper()
	x := &gwTest{
		t:    t,
		clk:  newClock(),
		apns: &recorder{apps: []string{"app.dearpost.ios"}},
		fcm:  &recorder{apps: []string{"app.dearpost.android"}},
		offs: &offices{descs: map[string]dearpost.OfficeDescriptor{}},
	}
	cfg := Config{
		URL:       "https://push.dearpost.app",
		Keys:      testKeys(t),
		Resolver:  x.offs,
		Providers: map[string]Provider{dearpost.PushPlatformAPNs: x.apns, dearpost.PushPlatformFCM: x.fcm},
		Now:       x.clk.Now,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	x.cfg = cfg
	x.start()
	return x
}

// start starts a gateway with x.cfg, as after a restart: the in-memory
// tables are new, the keys and the office store are the same.
func (x *gwTest) start() {
	x.t.Helper()
	gw, err := New(x.cfg)
	if err != nil {
		x.t.Fatal(err)
	}
	x.gw = gw
	x.srv = httptest.NewServer(gw.Handler())
	x.t.Cleanup(x.srv.Close)
}

// restart saves what the gateway would save on shutdown and starts anew.
func (x *gwTest) restart() {
	x.t.Helper()
	x.gw.offices.bg.Wait()
	if err := x.gw.offices.save(); err != nil {
		x.t.Fatal(err)
	}
	x.srv.Close()
	x.start()
}

func (x *gwTest) office(domain string) testOffice {
	key, err := dearpost.NewSigningKey()
	if err != nil {
		x.t.Fatal(err)
	}
	x.publish(domain, key)
	return testOffice{domain: domain, key: key}
}

// publish makes the descriptor of a post office available to lookups.
func (x *gwTest) publish(domain string, key *dearpost.SigningKey) {
	d := dearpost.OfficeDescriptor{V: dearpost.Version, Domain: domain, API: "https://" + domain, ValidUntil: uint64(x.clk.Now().Add(24 * time.Hour).Unix())}
	if err := d.Sign(key); err != nil {
		x.t.Fatal(err)
	}
	x.offs.mu.Lock()
	x.offs.descs[domain] = d
	x.offs.mu.Unlock()
}

// signed returns a request signed by an office.
// tickets holds the gateway tickets test offices received, as a post office
// does, by server, domain and signing key: a forger never has the
// office's ticket.
var tickets sync.Map

// testTicketKey names, in a request, where its ticket is kept; the gateway
// ignores the header.
const testTicketKey = "X-Test-Ticket-Key"

func (x *gwTest) signed(o testOffice, path string, in any) *http.Request {
	x.t.Helper()
	body := dearpost.MustMarshal(in)
	req, _ := http.NewRequest(http.MethodPost, x.srv.URL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", dearpost.ContentType)
	if err := dearpost.SignRequest(req, body, dearpost.HeaderOffice, o.domain, o.key, x.clk.Now()); err != nil {
		x.t.Fatal(err)
	}
	k := fmt.Sprintf("%s|%s|%p", x.srv.URL, o.domain, o.key)
	req.Header.Set(testTicketKey, k)
	if t, ok := tickets.Load(k); ok {
		req.Header.Set(dearpost.HeaderTicket, t.(string))
	}
	return req
}

// keepTicket keeps the ticket of an answer to req.
func keepTicket(req *http.Request, resp *http.Response) {
	if t := resp.Header.Get(dearpost.HeaderTicket); t != "" && req.Header.Get(testTicketKey) != "" {
		tickets.Store(req.Header.Get(testTicketKey), t)
	}
}

// status sends a request from another goroutine and returns its status.
func status(req *http.Request) int {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	keepTicket(req, resp)
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// call makes a request signed by an office and decodes a 2xx answer.
func (x *gwTest) call(o testOffice, path string, in, out any) (int, dearpost.ErrorResponse) {
	x.t.Helper()
	return x.do(x.signed(o, path, in), out)
}

func (x *gwTest) do(req *http.Request, out any) (int, dearpost.ErrorResponse) {
	x.t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		x.t.Fatal(err)
	}
	defer resp.Body.Close()
	keepTicket(req, resp)
	data, _ := io.ReadAll(resp.Body)
	var e dearpost.ErrorResponse
	if resp.StatusCode/100 == 2 {
		if out != nil {
			if err := dearpost.Unmarshal(data, out); err != nil {
				x.t.Fatal(err)
			}
		}
	} else {
		dearpost.Unmarshal(data, &e)
	}
	return resp.StatusCode, e
}

func (x *gwTest) descriptor() dearpost.PushGatewayDescriptor {
	x.t.Helper()
	resp, err := http.Get(x.srv.URL + "/v0/descriptor")
	if err != nil {
		x.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var d dearpost.PushGatewayDescriptor
	if err := dearpost.Unmarshal(data, &d); err != nil {
		x.t.Fatal(err)
	}
	if err := d.VerifyPinned(x.gw.keys.Public(), x.clk.Now()); err != nil {
		x.t.Fatal(err)
	}
	return d
}

// register seals a token as a device of o would and registers it.
func (x *gwTest) register(o testOffice, tok dearpost.PushToken) ([]byte, int, dearpost.ErrorResponse) {
	x.t.Helper()
	tok.Time = uint64(x.clk.Now().Unix())
	sealed, err := dearpost.SealPushToken(x.descriptor(), o.domain, tok)
	if err != nil {
		x.t.Fatal(err)
	}
	var out dearpost.GatewayRegisterResponse
	status, e := x.call(o, "/v0/register", dearpost.GatewayRegisterRequest{Sealed: sealed}, &out)
	return out.Handle, status, e
}

func (x *gwTest) mustRegister(o testOffice, tok dearpost.PushToken) []byte {
	x.t.Helper()
	h, status, e := x.register(o, tok)
	if status != http.StatusOK {
		x.t.Fatalf("register: %d %+v", status, e)
	}
	return h
}

func (x *gwTest) signal(o testOffice, handles ...[]byte) []dearpost.SignalResult {
	x.t.Helper()
	r, err := x.trySignal(o, handles...)
	if err != nil {
		x.t.Fatal(err)
	}
	return r
}

// trySignal is signal for other goroutines: it reports instead of failing.
func (x *gwTest) trySignal(o testOffice, handles ...[]byte) ([]dearpost.SignalResult, error) {
	return x.trySignalNotice(o, "", handles...)
}

func (x *gwTest) trySignalNotice(o testOffice, notice string, handles ...[]byte) ([]dearpost.SignalResult, error) {
	body := dearpost.MustMarshal(dearpost.SignalRequest{Handles: handles, Notice: notice})
	req, _ := http.NewRequest(http.MethodPost, x.srv.URL+"/v0/signal", bytes.NewReader(body))
	if err := dearpost.SignRequest(req, body, dearpost.HeaderOffice, o.domain, o.key, x.clk.Now()); err != nil {
		return nil, err
	}
	k := fmt.Sprintf("%s|%s|%p", x.srv.URL, o.domain, o.key)
	req.Header.Set(testTicketKey, k)
	if t, ok := tickets.Load(k); ok {
		req.Header.Set(dearpost.HeaderTicket, t.(string))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	keepTicket(req, resp)
	data, _ := io.ReadAll(resp.Body)
	var out dearpost.SignalResponse
	if resp.StatusCode != http.StatusOK || dearpost.Unmarshal(data, &out) != nil || len(out.Results) != len(handles) {
		return nil, fmt.Errorf("signal: status %d, %d results for %d handles", resp.StatusCode, len(out.Results), len(handles))
	}
	return out.Results, nil
}

var fcmToken = dearpost.PushToken{Platform: dearpost.PushPlatformFCM, Token: []byte("fcm:token-1"), App: "app.dearpost.android"}

func TestGatewayRegisterAndSignal(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("main.example")
	h := x.mustRegister(wh, apnsToken)
	hf := x.mustRegister(wh, fcmToken)

	r := x.signal(wh, h, hf)
	if r[0].Status != dearpost.SignalSent || r[1].Status != dearpost.SignalSent {
		t.Fatalf("%+v", r)
	}
	if x.apns.count() != 1 || x.fcm.count() != 1 {
		t.Fatalf("apns %d fcm %d", x.apns.count(), x.fcm.count())
	}

	// Within the window: nothing is sent, the office asks again when the
	// window ends.
	x.clk.Advance(5 * time.Minute)
	r = x.signal(wh, h)
	if r[0].Status != dearpost.SignalLater || r[0].RetryAfter != uint64((15*time.Minute).Seconds()) {
		t.Fatalf("within window: %+v", r)
	}
	if x.apns.count() != 1 {
		t.Fatal("pushed within the window")
	}
	// A handle registered again for the same device shares the window.
	h2 := x.mustRegister(wh, apnsToken)
	if r := x.signal(wh, h2); r[0].Status != dearpost.SignalLater {
		t.Fatalf("second handle of the device: %+v", r)
	}
	x.clk.Advance(15 * time.Minute)
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("after the window: %+v", r)
	}
	if x.apns.count() != 2 {
		t.Fatal("no push after the window")
	}
}

func TestGatewayWindowIsPerOffice(t *testing.T) {
	x := newGWTest(t, nil)
	a := x.office("main.example")
	b := x.office("example.org")
	ha := x.mustRegister(a, apnsToken)
	hb := x.mustRegister(b, apnsToken)
	if r := x.signal(a, ha); r[0].Status != dearpost.SignalSent {
		t.Fatal(r)
	}
	// Office b must not learn that a woke the device a moment ago.
	if r := x.signal(b, hb); r[0].Status != dearpost.SignalSent {
		t.Fatalf("office b: %+v", r)
	}
}

// A post office reaches only the devices that registered with it: a handle
// opens for no other one, whatever it asks for and although the directory
// lists both.
func TestGatewayHandleBoundToOffice(t *testing.T) {
	x := newGWTest(t, nil)
	a := x.office("main.example")
	b := x.office("example.org")
	x.list(a, b)
	ha, fa := x.mustRegister(a, withTexts(apnsToken)), x.mustRegister(a, fcmToken)
	// Office b got hold of a's handles: they are dead for b.
	for _, notice := range []string{"", dearpost.NoticeLetters, dearpost.NoticeSecurity} {
		if r := x.notice(b, notice, ha, fa); r[0].Status != dearpost.SignalGone || r[1].Status != dearpost.SignalGone {
			t.Fatalf("foreign handles, notice %q: %+v", notice, r)
		}
	}
	if x.apns.count() != 0 || x.fcm.count() != 0 {
		t.Fatal("pushed for a foreign handle")
	}
	// Its own post office still reaches both.
	if r := x.notice(a, dearpost.NoticeSecurity, ha, fa); r[0].Status != dearpost.SignalSent || r[1].Status != dearpost.SignalSent {
		t.Fatalf("own handles: %+v", r)
	}
	// Garbage and expired handles are dead too.
	junk := bytes.Repeat([]byte{1}, HandleSize)
	copy(junk[1:5], x.gw.keys.id[:])
	x.clk.Advance(HandleTTL)
	if r := x.signal(a, ha, junk, []byte{1, 2, 3}); r[0].Status != dearpost.SignalGone || r[1].Status != dearpost.SignalGone || r[2].Status != dearpost.SignalGone {
		t.Fatalf("dead handles: %+v", r)
	}
}

func TestGatewayHandleOfAnotherMasterIsNotGone(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("main.example")
	h := x.mustRegister(wh, apnsToken)
	// The same gateway restarted with another handles.key.
	other, err := NewKeys(x.cfg.Keys.sign, bytes.Repeat([]byte{9}, masterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	x.cfg.Keys = other
	x.restart()
	r := x.signal(wh, h)
	if r[0].Status != dearpost.SignalLater || r[0].RetryAfter != uint64(laterMisconfigured.Seconds()) {
		t.Fatalf("handle of another master: %+v", r)
	}
	if x.gw.Stats.OtherMaster.Load() != 1 || x.apns.count() != 0 {
		t.Fatal("not counted, or pushed")
	}
}

// Any post office can send a handle that names another master secret. One
// office doing so is noted at Info. Only handles of another master secret
// from several established registrable domains, a good part of what they
// send, point at this instance's handles.key and are logged as a warning.
func TestGatewayForeignMasterWarnsOnlyFromSeveralDomains(t *testing.T) {
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	foreign := bytes.Repeat([]byte{7}, HandleSize)
	foreign[0] = handleVersion
	copy(foreign[1:5], []byte{0xde, 0xad, 0xbe, 0xef})
	noisy := x.office("noisy.example")
	x.establish(noisy)
	for range 5 {
		if r := x.signal(noisy, foreign, foreign); r[0].Status != dearpost.SignalLater {
			t.Fatalf("%+v", r)
		}
		x.clk.Advance(2 * time.Minute)
	}
	out := logs.String()
	if !strings.Contains(out, "level=INFO") || !strings.Contains(out, "handle_master_id=deadbeef") {
		t.Fatalf("not noted at Info with the id:\n%s", out)
	}
	warned := func() bool {
		return strings.Contains(logs.String(), "level=WARN") || strings.Contains(logs.String(), "level=ERROR")
	}
	if warned() {
		t.Fatalf("one office made the gateway warn:\n%s", out)
	}
	if x.gw.Stats.OtherMaster.Load() != 10 {
		t.Fatalf("counted %d", x.gw.Stats.OtherMaster.Load())
	}
	// Two more registrable domains, but new ones: made for the purpose.
	for _, d := range []string{"new1.example", "new2.example"} {
		x.signal(x.office(d), foreign, foreign, foreign)
	}
	if warned() {
		t.Fatal("warned for new domains")
	}
	// Established ones, but a small part of the handles they send.
	a, b := x.office("a.example.org"), x.office("b.example.org") // one registrable domain
	third := x.office("third.example")
	x.establish(a, third)
	good := x.mustRegister(third, apnsToken)
	many := make([][]byte, dearpost.MaxSignalHandles)
	for i := range many {
		many[i] = good
	}
	for range 3 {
		x.signal(third, many...)
	}
	x.signal(a, foreign)
	x.signal(b, foreign)
	x.signal(third, foreign)
	if warned() {
		t.Fatal("warned for a small share of the handles")
	}
	// A good part of them: the instance probably has the wrong file.
	for range 6 {
		x.signal(third, foreign, foreign, foreign, foreign, foreign)
	}
	if !warned() {
		t.Fatalf("no warning:\n%s", logs)
	}
}

// foreignHandle is a handle that names the master secret deadbeef.
func foreignHandle() []byte {
	h := bytes.Repeat([]byte{7}, HandleSize)
	h[0] = handleVersion
	copy(h[1:5], []byte{0xde, 0xad, 0xbe, 0xef})
	return h
}

// A new instance with the wrong handles.key knows no established domain,
// so all of the handles of 20 post offices naming another master secret
// raised no warning. While it knows fewer than three established domains,
// nearly all handles of at least three domains do.
func TestGatewayForeignMasterWarnsOnANewInstance(t *testing.T) {
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	own := x.office("own.example")
	x.signal(own, x.mustRegister(own, apnsToken)) // one of its own: rule two is out
	many := make([][]byte, 50)
	for i := range many {
		many[i] = foreignHandle()
	}
	for i := range 2 {
		x.signal(x.office(fmt.Sprintf("d%d.example", i)), many...)
	}
	if strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("two domains made it warn:\n%s", logs)
	}
	for i := 2; i < 20; i++ {
		x.clk.Advance(time.Minute) // the lookups of new post offices from one address
		x.signal(x.office(fmt.Sprintf("d%d.example", i)), many...)
	}
	if !strings.Contains(logs.String(), "level=WARN msg=\"nearly all handles") {
		t.Fatalf("no warning:\n%s", logs)
	}
}

// On a new instance, none of the first handles naming its own master secret
// is the other sign of the wrong handles.key.
func TestGatewayForeignMasterWarnsWithoutOwnHandles(t *testing.T) {
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	many := make([][]byte, 60)
	for i := range many {
		many[i] = foreignHandle()
	}
	o := x.office("one.example")
	x.signal(o, many...)
	if strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("warned before %d handles:\n%s", newMasterMin, logs)
	}
	x.clk.Advance(time.Minute)
	x.signal(o, many...)
	if !strings.Contains(logs.String(), "none of the handles") {
		t.Fatalf("no warning:\n%s", logs)
	}
}

// A refusal that depends on the token, which the post office chooses, is
// logged once a minute, not once per signal.
func TestGatewayRefusalsAreLoggedOnceAMinute(t *testing.T) {
	logs := &lockedBuffer{}
	x := newGWTest(t, func(c *Config) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	wh := x.office("main.example")
	x.apns.setOutcome(func(Target) Outcome { return Outcome{Result: Failed, Reason: "BadExpirationDate"} })
	for i := range byte(5) {
		tok := apnsToken
		tok.Token = bytes.Repeat([]byte{i + 1}, 32)
		if r := x.signal(wh, x.mustRegister(wh, tok)); r[0].Status != dearpost.SignalLater {
			t.Fatalf("%+v", r)
		}
	}
	if n := strings.Count(logs.String(), "push service refused a signal"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
	if x.gw.Stats.Failed.Load() != 5 {
		t.Fatal("not counted")
	}
}

func TestGatewayGoneRevokesToken(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("main.example")
	h := x.mustRegister(wh, apnsToken)
	x.apns.setOutcome(func(Target) Outcome { return Outcome{Result: Gone, Reason: "Unregistered"} })
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalGone {
		t.Fatalf("%+v", r)
	}
	// The push service is not asked again for this token.
	var asked atomic.Int32
	x.apns.setOutcome(func(Target) Outcome { asked.Add(1); return Outcome{Result: Delivered} })
	x.clk.Advance(time.Hour)
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalGone || asked.Load() != 0 {
		t.Fatalf("revoked handle: %+v, asked %d", r, asked.Load())
	}
	// The app was reinstalled and the device registered the token anew.
	h2 := x.mustRegister(wh, apnsToken)
	if r := x.signal(wh, h2); r[0].Status != dearpost.SignalSent {
		t.Fatalf("new registration after the token came back: %+v", r)
	}
}

func TestGatewayRetryReleasesWindow(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("main.example")
	h := x.mustRegister(wh, apnsToken)
	x.apns.setOutcome(func(Target) Outcome {
		return Outcome{Result: Retry, RetryAfter: 40 * time.Second, Reason: "ServiceUnavailable"}
	})
	r := x.signal(wh, h)
	if r[0].Status != dearpost.SignalLater || r[0].RetryAfter != 40 {
		t.Fatalf("%+v", r)
	}
	x.apns.setOutcome(nil)
	x.clk.Advance(40 * time.Second)
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
		t.Fatalf("retry blocked by the window: %+v", r)
	}
	// A failure that is not about the token waits longer.
	x.clk.Advance(time.Hour)
	x.apns.setOutcome(func(Target) Outcome { return Outcome{Result: Failed, Reason: "TopicDisallowed"} })
	if r := x.signal(wh, h); r[0].Status != dearpost.SignalLater || r[0].RetryAfter < uint64(laterFailed.Seconds()) {
		t.Fatalf("failed: %+v", r)
	}
}

func TestGatewayBusy(t *testing.T) {
	x := newGWTest(t, func(c *Config) { c.SendConcurrency = 1; c.SlotWait = 50 * time.Millisecond })
	wh := x.office("main.example")
	h1 := x.mustRegister(wh, apnsToken)
	tok2 := apnsToken
	tok2.Token = bytes.Repeat([]byte{0x77}, 32)
	h2 := x.mustRegister(wh, tok2)
	block := make(chan struct{})
	x.apns.setBlock(block)
	done := make(chan []dearpost.SignalResult, 1)
	go func() {
		r, err := x.trySignal(wh, h1)
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	// Wait until the first send holds the only slot.
	for held, _ := x.gw.send.slots[dearpost.PushPlatformAPNs].inUse(); held == 0; held, _ = x.gw.send.slots[dearpost.PushPlatformAPNs].inUse() {
		time.Sleep(time.Millisecond)
	}
	if r := x.signal(wh, h2); r[0].Status != dearpost.SignalLater || r[0].RetryAfter != uint64(laterBusy.Seconds()) {
		t.Fatalf("no slot: %+v", r)
	}
	close(block)
	if r := <-done; len(r) != 1 || r[0].Status != dearpost.SignalSent {
		t.Fatalf("first: %+v", r)
	}
	// The refused device was not marked as pushed.
	x.apns.setBlock(nil)
	if r := x.signal(wh, h2); r[0].Status != dearpost.SignalSent {
		t.Fatalf("after busy: %+v", r)
	}
}

func TestGatewayRateLimits(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		c.OfficeSignalsPerHour, c.OfficeSignalBurst = 3600, 4*dearpost.MaxSignalHandles
		c.OfficeRegistrationsPerHour, c.OfficeRegistrationBurst = 3600, 4
	})
	wh := x.office("main.example")
	h := x.mustRegister(wh, apnsToken)
	for range 3 {
		x.mustRegister(wh, fcmToken)
	}
	if _, status, e := x.register(wh, apnsToken); status != http.StatusTooManyRequests || e.Error != dearpost.ErrCodeRateLimited {
		t.Fatalf("registration limit: %d %+v", status, e)
	}
	for range 4 {
		x.signal(wh, slices.Repeat([][]byte{h}, dearpost.MaxSignalHandles)...)
	}
	var out dearpost.SignalResponse
	if status, e := x.call(wh, "/v0/signal", dearpost.SignalRequest{Handles: [][]byte{h}}, &out); status != http.StatusTooManyRequests || e.Error != dearpost.ErrCodeRateLimited {
		t.Fatalf("signal limit: %d %+v", status, e)
	}
	// Another office has its own budget.
	other := x.office("example.org")
	x.mustRegister(other, apnsToken)
}

func TestGatewayRejectsBadRequests(t *testing.T) {
	x := newGWTest(t, func(c *Config) {
		c.BlockedOffices = []string{"blocked.example"}
		c.NetworkLookupBurst = 1000 // the bad requests all come from one address
	})
	wh := x.office("main.example")
	d := x.descriptor()
	seal := func(domain string, tok dearpost.PushToken) dearpost.SealedPushToken {
		s, err := dearpost.SealPushToken(d, domain, tok)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	fresh := apnsToken
	fresh.Time = uint64(x.clk.Now().Unix())
	expect := func(name string, status int, code string, o testOffice, path string, in any) {
		t.Helper()
		got, e := x.call(o, path, in, nil)
		if got != status || e.Error != code {
			t.Errorf("%s: got %d %+v, want %d %s", name, got, e, status, code)
		}
	}
	expect("sealed for another office", 400, dearpost.ErrCodeBadRequest, wh, "/v0/register", dearpost.GatewayRegisterRequest{Sealed: seal("example.org", fresh)})
	old := fresh
	old.Time -= uint64((dearpost.PushTokenMaxAge + time.Minute).Seconds())
	expect("old sealed token", 400, dearpost.ErrCodeBadRequest, wh, "/v0/register", dearpost.GatewayRegisterRequest{Sealed: seal("main.example", old)})
	other := fresh
	other.App = "com.someone.else"
	expect("app not served", 403, dearpost.ErrCodeForbidden, wh, "/v0/register", dearpost.GatewayRegisterRequest{Sealed: seal("main.example", other)})
	retired := seal("main.example", fresh)
	retired.KEMKeyID -= 2
	expect("retired key", 400, dearpost.ErrCodeBadRequest, wh, "/v0/register", dearpost.GatewayRegisterRequest{Sealed: retired})
	expect("empty signal", 400, dearpost.ErrCodeBadRequest, wh, "/v0/signal", dearpost.SignalRequest{})
	many := make([][]byte, dearpost.MaxSignalHandles+1)
	for i := range many {
		many[i] = []byte{1}
	}
	expect("too many handles", 400, dearpost.ErrCodeBadRequest, wh, "/v0/signal", dearpost.SignalRequest{Handles: many})

	// Unknown post office, wrong key, blocked office.
	stranger, _ := dearpost.NewSigningKey()
	expect("unknown office", 401, dearpost.ErrCodeUnauthorized, testOffice{domain: "nowhere.example", key: stranger}, "/v0/signal", dearpost.SignalRequest{Handles: [][]byte{{1}}})
	expect("wrong key", 401, dearpost.ErrCodeUnauthorized, testOffice{domain: "main.example", key: stranger}, "/v0/signal", dearpost.SignalRequest{Handles: [][]byte{{1}}})
	x.office("blocked.example")
	expect("blocked", 403, dearpost.ErrCodeForbidden, testOffice{domain: "blocked.example", key: stranger}, "/v0/signal", dearpost.SignalRequest{Handles: [][]byte{{1}}})

	// Unsigned and replayed requests.
	body := dearpost.MustMarshal(dearpost.SignalRequest{Handles: [][]byte{{1}}})
	req, _ := http.NewRequest(http.MethodPost, x.srv.URL+"/v0/signal", bytes.NewReader(body))
	if status, _ := x.do(req, nil); status != 401 {
		t.Errorf("unsigned: %d", status)
	}
	req, _ = http.NewRequest(http.MethodPost, x.srv.URL+"/v0/signal", bytes.NewReader(body))
	dearpost.SignRequest(req, body, dearpost.HeaderOffice, wh.domain, wh.key, x.clk.Now())
	replay := req.Clone(context.Background())
	replay.Body = io.NopCloser(bytes.NewReader(body))
	if status, _ := x.do(req, nil); status != 200 {
		t.Errorf("first: %d", status)
	}
	if status, _ := x.do(replay, nil); status != 401 {
		t.Errorf("replay: %d", status)
	}
}

// Forged requests from the office's own address are refused, as
// unauthorized while the network's budget lasts and then without a
// signature check, with or without the body hash in the headers; the
// office, with its ticket, is not held up.
func TestGatewayForgedSignatureDoesNotBlockOffice(t *testing.T) {
	for _, hashed := range []bool{true, false} {
		t.Run(fmt.Sprint("hashed=", hashed), func(t *testing.T) {
			x := newGWTest(t, func(c *Config) { c.PeerRequestBurst = 1000 })
			wh := x.office("main.example")
			h := x.mustRegister(wh, apnsToken)
			forger, _ := dearpost.NewSigningKey()
			checked := 0
			for i := range 30 {
				req := x.signed(testOffice{domain: wh.domain, key: forger}, "/v0/signal", dearpost.SignalRequest{Handles: [][]byte{h}})
				if !hashed {
					req.Header.Del(dearpost.HeaderBodySHA256)
				}
				switch s, _ := x.do(req, nil); {
				case s == http.StatusUnauthorized && i == checked:
					checked++
				case s != http.StatusTooManyRequests:
					t.Fatalf("forged %d: %d", i, s)
				}
			}
			if checked == 0 || checked > x.gw.cfg.NetworkLookupBurst {
				t.Fatalf("%d forged signatures checked", checked)
			}
			if r := x.signal(wh, h); r[0].Status != dearpost.SignalSent {
				t.Fatalf("real office after forgeries: %+v", r)
			}
			x.offs.mu.Lock()
			calls := x.offs.calls
			x.offs.mu.Unlock()
			// Registration, the forgeries (one refresh) and the real signal.
			if calls > 14 {
				t.Fatalf("%d descriptor lookups", calls)
			}
		})
	}
}

func TestGatewayUnknownOfficeLookupsAreCached(t *testing.T) {
	x := newGWTest(t, nil)
	stranger, _ := dearpost.NewSigningKey()
	o := testOffice{domain: "nowhere.example", key: stranger}
	for range 5 {
		x.call(o, "/v0/signal", dearpost.SignalRequest{Handles: [][]byte{{1}}}, nil)
	}
	x.offs.mu.Lock()
	calls := x.offs.calls
	x.offs.mu.Unlock()
	if calls != 1 {
		t.Fatalf("%d lookups for one unknown domain", calls)
	}
}

func TestGatewayDescriptorRotates(t *testing.T) {
	x := newGWTest(t, nil)
	wh := x.office("main.example")
	d1 := x.descriptor()
	if d1.URL != "https://push.dearpost.app" || d1.KEMKeyID != uint64(Epoch(x.clk.Now())) {
		t.Fatalf("%+v", d1)
	}
	tok := apnsToken
	x.clk.Advance(KeyEpoch)
	d2 := x.descriptor()
	if d2.KEMKeyID != d1.KEMKeyID+1 || bytes.Equal(d2.KEMKey, d1.KEMKey) {
		t.Fatal("KEM key did not rotate")
	}
	// A token sealed to the previous key is still accepted (if fresh).
	tok.Time = uint64(x.clk.Now().Unix())
	sealedOld, _ := dearpost.SealPushToken(d1, wh.domain, tok)
	var out dearpost.GatewayRegisterResponse
	if status, e := x.call(wh, "/v0/register", dearpost.GatewayRegisterRequest{Sealed: sealedOld}, &out); status != 200 {
		t.Fatalf("previous key: %d %+v", status, e)
	}
}

func TestGenTable(t *testing.T) {
	g := newGenTable(3, time.Minute)
	now := time.Unix(1000, 0)
	k := func(i byte) [16]byte { return [16]byte{i} }
	g.put(k(1), 1, now)
	g.put(k(2), 2, now)
	g.put(k(3), 3, now)
	g.put(k(4), 4, now) // full: an older entry makes room
	if v, ok := g.get(k(4), now); !ok || v != 4 {
		t.Fatal("new entry refused in a full table")
	}
	if g.size() != 3 {
		t.Fatalf("%d entries, bound 3", g.size())
	}
	now = now.Add(time.Minute) // rotate: everything moves to the old generation
	g.put(k(5), 5, now)        // full: an entry of the old generation goes first
	if v, ok := g.get(k(5), now); !ok || v != 5 || g.size() != 3 {
		t.Fatalf("after rotation: %v %v, %d entries", v, ok, g.size())
	}
	g.put(k(4), 44, now) // moves to the current generation
	now = now.Add(time.Minute)
	if v, ok := g.get(k(4), now); !ok || v != 44 {
		t.Fatal("refreshed entry lost")
	}
	for _, i := range []byte{1, 2, 3} {
		if _, ok := g.get(k(i), now); ok {
			t.Fatalf("entry %d kept after two rotations", i)
		}
	}
	now = now.Add(5 * time.Minute)
	g.get(k(9), now)
	if g.size() != 0 {
		t.Fatalf("%d entries after a long pause", g.size())
	}
	// Reservations.
	w := newGenTable(10, 20*time.Minute)
	now = time.Unix(5000, 0)
	prev, wait := w.reserve(k(1), now, 20*time.Minute)
	if wait != 0 || prev != 0 {
		t.Fatal("first reservation")
	}
	if _, wait := w.reserve(k(1), now.Add(time.Minute), 20*time.Minute); wait != 19*time.Minute {
		t.Fatalf("second reservation: %v", wait)
	}
	w.release(k(1), now, prev)
	if _, wait := w.reserve(k(1), now.Add(time.Minute), 20*time.Minute); wait != 0 {
		t.Fatal("released window still blocks")
	}
	// A full table never refuses a reservation: losing an old window costs
	// at most one extra push.
	full := newGenTable(1, time.Minute)
	full.reserve(k(1), now, time.Second)
	if _, wait := full.reserve(k(2), now, time.Second); wait != 0 || full.size() != 1 {
		t.Fatal("reservation refused in a full table")
	}
	if _, wait := full.reserve(k(2), now, time.Hour); wait == 0 {
		t.Fatal("new reservation not kept")
	}
}
