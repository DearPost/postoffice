package office

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/attest"
	"github.com/DearPost/postoffice/internal/attest/attesttest"
	"github.com/DearPost/postoffice/internal/resolver"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

const (
	testAppID      = "TEAMID1234.app.dearpost.ios"
	testAppleAud   = "app.dearpost.ios"
	testGoogleAud  = "1234-android.apps.googleusercontent.com"
	testPlayPkg    = "app.dearpost.android"
	testAppleTeam  = "TEAMID1234"
	googleIssuer   = "https://accounts.google.com"
	testHostedName = "example.org"
)

// testConfig is the one place tests build an office Config: one domain,
// a fresh data directory, open registration, a quiet logger. Tests change
// what they need on the copy.
func testConfig(t *testing.T, domain string) Config {
	return Config{
		Domains:           []string{domain},
		APIBase:           "https://post." + domain,
		DataDir:           t.TempDir(),
		CacheBytes:        1 << 30,
		Registration:      RegistrationOpen,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		DirectPassTimeout: 2 * time.Second,
	}
}

// fakeDNS serves TXT and SRV records for hosted domain tests.
// fakeDNS stands for a validating resolver without a cache in front of
// signed zones: its answers are validated and shown fresh unless told
// otherwise.
type fakeDNS struct {
	mu       sync.Mutex
	txt      map[string][]string
	srv      map[string][]*net.SRV
	fail     bool           // answer every lookup with a temporary error
	lookups  map[string]int // TXT lookups per name
	invalid  bool           // the resolver is not shown to validate DNSSEC and keep nothing
	unsigned bool           // the zones are not signed: no answer is validated
	stale    bool           // answers come from a cache, with a TTL above 0
	unfresh  bool           // answers have a TTL of 0 but are not shown fresh: the zones' servers serve something else, or do not answer
	dead     bool           // the resolver does not answer at all (with fail)
}

func (d *fakeDNS) answer() resolver.Answer {
	a := resolver.Answer{Authenticated: !d.unsigned, Fresh: !d.stale && !d.unfresh}
	if d.stale {
		a.TTL = time.Hour
	}
	return a
}

func (d *fakeDNS) Alive(context.Context) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.dead
}

func (d *fakeDNS) LookupTXTAnswer(ctx context.Context, name string) ([]string, resolver.Answer, error) {
	v, err := d.LookupTXT(ctx, name)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail {
		return nil, resolver.Answer{}, err
	}
	return v, d.answer(), err
}

func (d *fakeDNS) LookupSRVAnswer(ctx context.Context, service, proto, name string) ([]*net.SRV, resolver.Answer, error) {
	_, v, err := d.LookupSRV(ctx, service, proto, name)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail {
		return nil, resolver.Answer{}, err
	}
	return v, d.answer(), err
}

func (d *fakeDNS) setZones(unsigned, stale bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.unsigned, d.stale = unsigned, stale
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{txt: map[string][]string{}, srv: map[string][]*net.SRV{}, lookups: map[string]int{}}
}

func (d *fakeDNS) Counts(context.Context) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.invalid
}

func (d *fakeDNS) setValidates(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.invalid = !on
}

func (d *fakeDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lookups[name]++
	if d.fail {
		return nil, &net.DNSError{Err: "timeout", Name: name, IsTimeout: true, IsTemporary: true}
	}
	if v, ok := d.txt[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (d *fakeDNS) LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	full := "_" + service + "._" + proto + "." + name
	if d.fail {
		return "", nil, &net.DNSError{Err: "timeout", Name: full, IsTimeout: true, IsTemporary: true}
	}
	if v, ok := d.srv[full]; ok {
		return full, v, nil
	}
	return "", nil, &net.DNSError{Err: "no such host", Name: full, IsNotFound: true}
}

func (d *fakeDNS) set(st dearpost.DomainStatus) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.txt[st.TXTName] = append(d.txt[st.TXTName], "v=spf1 -all", st.TXTValue)
	d.srv[st.SRVName] = []*net.SRV{{Target: st.SRVTarget + ".", Port: uint16(st.SRVPort), Priority: 0, Weight: 0}}
}

func (d *fakeDNS) clear(st dearpost.DomainStatus) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.txt, st.TXTName)
	delete(d.srv, st.SRVName)
}

// txtLookups returns the TXT lookups of a name, or of all names if empty.
func (d *fakeDNS) txtLookups(name string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if name != "" {
		return d.lookups[name]
	}
	n := 0
	for _, c := range d.lookups {
		n += c
	}
	return n
}

func (d *fakeDNS) setFail(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fail = on
}

// providers are the stand-ins for Apple and Google shared by a world.
type providers struct {
	apple, google *attesttest.OIDC
	ca            *attesttest.AppAttestCA
	play          *attesttest.Play
	dc            *attesttest.DeviceCheck
	cert          []byte
	dns           *fakeDNS
}

// newAttestedWorld starts offices with attested registration against
// local stand-ins for Apple and Google.
func newAttestedWorld(t *testing.T, deviceLimit int, domains ...string) (*world, *providers) {
	t.Helper()
	p := &providers{dns: newFakeDNS()}
	cert := sha256.Sum256([]byte("app signing certificate"))
	p.cert = cert[:]
	w := newWorldWith(t, 1<<30, func(w *world, c *Config) {
		if p.apple == nil {
			p.apple = attesttest.NewOIDC(attest.AppleIssuer)
			p.google = attesttest.NewOIDC(googleIssuer)
			p.ca = attesttest.NewAppAttestCA(w.clk.Now)
			p.play = attesttest.NewPlay(testPlayPkg, w.clk.Now)
			p.dc = attesttest.NewDeviceCheck(testAppleTeam, w.clk.Now)
			t.Cleanup(func() { p.apple.Close(); p.google.Close(); p.play.Close(); p.dc.Close() })
		}
		ap := attest.AppleProvider([]string{testAppleAud})
		ap.Keys.URL, ap.Keys.Now = p.apple.KeysURL(), w.clk.Now
		gp := attest.GoogleProvider([]string{testGoogleAud})
		gp.Keys.URL, gp.Keys.Now = p.google.KeysURL(), w.clk.Now
		ids := attest.NewIDTokens(ap, gp)
		ids.Now = w.clk.Now
		sa, err := attest.ParseServiceAccount(p.play.ServiceAccountJSON(), attest.PlayIntegrityScope)
		if err != nil {
			t.Fatal(err)
		}
		sa.Now = w.clk.Now
		c.Registration = RegistrationAttested
		c.SignIn = ids
		c.AppAttest = &attest.AppAttest{AppID: testAppID, Roots: p.ca.Roots(), Now: w.clk.Now}
		c.Play = &attest.PlayIntegrity{Package: testPlayPkg, CertDigests: [][]byte{p.cert}, Tokens: sa, BaseURL: p.play.Server.URL, Now: w.clk.Now}
		c.DeviceCheck = &attest.DeviceCheck{TeamID: p.dc.TeamID, KeyID: p.dc.KeyID, Key: p.dc.Key, BaseURL: p.dc.Server.URL, Now: w.clk.Now}
		c.DeviceLimit = deviceLimit
		c.DNS, c.LookupDNS = p.dns, p.dns
		// The hosted test domain is served by a.test; other offices find
		// it there, as they would through its SRV record.
		if base, ok := c.Peers["a.test"]; ok {
			c.Peers[testHostedName] = base
		}
	}, domains...)
	return w, p
}

// iosApp attests requests like the iOS app: Sign in with Apple and App
// Attest (an attestation for the first request of the key, assertions
// after).
type iosApp struct {
	p           *providers
	clk         *clock
	sub         string
	dev         *attesttest.AppAttestDevice
	deviceToken []byte
	sendToken   []byte // if set, sent in place of the token that was attested
	attested    bool
	nonce       func(binding []byte) string // overrides the sign-in nonce
}

func (p *providers) ios(clk *clock, sub string) *iosApp {
	return &iosApp{p: p, clk: clk, sub: sub, dev: p.ca.NewDevice(testAppID, false), deviceToken: []byte("dc-" + sub)}
}

func (a *iosApp) Attest(ctx context.Context, binding []byte) (dearpost.Attestation, error) {
	nonce := dearpost.BindingNonce(binding)
	if a.nonce != nil {
		nonce = a.nonce(binding)
	}
	att := dearpost.Attestation{
		SignIn:      dearpost.SignInApple,
		IDToken:     a.p.apple.IDToken(a.sub, testAppleAud, nonce, a.clk.Now()),
		KeyID:       a.dev.KeyID(),
		DeviceToken: a.deviceToken,
	}
	cdh := dearpost.AppAttestClientData(binding, a.deviceToken)
	if !a.attested {
		att.Kind, att.Token = dearpost.AttestAppAttest, a.dev.Attest(cdh)
		a.attested = true
	} else {
		att.Kind, att.Token = dearpost.AttestAppAttestAssertion, a.dev.Assert(cdh)
	}
	if a.sendToken != nil {
		att.DeviceToken = a.sendToken
	}
	return att, nil
}

// androidApp attests requests like the Android app: Sign in with Google
// and Play Integrity.
type androidApp struct {
	p      *providers
	clk    *clock
	sub    string
	device string
	token  attesttest.PlayToken
}

func (p *providers) android(clk *clock, sub, device string) *androidApp {
	return &androidApp{p: p, clk: clk, sub: sub, device: device}
}

func (a *androidApp) Attest(ctx context.Context, binding []byte) (dearpost.Attestation, error) {
	t := a.token
	t.Device, t.RequestHash = a.device, dearpost.BindingNonce(binding)
	if t.CertDigest == nil {
		t.CertDigest = a.p.cert
	}
	return dearpost.Attestation{
		Kind:    dearpost.AttestPlayIntegrity,
		Token:   []byte(a.p.play.Issue(t)),
		SignIn:  dearpost.SignInGoogle,
		IDToken: a.p.google.IDToken(a.sub, testGoogleAud, dearpost.BindingNonce(binding), a.clk.Now()),
	}, nil
}

func (w *world) newClient(address string) *client.Client {
	w.t.Helper()
	_, domain := dearpost.SplitAddress(address)
	o := w.offices[domain]
	if o == nil {
		for _, x := range w.offices {
			if x.isHosted(domain) {
				o = x
			}
		}
	}
	d, err := dearpost.NewDevice(address, nil, w.clk.Now())
	if err != nil {
		w.t.Fatal(err)
	}
	c := client.New(o.base, d)
	c.Now = w.clk.Now
	return c
}

func (w *world) register(address string, a client.Attester, grant []byte) (*client.Client, error) {
	c := w.newClient(address)
	_, err := c.RegisterWith(context.Background(), client.RegisterOptions{Prekeys: 10, Attester: a, Grant: grant})
	return c, err
}

func errCode(err error) string {
	var ae *client.APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	if err == nil {
		return ""
	}
	return "other: " + err.Error()
}

// TestRegistrationBodyStall: requests whose body never arrives hold no
// in-flight slot of their network and are dropped after a deadline.
func TestRegistrationBodyStall(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	o.bodyTimeout = 500 * time.Millisecond
	host := strings.TrimPrefix(o.base, "http://")
	var conns []net.Conn
	for range maxRegistrationsInFlight + 1 {
		c, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST /v0/register HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
		conns = append(conns, c)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := w.register("victim@a.test", p.ios(w.clk, "victim"), nil); err != nil {
		t.Fatalf("registration while bodies stall: %v", err)
	}
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.Contains(line, "408") {
			t.Fatalf("stalled body: %q %v", line, err)
		}
	}
}

// TestRegistrationSlowBody: a body that keeps arriving, slowly, has time
// in proportion to its length; the first request carries at most
// dearpost.MaxFirstPrekeys one-time prekeys.
func TestRegistrationSlowBody(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	if d := o.bodyDeadline(64<<10, maxSmallBody); d != 30*time.Second+16*time.Second {
		t.Fatalf("deadline for 64 KB: %v", d)
	}
	if d := o.bodyDeadline(-1, maxSmallBody); d != 30*time.Second+256*time.Second {
		t.Fatalf("deadline without a length: %v", d)
	}
	if d := o.bodyDeadline(1<<30, 1<<30); d != maxBodyTime {
		t.Fatalf("deadline for 1 GB: %v", d)
	}
	// Scaled down: 0.5 s plus 100 KB a second; 300 KB sent at 200 KB a
	// second arrive in time, and are then read as the bad request they are.
	o.bodyTimeout, o.bodyRate = 500*time.Millisecond, 100<<10
	c, err := net.Dial("tcp", strings.TrimPrefix(o.base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const size = 300 << 10
	fmt.Fprintf(c, "POST /v0/register HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", size)
	chunk := make([]byte, 20<<10)
	for sent := 0; sent < size; sent += len(chunk) {
		if _, err := c.Write(chunk); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.Contains(line, "400") {
		t.Fatalf("slow but steady body: %q %v", line, err)
	}
	// More one-time prekeys than the first request may carry.
	ctx := context.Background()
	cl := w.newClient("anna@a.test")
	rec, _ := dearpost.NewRecord(cl.Device.Identity, cl.Device.Address, 1, []dearpost.DeviceCertificate{cl.Device.Cert}, nil)
	keys, _ := cl.Device.MakePrekeys(dearpost.MaxFirstPrekeys+1, true, w.clk.Now())
	ch, err := cl.Challenge(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req := dearpost.RegisterRequest{Record: rec, Prekeys: keys, Challenge: ch.Challenge}
	req.Attestation, _ = p.ios(w.clk, "anna-apple").Attest(ctx, req.Binding())
	resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(dearpost.MustMarshal(req)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("%d one-time prekeys at registration: %d", dearpost.MaxFirstPrekeys+1, resp.StatusCode)
	}
	if _, err := w.register("anna@a.test", p.ios(w.clk, "anna-apple"), nil); err != nil {
		t.Fatalf("registration with %d: %v", dearpost.MaxFirstPrekeys, err)
	}
}

// recordBody is a transport that keeps the body of the requests to path.
type recordBody struct {
	path string
	body *[]byte
}

func (r recordBody) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == r.path && req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		*r.body = b
		req.Body = io.NopCloser(bytes.NewReader(b))
	}
	return http.DefaultTransport.RoundTrip(req)
}

// TestRegisterRequestAge: a register request held up in transit for longer
// than dearpost.MaxRegisterAge (a challenge's life plus the clock skew) is
// refused, so it never creates an address whose keys the app has dropped:
// the name stays free and the account keeps its places. A request whose
// active_from is just at the bound passes. The same holds on an office
// with open registration, where no challenge bounds a request.
func TestRegisterRequestAge(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	post := func(req dearpost.RegisterRequest) (int, string) {
		t.Helper()
		resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(dearpost.MustMarshal(req)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var e dearpost.ErrorResponse
		data, _ := io.ReadAll(resp.Body)
		dearpost.Unmarshal(data, &e)
		return resp.StatusCode, e.Error
	}
	build := func(c *client.Client, account string, open bool) dearpost.RegisterRequest {
		t.Helper()
		rec, _ := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
		keys, _ := c.Device.MakePrekeys(1, true, w.clk.Now())
		req := dearpost.RegisterRequest{Record: rec, Prekeys: keys, Attestation: dearpost.Attestation{Kind: dearpost.AttestNone}}
		if !open {
			ch, err := c.Challenge(ctx)
			if err != nil {
				t.Fatal(err)
			}
			req.Challenge = ch.Challenge
			req.Attestation, _ = p.ios(w.clk, account).Attest(ctx, req.Binding())
		}
		return req
	}
	bound := uint64(dearpost.MaxRegisterAge / time.Second)

	// Built now and held for longer than the bound.
	held := build(w.newClient("anna@a.test"), "anna-apple", false)
	w.clk.Advance(dearpost.MaxRegisterAge + time.Second)
	if status, code := post(held); status != http.StatusForbidden || code != dearpost.ErrCodeRequestExpired {
		t.Fatalf("a request held for longer than %v: %d %s", dearpost.MaxRegisterAge, status, code)
	}
	// A fresh challenge does not make an old record new.
	old := w.newClient("anna@a.test")
	old.Device.SetActiveFrom(uint64(w.clk.Now().Unix()) - bound - 1)
	if status, code := post(build(old, "anna-apple", false)); code != dearpost.ErrCodeRequestExpired {
		t.Fatalf("an old record with a fresh challenge: %d %s", status, code)
	}
	// One at the bound is too old by the time it would be stored.
	at := w.newClient("anna@a.test")
	at.Device.SetActiveFrom(uint64(w.clk.Now().Unix()) - bound)
	if status, code := post(build(at, "anna-apple", false)); code != dearpost.ErrCodeRequestExpired {
		t.Fatalf("a record at the bound: %d %s", status, code)
	}
	// One in its last minute is stored only with a minute to spare: it is
	// told to come back once it is too old, as a copy of it may still be
	// storing the address until then.
	last := w.newClient("anna@a.test")
	last.Device.SetActiveFrom(uint64(w.clk.Now().Unix()) - bound + 30)
	resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(dearpost.MustMarshal(build(last, "anna-apple", false))))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ra := resp.Header.Get("Retry-After"); resp.StatusCode != http.StatusServiceUnavailable || ra != "31" {
		t.Fatalf("a record in its last minute: %d, Retry-After %q", resp.StatusCode, ra)
	}
	// Nothing was created: the name is free, and the account has all of
	// its places. The first record is a minute and a second short of the
	// bound.
	spare := uint64((lateAgeMargin + time.Second) / time.Second)
	for i, name := range []string{"anna@a.test", "anna.second@a.test", "anna.third@a.test"} {
		c := w.newClient(name)
		if i == 0 {
			c.Device.SetActiveFrom(uint64(w.clk.Now().Unix()) - bound + spare)
		}
		if status, code := post(build(c, "anna-apple", false)); status != http.StatusCreated {
			t.Fatalf("%s after the refused requests: %d %s", name, status, code)
		}
	}

	// Open registration: no challenge, the same bound.
	o.cfg.Registration = RegistrationOpen
	held = build(w.newClient("boris@a.test"), "", true)
	w.clk.Advance(dearpost.MaxRegisterAge + time.Second)
	if status, code := post(held); status != http.StatusForbidden || code != dearpost.ErrCodeRequestExpired {
		t.Fatalf("open registration, a request held for longer than %v: %d %s", dearpost.MaxRegisterAge, status, code)
	}
	at = w.newClient("boris@a.test")
	at.Device.SetActiveFrom(uint64(w.clk.Now().Unix()) - bound + spare)
	if status, code := post(build(at, "", true)); status != http.StatusCreated {
		t.Fatalf("open registration, a request a minute short of the bound: %d %s", status, code)
	}
}

// TestRegistrationReplayWeeksLater: an app that lost the answer to its
// registration sends the same request again, even after its last-resort
// prekey expired, and gets the same success, never a refusal that would
// make it drop the keys of an address that exists.
func TestRegistrationReplayWeeksLater(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	var body []byte
	c := w.newClient("anna@a.test")
	c.HTTP = &http.Client{Transport: recordBody{path: "/v0/register", body: &body}}
	rec, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 10, Attester: p.ios(w.clk, "anna-apple")})
	if err != nil {
		t.Fatal(err)
	}
	replay := func(when string) {
		t.Helper()
		resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		var lr dearpost.LookupResponse
		if resp.StatusCode != http.StatusCreated || dearpost.Unmarshal(data, &lr) != nil || !bytes.Equal(dearpost.MustMarshal(lr.Record), dearpost.MustMarshal(rec)) {
			t.Fatalf("replay %s: %d %x", when, resp.StatusCode, data)
		}
	}
	w.clk.Advance(15 * 24 * time.Hour)
	replay("after 15 days")
	// Another request for the same name is still refused.
	if _, err := w.register("anna@a.test", p.ios(w.clk, "other-apple"), nil); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("another registration of the name: %v", err)
	}
	// Registration closed meanwhile, say during a wave of spam: the replay
	// still succeeds, a new address does not.
	o.cfg.Registration = RegistrationClosed
	replay("while registration is closed")
	if _, err := w.register("boris@a.test", p.ios(w.clk, "boris-apple"), nil); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("new address while registration is closed: %v", err)
	}
	// Anything but the stored record is refused as closed before it is
	// verified: a record with a broken signature, and another one for the
	// taken name, which an open office answers name-taken.
	var req dearpost.RegisterRequest
	if err := dearpost.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	req.Record.Sig.Ed25519 = append([]byte(nil), req.Record.Sig.Ed25519...)
	req.Record.Sig.Ed25519[0] ^= 1
	resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(dearpost.MustMarshal(req)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a broken record while registration is closed: %d", resp.StatusCode)
	}
	if _, err := w.register("anna@a.test", p.ios(w.clk, "other-apple"), nil); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("another registration of the name while closed: %v", err)
	}
}

func TestAttestedRegistrationIOS(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	app := p.ios(w.clk, "apple-subject-001")
	for _, name := range []string{"anna@a.test", "anna.work@a.test", "anna.home@a.test"} {
		if _, err := w.register(name, app, nil); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	// The account has used its three addresses, on any device.
	if _, err := w.register("anna.four@a.test", p.ios(w.clk, "apple-subject-001"), nil); errCode(err) != dearpost.ErrCodeAccountLimit {
		t.Fatalf("fourth address: %v", err)
	}
	// Another account on the same device is fine.
	app.sub = "apple-subject-002"
	if _, err := w.register("boris@a.test", app, nil); err != nil {
		t.Fatalf("another account: %v", err)
	}
	// The office keeps no trace of the subject itself.
	o := w.offices["a.test"]
	db, err := os.ReadFile(filepath.Join(o.cfg.DataDir, "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	wal, _ := os.ReadFile(filepath.Join(o.cfg.DataDir, "postoffice.db-wal"))
	if bytes.Contains(append(db, wal...), []byte("apple-subject-001")) {
		t.Fatal("the sign-in subject is stored in plain text")
	}
}

// TestRegistrationMacKeyPolicy: a Mac without System Integrity
// Protection cannot register as the iPhone app, and the policies the
// office does not recognise are counted in aggregate.
func TestRegistrationMacKeyPolicy(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	phone := p.ios(w.clk, "apple-phone")
	phone.dev.KeyPolicy, phone.dev.OSName = attesttest.IOSKeyPolicy(), "iphoneos"
	if _, err := w.register("phone@a.test", phone, nil); err != nil {
		t.Fatalf("iPhone: %v", err)
	}
	mac := p.ios(w.clk, "apple-mac")
	mac.dev.KeyPolicy, mac.dev.OSName = attesttest.MacKeyPolicy(), "macosx"
	if _, err := w.register("mac@a.test", mac, nil); err != nil {
		t.Fatalf("Mac with SIP as the iPhone app: %v", err)
	}
	p0 := attesttest.MacKeyPolicy()
	noSIP := p.ios(w.clk, "apple-no-sip")
	noSIP.dev.KeyPolicy = append(p0[:len(p0)-1:len(p0)-1], 0)
	if _, err := w.register("nosip@a.test", noSIP, nil); errCode(err) != dearpost.ErrCodeAttestationFailed {
		t.Fatalf("Mac without SIP as the iPhone app: %v", err)
	}
	if st := w.offices["a.test"].RegistrationStats(); st.UnknownKeyPolicies != 1 || st.BareAppAttestKeys != 0 {
		t.Fatalf("stats %+v", st)
	}
	// A key with neither a policy nor an OS name passes as an older
	// iPhone and is counted on its own.
	bare := p.ios(w.clk, "apple-bare")
	if _, err := w.register("bare@a.test", bare, nil); err != nil {
		t.Fatalf("key without a policy or OS name: %v", err)
	}
	if st := w.offices["a.test"].RegistrationStats(); st.UnknownKeyPolicies != 1 || st.BareAppAttestKeys != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestAttestedRegistrationRefusals(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()

	// Open-mode clients without an attester are refused.
	c := w.newClient("plain@a.test")
	if _, err := c.Register(ctx, 5); errCode(err) != dearpost.ErrCodeChallengeExpired {
		t.Fatalf("no attestation: %v", err)
	}
	// A sign-in token for another request.
	app := p.ios(w.clk, "s1")
	app.nonce = func([]byte) string { return dearpost.BindingNonce(make([]byte, 32)) }
	if _, err := w.register("nonce@a.test", app, nil); errCode(err) != dearpost.ErrCodeAttestationFailed {
		t.Fatalf("foreign nonce: %v", err)
	}
	// The key attested by that failed request is kept: the next request of
	// the same app uses an assertion and succeeds.
	app.nonce = nil
	if _, err := w.register("nonce@a.test", app, nil); err != nil {
		t.Fatalf("assertion after a failed request: %v", err)
	}
	// An assertion by a key the office never saw.
	stranger := p.ios(w.clk, "s2")
	stranger.attested = true
	if _, err := w.register("stranger@a.test", stranger, nil); errCode(err) != dearpost.ErrCodeAttestationFailed {
		t.Fatalf("unknown key: %v", err)
	}
	// An attestation from a CA other than Apple's.
	fake := p.ios(w.clk, "s3")
	fake.dev = attesttest.NewAppAttestCA(w.clk.Now).NewDevice(testAppID, false)
	if _, err := w.register("fake@a.test", fake, nil); errCode(err) != dearpost.ErrCodeAttestationFailed {
		t.Fatalf("foreign CA: %v", err)
	}
	// Play: an app signed by someone else, and a rooted phone.
	resigned := p.android(w.clk, "g1", "phone-1")
	resigned.token.CertDigest = make([]byte, 32)
	if _, err := w.register("resigned@a.test", resigned, nil); errCode(err) != dearpost.ErrCodeAttestationFailed {
		t.Fatalf("re-signed app: %v", err)
	}
	rooted := p.android(w.clk, "g1", "phone-1")
	rooted.token.Integrity = []string{"MEETS_BASIC_INTEGRITY"}
	if _, err := w.register("rooted@a.test", rooted, nil); errCode(err) != dearpost.ErrCodeAttestationFailed {
		t.Fatalf("rooted device: %v", err)
	}
	// Google does not answer: try again later, nothing is counted.
	p.play.SetFail(http.StatusServiceUnavailable)
	_, err := w.register("later@a.test", p.android(w.clk, "g1", "phone-1"), nil)
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeUnavailable || ae.Status != http.StatusServiceUnavailable {
		t.Fatalf("Google down: %v", err)
	}
	p.play.SetFail(0)
	if _, err := w.register("later@a.test", p.android(w.clk, "g1", "phone-1"), nil); err != nil {
		t.Fatalf("after Google is back: %v", err)
	}
}

func TestRegistrationChallenge(t *testing.T) {
	w, p := newAttestedWorld(t, 0, "a.test")
	ctx := context.Background()
	c := w.newClient("anna@a.test")
	ch, err := c.Challenge(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Expires != uint64(w.clk.Now().Add(challengeTTL).Unix()) {
		t.Fatalf("expires %d", ch.Expires)
	}
	build := func(c *client.Client, challenge []byte, a client.Attester) []byte {
		rec, _ := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
		keys, _ := c.Device.MakePrekeys(2, true, w.clk.Now())
		req := dearpost.RegisterRequest{Record: rec, Prekeys: keys, Challenge: challenge}
		req.Attestation, _ = a.Attest(ctx, req.Binding())
		return dearpost.MustMarshal(req)
	}
	post := func(body []byte) (int, string) {
		resp, err := http.Post(w.offices["a.test"].base+"/v0/register", dearpost.ContentType, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var e dearpost.ErrorResponse
		var buf bytes.Buffer
		buf.ReadFrom(resp.Body)
		dearpost.Unmarshal(buf.Bytes(), &e)
		return resp.StatusCode, e.Error
	}
	app := p.ios(w.clk, "s1")
	body := build(c, ch.Challenge, app)
	if st, code := post(body); st != http.StatusCreated {
		t.Fatalf("register: %d %s", st, code)
	}
	// The same request again succeeds again: its answer may have been lost.
	if st, code := post(body); st != http.StatusCreated {
		t.Fatalf("repeated request: %d %s", st, code)
	}
	// It never brings back prekeys: once the one-time prekeys are handed
	// out, a replay of the request adds none of them again.
	o := w.offices["a.test"]
	for {
		if n, _ := o.store.OneTimeCount(ctx, c.Device.ID); n == 0 {
			break
		}
		if _, err := o.store.ClaimPrekey(ctx, c.Device.ID, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if st, code := post(body); st != http.StatusCreated {
		t.Fatalf("repeated request after the prekeys were used: %d %s", st, code)
	}
	if n, _ := o.store.OneTimeCount(ctx, c.Device.ID); n != 0 {
		t.Fatalf("a repeated request added %d one-time prekeys again", n)
	}
	// The challenge does not serve another registration, and Google is
	// not asked about a request with a used challenge.
	c2 := w.newClient("anna2@a.test")
	if st, code := post(build(c2, ch.Challenge, app)); st != http.StatusForbidden || code != dearpost.ErrCodeChallengeExpired {
		t.Fatalf("reused challenge: %d %s", st, code)
	}
	decodes := p.play.Decodes()
	if st, code := post(build(c2, ch.Challenge, p.android(w.clk, "g2", "phone-2"))); st != http.StatusForbidden || code != dearpost.ErrCodeChallengeExpired {
		t.Fatalf("reused challenge from Android: %d %s", st, code)
	}
	if p.play.Decodes() != decodes {
		t.Fatal("Google asked about a request with a used challenge")
	}
	// A challenge expires after ten minutes.
	ch2, _ := c2.Challenge(ctx)
	w.clk.Advance(challengeTTL + time.Second)
	if st, code := post(build(c2, ch2.Challenge, app)); st != http.StatusForbidden || code != dearpost.ErrCodeChallengeExpired {
		t.Fatalf("expired challenge: %d %s", st, code)
	}
	// A forged challenge.
	forged := append([]byte(nil), ch2.Challenge...)
	forged[len(forged)-1] ^= 1
	if st, code := post(build(c2, forged, app)); st != http.StatusForbidden || code != dearpost.ErrCodeChallengeExpired {
		t.Fatalf("forged challenge: %d %s", st, code)
	}
}

func TestDeviceLimit(t *testing.T) {
	w, p := newAttestedWorld(t, 2, "a.test")
	// iOS: the DeviceCheck bits count registrations of one device across
	// accounts and reinstalls.
	for i, name := range []string{"one@a.test", "two@a.test"} {
		app := p.ios(w.clk, "apple-"+name)
		app.deviceToken = []byte("phone-A")
		if _, err := w.register(name, app, nil); err != nil {
			t.Fatalf("registration %d: %v", i, err)
		}
	}
	third := p.ios(w.clk, "apple-three")
	third.deviceToken = []byte("phone-A")
	if _, err := w.register("three@a.test", third, nil); errCode(err) != dearpost.ErrCodeDeviceLimit {
		t.Fatalf("third registration on one iPhone: %v", err)
	}
	if p.dc.Bits([]byte("phone-A")) != [2]bool{true, false} {
		t.Fatalf("DeviceCheck bits %v", p.dc.Bits([]byte("phone-A")))
	}
	noToken := p.ios(w.clk, "apple-four")
	noToken.deviceToken = nil
	if _, err := w.register("four@a.test", noToken, nil); errCode(err) != dearpost.ErrCodeAttestationFailed {
		t.Fatalf("without a DeviceCheck token: %v", err)
	}
	// A year later the device may register again.
	w.clk.Advance(400 * 24 * time.Hour)
	again := p.ios(w.clk, "apple-five")
	again.deviceToken = []byte("phone-A")
	if _, err := w.register("five@a.test", again, nil); err != nil {
		t.Fatalf("after the window: %v", err)
	}

	// Android: Play device recall.
	for _, name := range []string{"six@a.test", "seven@a.test"} {
		if _, err := w.register(name, p.android(w.clk, "google-"+name, "pixel-1"), nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := w.register("eight@a.test", p.android(w.clk, "google-eight", "pixel-1"), nil); errCode(err) != dearpost.ErrCodeDeviceLimit {
		t.Fatalf("third registration on one Android phone: %v", err)
	}
	if p.play.Recall("pixel-1") != [3]bool{false, true, false} {
		t.Fatalf("recall bits %v", p.play.Recall("pixel-1"))
	}
	// Apps without device recall, and devices whose recall Play did not
	// evaluate ("values": {}), are not limited per device; nothing is
	// written for them (Google refuses such writes) and they are counted
	// in aggregate only.
	writes := p.play.Writes()
	noRecall := p.android(w.clk, "google-nine", "pixel-1")
	noRecall.token.NoRecall = true
	if _, err := w.register("nine@a.test", noRecall, nil); err != nil {
		t.Fatalf("recall off: %v", err)
	}
	for i, name := range []string{"ten@a.test", "eleven@a.test", "twelve@a.test"} {
		unevaluated := p.android(w.clk, "google-"+name, "pixel-1")
		unevaluated.token.RecallUnevaluated = true
		if _, err := w.register(name, unevaluated, nil); err != nil {
			t.Fatalf("unevaluated recall %d: %v", i, err)
		}
	}
	if p.play.Writes() != writes {
		t.Fatal("device recall written for a token without evaluated recall")
	}
	if st := w.offices["a.test"].RegistrationStats(); st.RecallUnevaluated != 3 || st.DeviceCountFailed != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// hookedBits and hookedPlay run a hook before DeviceCheck and Play
// answer, to change the office's state in the middle of a registration.
type hookedBits struct {
	DeviceBitsService
	before func()
}

func (h hookedBits) Query(ctx context.Context, token []byte) (attest.DeviceBits, error) {
	h.before()
	return h.DeviceBitsService.Query(ctx, token)
}

type hookedPlay struct {
	PlayVerifier
	before func()
}

func (h hookedPlay) Verify(ctx context.Context, token, requestHash string) (attest.PlayVerdict, error) {
	h.before()
	return h.PlayVerifier.Verify(ctx, token, requestHash)
}

// TestDeviceCountedAfterCreation checks that a registration that fails
// after the device check does not use up the device's allowance.
func TestDeviceCountedAfterCreation(t *testing.T) {
	w, p := newAttestedWorld(t, 1, "a.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	// Someone takes the name while the request is being checked.
	takeName := func(address string) func() {
		return func() {
			id := make([]byte, dearpost.DeviceIDSize)
			rand.Read(id)
			o.store.Register(ctx, store.Registration{
				Address: address, NameHash: dearpost.AddressHash(address), Skeleton: dearpost.SkeletonHash(address),
				Record: []byte("record"), DeviceID: id,
			}, w.clk.Now())
		}
	}
	dc := o.cfg.DeviceCheck
	o.cfg.DeviceCheck = hookedBits{dc, takeName("race@a.test")}
	app := p.ios(w.clk, "apple-race")
	app.deviceToken = []byte("phone-R")
	if _, err := w.register("race@a.test", app, nil); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("name taken meanwhile: %v", err)
	}
	if p.dc.Bits([]byte("phone-R")) != [2]bool{} {
		t.Fatal("a failed registration counted against the device")
	}
	o.cfg.DeviceCheck = dc
	if _, err := w.register("race2@a.test", app, nil); err != nil {
		t.Fatalf("the device still has its registration: %v", err)
	}
	if p.dc.Bits([]byte("phone-R")) == [2]bool{} {
		t.Fatal("a registration was not counted")
	}

	play := o.cfg.Play
	o.cfg.Play = hookedPlay{play, takeName("race3@a.test")}
	writes := p.play.Writes()
	if _, err := w.register("race3@a.test", p.android(w.clk, "google-race", "pixel-R"), nil); errCode(err) != dearpost.ErrCodeNameTaken {
		t.Fatalf("name taken meanwhile on Android: %v", err)
	}
	if p.play.Writes() != writes || p.play.Recall("pixel-R") != [3]bool{} {
		t.Fatal("a failed registration wrote device recall")
	}
	o.cfg.Play = play
	if _, err := w.register("race4@a.test", p.android(w.clk, "google-race", "pixel-R"), nil); err != nil {
		t.Fatalf("the Android device still has its registration: %v", err)
	}
	if p.play.Writes() != writes+1 {
		t.Fatal("a registration was not counted on Android")
	}
	// A count that cannot be written does not undo the address; it is
	// counted in aggregate.
	o.cfg.DeviceCheck = failingUpdate{dc}
	app2 := p.ios(w.clk, "apple-other")
	app2.deviceToken = []byte("phone-S")
	if _, err := w.register("race5@a.test", app2, nil); err != nil {
		t.Fatalf("count not written: %v", err)
	}
	if _, _, err := o.store.Record(ctx, "race5@a.test"); err != nil {
		t.Fatal("the address is gone")
	}
	if st := o.RegistrationStats(); st.DeviceCountFailed != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// TestDeviceLimitBounds covers the ways around the per-device limit: a
// DeviceCheck token from another device, registrations that race each
// other, and many registrations in flight at once.
func TestDeviceLimitBounds(t *testing.T) {
	w, p := newAttestedWorld(t, 2, "a.test")
	o := w.offices["a.test"]
	dc := o.cfg.DeviceCheck

	// The attested app vouches for its token: one from a cheap device
	// cannot be swapped in.
	swap := p.ios(w.clk, "apple-swap")
	swap.deviceToken, swap.sendToken = []byte("phone-B"), []byte("cheap-device")
	if _, err := w.register("swap@a.test", swap, nil); errCode(err) != dearpost.ErrCodeAttestationFailed {
		t.Fatalf("swapped DeviceCheck token: %v", err)
	}

	// A registration of the same device finishes between the count check
	// and the count write: the new count is one more than the highest.
	queries := 0
	o.cfg.DeviceCheck = hookedBits{dc, func() {
		if queries++; queries == 2 {
			p.dc.SetBits([]byte("phone-C"), [2]bool{false, true}, w.clk.Now())
		}
	}}
	race := p.ios(w.clk, "apple-race")
	race.deviceToken = []byte("phone-C")
	if _, err := w.register("race@a.test", race, nil); err != nil {
		t.Fatal(err)
	}
	if queries != 2 || p.dc.Bits([]byte("phone-C")) != [2]bool{true, false} {
		t.Fatalf("%d queries, bits %v after a racing registration", queries, p.dc.Bits([]byte("phone-C")))
	}

	// At most two registrations of one network are in flight at once.
	entered, release := make(chan struct{}, 2), make(chan struct{})
	o.cfg.DeviceCheck = hookedBits{dc, func() {
		entered <- struct{}{}
		<-release
	}}
	errs := make(chan error, 2)
	for i := range 2 {
		app := p.ios(w.clk, fmt.Sprintf("apple-par%d", i))
		app.deviceToken = []byte("phone-D")
		go func() {
			_, err := w.register(fmt.Sprintf("par%d@a.test", i), app, nil)
			errs <- err
		}()
	}
	<-entered
	<-entered
	third := p.ios(w.clk, "apple-par2")
	third.deviceToken = []byte("phone-D")
	_, err := w.register("par2@a.test", third, nil)
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeRateLimited || ae.RetryAfter <= 0 {
		t.Fatalf("third registration in flight: %v", err)
	}
	o.cfg.DeviceCheck = dc // the hooked calls already hold their value
	close(release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	// Racing on the same count, they write 1 or, if the second read saw
	// the first write, 2: never less than one of them.
	if b := p.dc.Bits([]byte("phone-D")); b == [2]bool{} {
		t.Fatalf("bits %v", b)
	}
}

type failingUpdate struct{ DeviceBitsService }

func (failingUpdate) Update(context.Context, []byte, []bool) error { return attest.ErrUnavailable }

// TestRegistrationRefusedBeforeProviders checks that requests the office
// can refuse on its own never cost a call to Google.
func TestRegistrationRefusedBeforeProviders(t *testing.T) {
	w, p := newAttestedWorld(t, 2, "a.test")
	ctx := context.Background()
	o := w.offices["a.test"]
	owner, err := w.register("owner@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := owner.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(st)
	if _, err := owner.VerifyDomain(ctx, testHostedName); err != nil {
		t.Fatal(err)
	}
	other, err := owner.GrantAddress(ctx, "dave@example.org")
	if err != nil {
		t.Fatal(err)
	}
	decodes := p.play.Decodes()
	android := func(sub string) *androidApp { return p.android(w.clk, sub, "pixel-"+sub) }
	for _, c := range []struct {
		address string
		grant   []byte
		want    string
	}{
		{"carol@example.org", nil, dearpost.ErrCodeForbidden},                   // no grant
		{"carol@example.org", []byte("not a grant"), dearpost.ErrCodeForbidden}, // unknown grant
		{"carol@example.org", other.Grant, dearpost.ErrCodeForbidden},           // grant for another address
		{"postmaster@a.test", nil, dearpost.ErrCodeNameReserved},
		// An issued name is told only after the attestation
		// (TestNamesHiddenBeforeAttestation).
	} {
		if _, err := w.register(c.address, android("g-"+c.address), c.grant); errCode(err) != c.want {
			t.Errorf("%s: %v, want %s", c.address, err, c.want)
		}
	}
	// A full domain.
	o.cfg.MaxHostedAddresses = 0
	if _, err := w.register("dave@example.org", android("g-dave"), other.Grant); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("full domain: %v", err)
	}
	if p.play.Decodes() != decodes {
		t.Fatalf("Google asked %d times about requests refused here", p.play.Decodes()-decodes)
	}
	// The grant was not used up by the refusal.
	o.cfg.MaxHostedAddresses = 10
	if _, err := w.register("dave@example.org", android("g-dave"), other.Grant); err != nil {
		t.Fatalf("grant after room was made: %v", err)
	}
}

func TestNameRulesAtRegistration(t *testing.T) {
	w := newWorld(t, 1<<30, "a.test")
	ctx := context.Background()
	// Order matters for the look-alike rule, so register in sequence.
	for _, c := range []struct{ name, want string }{
		{"postmaster@a.test", dearpost.ErrCodeNameReserved},
		{"p0stmaster@a.test", dearpost.ErrCodeNameReserved},
		{"no_reply@a.test", dearpost.ErrCodeNameReserved},
		{"dear-p0st@a.test", dearpost.ErrCodeNameReserved},
		{"deaarpost.anna@a.test", dearpost.ErrCodeNameReserved},
		{"dearpots@a.test", dearpost.ErrCodeNameReserved},
		{"writerne@a.test", dearpost.ErrCodeNameReserved},
		{"fruit@a.test", ""},
		{"nearpost@a.test", ""},
		{"wroteme@a.test", ""},
		{"fuckyou@a.test", dearpost.ErrCodeNameReserved},
		{"therapist@a.test", ""},
		{"annak@a.test", ""},
		{"anna.k@a.test", dearpost.ErrCodeNameTaken},
		{"anna_k@a.test", dearpost.ErrCodeNameTaken},
		{"rnaria@a.test", ""},
		{"maria@a.test", dearpost.ErrCodeNameTaken},
	} {
		_, err := w.newClient(c.name).Register(ctx, 2)
		if errCode(err) != c.want {
			t.Errorf("%s: got %q, want %q", c.name, errCode(err), c.want)
		}
	}
}

func TestRegistrationModes(t *testing.T) {
	w := newWorldWith(t, 1<<30, func(w *world, c *Config) { c.Registration = RegistrationClosed }, "a.test")
	if _, err := w.newClient("anna@a.test").Register(context.Background(), 2); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("closed office: %v", err)
	}
	if _, err := w.newClient("anna@a.test").Challenge(context.Background()); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("challenge on a closed office: %v", err)
	}
	for _, mod := range []func(*Config){
		func(c *Config) { c.Registration = RegistrationAttested },
		func(c *Config) { c.Registration, c.SignIn = RegistrationAttested, attest.NewIDTokens() },
		func(c *Config) { c.Registration = "maybe" },
		func(c *Config) { c.DeviceLimit = 4 },
	} {
		bad := testConfig(t, "x.test")
		mod(&bad)
		if o, err := New(bad); err == nil {
			o.Close()
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestRegistrationKeySurvivesRestart(t *testing.T) {
	cfg := testConfig(t, "a.test")
	dir := cfg.DataDir
	o1, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h1 := o1.secrets.accountHash("apple", "x")
	o1.Close()
	o2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer o2.Close()
	if !bytes.Equal(h1, o2.secrets.accountHash("apple", "x")) {
		t.Fatal("account hashes change across restarts")
	}
	st, err := os.Stat(filepath.Join(dir, "registration.key"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("registration.key: %v %v", st.Mode(), err)
	}
}

// TestSkeletonBackfill: an office with addresses from before skeletons
// were kept starts at once and stores them in the background; until it is
// done, registration asks to retry instead of missing a look-alike.
func TestSkeletonBackfill(t *testing.T) {
	cfg := testConfig(t, "a.test")
	o, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	n := 2*skeletonBatch + 10
	for i := range n {
		addr := fmt.Sprintf("old.user.%d@a.test", i)
		id := make([]byte, dearpost.DeviceIDSize)
		rand.Read(id)
		if err := o.store.CreateAddress(ctx, addr, dearpost.AddressHash(addr), []byte("record"), id, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	o.Close()
	db, err := sql.Open("sqlite", filepath.Join(cfg.DataDir, "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM reg_meta`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	o, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	deadline := time.Now().Add(10 * time.Second)
	for !o.skeletonsReady.Load() {
		if time.Now().After(deadline) {
			t.Fatal("backfill did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := o.store.Meta(ctx, skeletonsDoneKey); err != nil {
		t.Fatalf("backfill not recorded: %v", err)
	}
	// While a backfill runs, registration asks to retry.
	d, _ := dearpost.NewDevice("olduser5@a.test", nil, time.Now())
	rec, _ := dearpost.NewRecord(d.Identity, d.Address, 1, []dearpost.DeviceCertificate{d.Cert}, nil)
	keys, _ := d.MakePrekeys(1, true, time.Now())
	req := &dearpost.RegisterRequest{Record: rec, Prekeys: keys}
	o.skeletonsReady.Store(false)
	if _, e := o.register(ctx, req); e == nil || e.code != dearpost.ErrCodeUnavailable || e.retry == 0 {
		t.Fatalf("registration during the backfill: %v", e)
	}
	o.skeletonsReady.Store(true)
	for _, i := range []int{0, n / 2, n - 1} {
		if taken, err := o.store.SkeletonTaken(ctx, dearpost.SkeletonHash(fmt.Sprintf("olduser%d@a.test", i))); err != nil || !taken {
			t.Fatalf("skeleton of address %d missing: %v", i, err)
		}
	}
	if _, e := o.register(ctx, req); e == nil || e.code != dearpost.ErrCodeNameTaken {
		t.Fatalf("look-alike of an old address: %v", e)
	}
}
