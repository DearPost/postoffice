package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/attest"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The people in these tests are made up.

// TestRegisterSkewedClock: the app takes the time for the new device from
// the office, so the office takes the request of a device whose clock is
// far off, on an office with attested and with open registration. The
// device checks the key transparency proof of the answer with its own
// clock: one far behind cannot, and is told to set its clock
// (client.ErrClockSkew); the request stays pending, and sent again once
// the clock is right it gets the stored record and its proof verifies.
func TestRegisterSkewedClock(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	for _, open := range []bool{false, true} {
		if open {
			o.cfg.Registration = RegistrationOpen
		}
		for i, skew := range []time.Duration{-16 * time.Minute, -2 * time.Hour, 6 * time.Minute, 2 * time.Hour} {
			off := skew // the device's clock is set right below
			now := func() time.Time { return w.clk.Now().Add(off) }
			addr := "skew" + string(rune('a'+i))
			if open {
				addr += ".open"
			}
			addr += "@a.test"
			d, err := dearpost.NewDevice(addr, nil, now())
			if err != nil {
				t.Fatal(err)
			}
			c := client.New(o.base, d)
			c.Now = now
			opt := client.RegisterOptions{Prekeys: 2}
			if !open {
				opt.Attester = p.ios(w.clk, "skew-apple-"+addr)
			}
			_, err = c.RegisterWith(ctx, opt)
			if skew < -dearpost.MaxClockSkew {
				if !errors.Is(err, client.ErrClockSkew) || c.PendingRegistration == nil {
					t.Errorf("open %v, device clock %+v: %v", open, skew, err)
					continue
				}
				off = 0
				_, err = c.RegisterWith(ctx, opt)
			}
			if err != nil {
				t.Errorf("open %v, device clock %+v: %v", open, skew, err)
			}
		}
	}
}

// TestRequestExpiredCarriesTime: request-expired tells the app the
// office's time.
func TestRequestExpiredCarriesTime(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 64<<20, "a.test")
	c := w.newClient("anna@a.test")
	c.Device.SetActiveFrom(uint64(w.clk.Now().Add(-dearpost.MaxRegisterAge - time.Minute).Unix()))
	rec, _ := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
	keys, _ := c.Device.MakePrekeys(1, true, w.clk.Now())
	resp, err := http.Post(c.Base+"/v0/register", dearpost.ContentType, bytes.NewReader(dearpost.MustMarshal(dearpost.RegisterRequest{Record: rec, Prekeys: keys, Attestation: dearpost.Attestation{Kind: dearpost.AttestNone}})))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var e dearpost.ErrorResponse
	if err := dearpost.Unmarshal(data, &e); err != nil || e.Error != dearpost.ErrCodeRequestExpired || e.Time != uint64(w.clk.Now().Unix()) {
		t.Fatalf("%+v %v, the office's time is %d", e, err, w.clk.Now().Unix())
	}
	if date, err := http.ParseTime(resp.Header.Get("Date")); err != nil || !date.Equal(w.clk.Now().Truncate(time.Second)) {
		t.Fatalf("Date %q, the office's time is %v", resp.Header.Get("Date"), w.clk.Now())
	}
	_ = ctx
}

// loseAnswers delivers register requests and loses the answers of the
// first n.
type loseAnswers struct {
	mu   sync.Mutex
	n    int
	sent [][]byte
}

func (l *loseAnswers) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err == nil && req.URL.Path == "/v0/register" {
		l.sent = append(l.sent, body)
		if l.n > 0 {
			l.n--
			resp.Body.Close()
			return nil, io.ErrUnexpectedEOF
		}
	}
	return resp, err
}

// TestRegisterLostAnswer: the app sends the exact bytes of a request whose
// answer was lost again, however late, and learns that its address exists
// instead of reading name-taken for it.
func TestRegisterLostAnswer(t *testing.T) {
	ctx := context.Background()
	for _, wait := range []time.Duration{30 * time.Second, 2 * time.Minute, dearpost.MaxRegisterAge + time.Hour} {
		w, p := newAttestedWorld(t, 0, "a.test")
		o := w.offices["a.test"]
		c := w.newClient("anna@a.test")
		lose := &loseAnswers{n: 1}
		c.HTTP = &http.Client{Transport: lose}
		app := p.ios(w.clk, "anna-apple")
		if _, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: app}); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("first try: %v", err)
		}
		if c.PendingRegistration == nil {
			t.Fatal("the bytes of the request were not kept")
		}
		w.clk.Advance(wait)
		rec, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: app})
		if err != nil {
			t.Fatalf("after %v: %v", wait, err)
		}
		if len(lose.sent) != 2 || !bytes.Equal(lose.sent[0], lose.sent[1]) || c.PendingRegistration != nil {
			t.Fatalf("after %v: %d requests, the same bytes %v, kept %v", wait, len(lose.sent), bytes.Equal(lose.sent[0], lose.sent[1]), c.PendingRegistration != nil)
		}
		stored, _, _ := o.store.Record(ctx, "anna@a.test")
		if !bytes.Equal(stored, dearpost.MustMarshal(rec)) {
			t.Fatalf("after %v: answered with another record", wait)
		}
	}
}

// countAttests counts the attestations an app makes.
type countAttests struct {
	client.Attester
	n int
}

func (c *countAttests) Attest(ctx context.Context, binding []byte) (dearpost.Attestation, error) {
	c.n++
	return c.Attester.Attest(ctx, binding)
}

// TestRegisterRebuiltAfterCrash: an app that lost the bytes of a request
// whose answer it never got builds it again, with new signatures, and the
// office answers that the address is already its own: the stored record,
// with nothing changed. Within 5 minutes the app keeps its certificate and
// attests the request; after that, it first asks with the certificate once
// more without an attestation, which the office answers the same.
func TestRegisterRebuiltAfterCrash(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		wait    time.Duration
		attests int
	}{{2 * time.Minute, 1}, {6 * time.Minute, 0}, {dearpost.MaxRegisterAge + time.Hour, 0}} {
		w, p := newAttestedWorld(t, 0, "a.test")
		o := w.offices["a.test"]
		cl := w.newClient("anna@a.test")
		lose := &loseAnswers{n: 1}
		cl.HTTP = &http.Client{Transport: lose}
		app := &countAttests{Attester: p.ios(w.clk, "anna-apple")}
		if _, err := cl.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: app}); err == nil {
			t.Fatal("the answer was not lost")
		}
		stored, _, err := o.store.Record(ctx, "anna@a.test")
		if err != nil {
			t.Fatal(err)
		}
		account := o.secrets.accountHash(dearpost.SignInApple, "anna-apple")
		prekeys, _ := o.store.OneTimeCount(ctx, cl.Device.ID)
		// The app crashes and loses the bytes.
		cl.PendingRegistration = nil
		w.clk.Advance(c.wait)
		app.n = 0
		rec, err := cl.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: app})
		if err != nil {
			t.Fatalf("after %v: %v", c.wait, err)
		}
		if bytes.Equal(lose.sent[0], lose.sent[len(lose.sent)-1]) {
			t.Fatalf("after %v: the same bytes were sent", c.wait)
		}
		if !bytes.Equal(dearpost.MustMarshal(rec), stored) || app.n != c.attests {
			t.Fatalf("after %v: the stored record %v, %d attestations (want %d)", c.wait, bytes.Equal(dearpost.MustMarshal(rec), stored), app.n, c.attests)
		}
		now, _, _ := o.store.Record(ctx, "anna@a.test")
		room, _ := o.store.AccountPlaces(ctx, account, false, o.placeLimits(), w.clk.Now())
		k, _ := o.store.OneTimeCount(ctx, cl.Device.ID)
		if !bytes.Equal(now, stored) || room.Left != 2 || k != prekeys {
			t.Fatalf("after %v: changed: record %v, %d places left, prekeys %d (were %d)", c.wait, !bytes.Equal(now, stored), room.Left, k, prekeys)
		}
	}
}

// TestRegisterAgainWithoutAttestation: on an open office, and on a closed
// one with the operator's grant, the app gets the address of a request
// whose answer it lost, before the version is in the published tree and
// after. The proof ends at a pending binding before and at the leaf after
// (section 16.8). Nothing is created or stored a second time. A closed
// office answers only the bytes of that request: one built anew is refused,
// and the app finds its address with a lookup.
func TestRegisterAgainWithoutAttestation(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{RegistrationOpen, RegistrationClosed} {
		for _, published := range []bool{false, true} {
			for _, anew := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, published %v, built anew %v", mode, published, anew), func(t *testing.T) {
					w := newWorldCfg(t, func(c *Config) { c.Registration = mode }, "a.test")
					o := w.offices["a.test"]
					c := w.newClient("anna@a.test")
					lose := &loseAnswers{n: 1}
					c.HTTP = &http.Client{Transport: lose}
					opt := client.RegisterOptions{Prekeys: 2}
					if mode == RegistrationClosed {
						var err error
						if opt.Grant, err = GrantName(ctx, o.cfg.DataDir, "anna@a.test", false, w.clk.Now().Add(24*time.Hour)); err != nil {
							t.Fatal(err)
						}
					}
					if _, err := c.RegisterWith(ctx, opt); !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Fatalf("first try: %v", err)
					}
					stored, _, err := o.store.Record(ctx, "anna@a.test")
					if err != nil {
						t.Fatal(err)
					}
					// Somebody claims one of the two prekeys meanwhile.
					if _, err := o.store.ClaimPrekey(ctx, c.Device.ID, w.clk.Now()); err != nil {
						t.Fatal(err)
					}
					w.clk.Advance(2 * time.Minute)
					if published {
						w.clk.Advance(2 * time.Hour)
					}
					resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(lose.sent[0]))
					if err != nil {
						t.Fatal(err)
					}
					answer, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					var lr dearpost.LookupResponse
					if err := dearpost.Unmarshal(answer, &lr); err != nil || resp.StatusCode != http.StatusCreated || lr.KTProof == nil || (lr.KTProof.Pending == nil) != published {
						t.Fatalf("the same bytes: %d, %v, a proof %v", resp.StatusCode, err, lr.KTProof != nil)
					}
					if anew {
						c.PendingRegistration = nil
					}
					rec, err := c.RegisterWith(ctx, opt)
					if err != nil {
						t.Fatalf("again: %v", err)
					}
					if again := bytes.Equal(lose.sent[0], lose.sent[len(lose.sent)-1]); again == anew {
						t.Fatalf("the same bytes were sent: %v", again)
					}
					now, _, _ := o.store.Record(ctx, "anna@a.test")
					left, _ := o.store.OneTimeCount(ctx, c.Device.ID)
					if !bytes.Equal(dearpost.MustMarshal(rec), stored) || !bytes.Equal(now, stored) || left != 1 {
						t.Fatalf("the app has the stored record: %v, it is as it was: %v, %d prekeys left", bytes.Equal(dearpost.MustMarshal(rec), stored), bytes.Equal(now, stored), left)
					}
				})
			}
		}
	}
}

// TestRegisterAdoptsOwnAddress: an app whose request created the address,
// but which never read the answer and lost everything but its keys,
// builds a request with a new active_from. The office
// answers name-taken; the app looks the address up with its device key,
// finds it under its identity key and takes it, with the certificate the
// office holds, and the device works.
func TestRegisterAdoptsOwnAddress(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	c := w.newClient("tomas.ruzicka@a.test")
	app := p.ios(w.clk, "tomas-apple")
	if _, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: app}); err != nil {
		t.Fatal(err)
	}
	stored, _, _ := o.store.Record(ctx, "tomas.ruzicka@a.test")
	first := c.Device.Cert
	w.clk.Advance(20 * time.Minute)
	if err := c.Device.SetActiveFrom(uint64(w.clk.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	rec, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: app})
	if err != nil {
		t.Fatalf("own address with a new active_from: %v", err)
	}
	if !bytes.Equal(dearpost.MustMarshal(rec), stored) || c.Device.Cert.ActiveFrom != first.ActiveFrom {
		t.Fatalf("not the stored record (%v) or certificate (%d, stored %d)", !bytes.Equal(dearpost.MustMarshal(rec), stored), c.Device.Cert.ActiveFrom, first.ActiveFrom)
	}
	if _, err := c.UploadPrekeys(ctx, 2, true); err != nil {
		t.Fatalf("the device after taking its address: %v", err)
	}
	// The same identity on a device the office does not know, and another
	// identity, are told name-taken.
	other, err := dearpost.NewDevice("tomas.ruzicka@a.test", c.Device.Identity, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []*dearpost.Device{other, w.newClient("tomas.ruzicka@a.test").Device} {
		rc := client.New(o.base, d)
		rc.Now = w.clk.Now
		if _, err := rc.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: p.ios(w.clk, "tomas-2-apple")}); errCode(err) != dearpost.ErrCodeNameTaken {
			t.Fatalf("another device or identity: %v", err)
		}
	}
}

// TestRegisterRetryAfterUnavailable: a request the office could not store
// in time is kept and sent again as it is. The office kept its new App
// Attest key, so the app builds the request again with an assertion.
func TestRegisterRetryAfterUnavailable(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	c := w.newClient("ida.berg@a.test")
	app := &countAttests{Attester: p.ios(w.clk, "ida-apple")}
	o.registerWrite = time.Nanosecond
	if _, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: app}); errCode(err) != dearpost.ErrCodeUnavailable || c.PendingRegistration == nil {
		t.Fatalf("store too slow: %v, kept %v", err, c.PendingRegistration != nil)
	}
	o.registerWrite = registerWriteTimeout
	if _, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: app}); err != nil {
		t.Fatalf("again: %v", err)
	}
	if app.n != 2 {
		t.Fatalf("%d attestations", app.n)
	}
}

// TestAlreadyYoursOnlyForTheSameRecord: a request for an existing address
// is answered "already yours" only when it says what the stored record
// says under the same identity key; another device of the same identity,
// another identity, or a closed office get no such answer.
func TestAlreadyYoursOnlyForTheSameRecord(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	c, err := w.register("anna@a.test", p.ios(w.clk, "anna-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := dearpost.NewDevice("anna@a.test", c.Device.Identity, w.clk.Now())
	for _, d := range []*dearpost.Device{other, w.newClient("anna@a.test").Device} {
		rc := client.New(o.base, d)
		rc.Now = w.clk.Now
		if _, err := rc.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Attester: p.ios(w.clk, "anna-2-apple")}); errCode(err) != dearpost.ErrCodeNameTaken {
			t.Errorf("another device or identity: %v", err)
		}
	}
	// A closed office answers only the exact bytes again.
	rec, _ := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
	keys, _ := c.Device.MakePrekeys(1, true, w.clk.Now())
	o.cfg.Registration = RegistrationClosed
	resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(dearpost.MustMarshal(dearpost.RegisterRequest{Record: rec, Prekeys: keys, Attestation: dearpost.Attestation{Kind: dearpost.AttestNone}})))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("closed office: %d", resp.StatusCode)
	}
}

// slowSignIn answers like inner, then holds the first answer until
// released, as Apple or Google may take their time.
type slowSignIn struct {
	inner   IDTokenVerifier
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *slowSignIn) Verify(ctx context.Context, provider string, token []byte, nonce string) (attest.Identity, error) {
	id, err := b.inner.Verify(ctx, provider, token, nonce)
	first := false
	b.once.Do(func() { first = true })
	if first {
		close(b.entered)
		<-b.release
	}
	return id, err
}

// TestRequestExpiredWhileInFlight: a request that passed the age check
// and then waited for Apple until it was too old is refused
// request-expired, as a copy of it sent meanwhile was: request-expired
// means that no copy of the request ever creates the address.
func TestRequestExpiredWhileInFlight(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	o := w.offices["a.test"]
	slow := &slowSignIn{inner: o.cfg.SignIn, entered: make(chan struct{}), release: make(chan struct{})}
	o.cfg.SignIn = slow
	defer func() {
		select {
		case <-slow.release:
		default:
			close(slow.release)
		}
	}()
	c := w.newClient("anna@a.test")
	// The challenge is fetched late in the request's life, as by an app
	// whose certificate the office still takes.
	w.clk.Advance(dearpost.MaxRegisterAge - dearpost.ChallengeLifetime + time.Minute)
	ch, err := c.Challenge(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
	keys, _ := c.Device.MakePrekeys(1, true, w.clk.Now())
	req := dearpost.RegisterRequest{Record: rec, Prekeys: keys, Challenge: ch.Challenge}
	req.Attestation, _ = p.ios(w.clk, "anna-apple").Attest(ctx, req.Binding())
	body := dearpost.MustMarshal(req)
	post := func() (int, string) {
		resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(body))
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		var e dearpost.ErrorResponse
		dearpost.Unmarshal(data, &e)
		return resp.StatusCode, e.Error
	}
	w.clk.Advance(dearpost.ChallengeLifetime - time.Minute - time.Second)
	type answer struct {
		status int
		code   string
	}
	first := make(chan answer, 1)
	go func() { s, c := post(); first <- answer{s, c} }()
	select {
	case <-slow.entered:
	case a := <-first:
		t.Fatalf("refused before the sign-in: %d %s", a.status, a.code)
	}
	w.clk.Advance(2 * time.Second)
	if s, code := post(); code != dearpost.ErrCodeRequestExpired {
		t.Fatalf("a copy sent once the request was too old: %d %s", s, code)
	}
	close(slow.release)
	if a := <-first; a.status != http.StatusForbidden || a.code != dearpost.ErrCodeRequestExpired {
		t.Fatalf("the copy that waited for Apple: %d %s", a.status, a.code)
	}
	if _, _, err := o.store.Record(ctx, "anna@a.test"); err == nil {
		t.Fatal("the address was created")
	}
}

// lostAnswerTransport stands for a phone that loses its connection while
// the office goes on with its first register request: that request is
// delivered in the background and the app sees an error. Once the office
// has answered the app's next register request, release lets the first go
// on, and the transport waits until it is answered.
type lostAnswerTransport struct {
	n       int
	release func()
	bg      sync.WaitGroup
	first   string // the status the office answered the first request
}

func (tr *lostAnswerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/v0/register") {
		return http.DefaultTransport.RoundTrip(r)
	}
	tr.n++
	switch tr.n {
	case 1:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPost, r.URL.String(), bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header = r.Header.Clone()
		tr.bg.Add(1)
		go func() {
			defer tr.bg.Done()
			if resp, err := http.DefaultTransport.RoundTrip(req); err == nil {
				tr.first = resp.Status
				resp.Body.Close()
			}
		}()
		return nil, errors.New("connection lost")
	case 2:
		resp, err := http.DefaultTransport.RoundTrip(r)
		tr.release()
		tr.bg.Wait()
		return resp, err
	}
	return http.DefaultTransport.RoundTrip(r)
}

// TestRegisterAdoptsDespiteLimits: the app's first request is still at the
// office, waiting on DeviceCheck or the store, when the app, back after a
// crash more than 5 minutes later, sends its certificate once more without
// an attestation (refused: not created yet), takes a new active_from and
// builds again. Meanwhile the first request creates the address, with the
// account's or the device's last place. The rebuilt request is refused
// account-limit or device-limit before its name is checked; the app still
// looks its address up and takes it.
func TestRegisterAdoptsDespiteLimits(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name        string
		earlier     int // addresses the account already has
		deviceLimit int
		want        string // what the office answers the rebuilt request
	}{
		{"room left", 0, 0, dearpost.ErrCodeNameTaken},
		{"the account's third address", 2, 0, dearpost.ErrCodeAccountLimit},
		{"the device's only registration", 0, 1, dearpost.ErrCodeDeviceLimit},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, p := newAttestedWorld(t, c.deviceLimit, "a.test")
			o := w.offices["a.test"]
			const addr = "hana.kolar@a.test"
			for i := range c.earlier {
				// The same Apple account on other phones.
				if _, err := w.register(fmt.Sprintf("hana.earlier%d@a.test", i), p.ios(w.clk, "hana-apple"), nil); err != nil {
					t.Fatal(err)
				}
			}
			var armed atomic.Bool
			armed.Store(true)
			entered, gate := make(chan struct{}, 1), make(chan struct{})
			hold := func() {
				if armed.CompareAndSwap(true, false) {
					entered <- struct{}{}
					<-gate
				}
			}
			if c.deviceLimit > 0 {
				orig := p.dc.Server.Config.Handler
				p.dc.Server.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					if strings.Contains(r.URL.Path, "query") {
						hold()
					}
					orig.ServeHTTP(rw, r)
				})
			} else {
				o.beforeStore = func(a string) {
					if a == addr {
						hold()
					}
				}
			}
			var answers []string
			cl := w.newClient(addr)
			tr := &lostAnswerTransport{release: func() { close(gate) }}
			cl.HTTP = &http.Client{Transport: &recordAnswers{inner: tr, path: "/v0/register", codes: &answers}}
			app := p.ios(w.clk, "hana-apple")
			if _, err := cl.RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Attester: app}); err == nil {
				t.Fatal("the first answer was not lost")
			}
			<-entered
			// The app crashes and loses the request's bytes; it comes back
			// later.
			cl.PendingRegistration = nil
			w.clk.Advance(6 * time.Minute)
			rec, err := cl.RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Attester: app})
			if tr.first != "201 Created" {
				t.Fatalf("the first request: %q", tr.first)
			}
			if err != nil || rec.Address != addr {
				t.Fatalf("the app did not take its address: %v (answers %v)", err, answers)
			}
			if len(answers) == 0 || answers[len(answers)-1] != c.want {
				t.Fatalf("the rebuilt request was answered %v, want %s last", answers, c.want)
			}
			if _, err := cl.UploadPrekeys(ctx, 2, true); err != nil {
				t.Fatalf("the device after taking its address: %v", err)
			}
		})
	}
}

// recordAnswers notes the error code of each answer to requests to path.
type recordAnswers struct {
	inner http.RoundTripper
	path  string
	codes *[]string
}

func (ra *recordAnswers) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := ra.inner.RoundTrip(r)
	if err != nil || r.URL.Path != ra.path || resp.StatusCode < 400 {
		return resp, err
	}
	data, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if rerr != nil {
		return nil, rerr
	}
	var e dearpost.ErrorResponse
	dearpost.Unmarshal(data, &e)
	*ra.codes = append(*ra.codes, e.Error)
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return resp, nil
}

// TestRegisterAdoptsHostedAddress: on a domain hosted for its owner, the
// app's address was created by a request with the owner's grant, which it
// used up. The app's rebuilt request, with a new active_from and the same
// grant, is refused forbidden; the app looks its address up and takes it.
func TestRegisterAdoptsHostedAddress(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := owner.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(st)
	if st, err = owner.VerifyDomain(ctx, testHostedName); err != nil || st.State != dearpost.DomainActive {
		t.Fatalf("verify: %+v %v", st, err)
	}
	addr := "carol@" + testHostedName
	g, err := owner.GrantAddress(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	c := w.newClient(addr)
	app := p.ios(w.clk, "carol-apple")
	if _, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Attester: app, Grant: g.Grant}); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(20 * time.Minute)
	if err := c.Device.SetActiveFrom(uint64(w.clk.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	if rec, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Attester: app, Grant: g.Grant}); err != nil || rec.Address != addr {
		t.Fatalf("the app's own hosted address with a new active_from: %v", err)
	}
	if _, err := c.UploadPrekeys(ctx, 2, true); err != nil {
		t.Fatalf("the device after taking its address: %v", err)
	}
}
