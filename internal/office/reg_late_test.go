package office

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The people in these tests are made up.

// holdStore takes the store's only connection, as a long transaction of
// another part of the office would, until release is called: it saves a
// claim going from active to suspended, whose update of the other claims
// of its domain waits.
func holdStore(t *testing.T, o *testOffice, now time.Time) (release func()) {
	t.Helper()
	ctx := context.Background()
	domain := fmt.Sprintf("hold%d.test", now.UnixNano())
	for _, c := range []struct{ owner, state string }{{"holder@a.test", store.DomainActive}, {"claimant@a.test", store.DomainPending}} {
		if _, err := o.store.AddDomain(ctx, store.HostedDomain{Domain: domain, Owner: c.owner, Token: []byte(c.owner), State: c.state, Created: now.Unix(), NextCheck: now.Add(time.Hour).Unix()},
			store.ClaimLimits{PerOwner: 1 << 20, Pending: 1 << 20}, now); err != nil {
			t.Fatal(err)
		}
	}
	hd, err := o.store.Domain(ctx, domain, "holder@a.test")
	if err != nil {
		t.Fatal(err)
	}
	hd.State = store.DomainSuspended
	held, done, free := make(chan struct{}), make(chan error, 1), make(chan struct{})
	go func() {
		_, err := o.store.SaveDomain(ctx, hd, store.DomainSave{Waiting: func() (string, int64, int64) {
			close(held)
			<-free
			return "", now.Unix(), now.Unix()
		}}, now)
		done <- err
	}()
	select {
	case <-held:
	case err := <-done:
		t.Fatalf("holding the store: %v", err)
	}
	return func() {
		close(free)
		if err := <-done; err != nil {
			t.Errorf("holding the store: %v", err)
		}
	}
}

// postBody posts the bytes of a register request and returns the status
// and error code.
func postBody(o *testOffice, body []byte) string {
	resp, err := http.Post(o.base+"/v0/register", dearpost.ContentType, bytes.NewReader(body))
	if err != nil {
		return err.Error()
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var e dearpost.ErrorResponse
	dearpost.Unmarshal(data, &e)
	return fmt.Sprintf("%d %s", resp.StatusCode, e.Error)
}

// TestLateCheckRace: a request that Apple kept waiting, and then the
// store, must not create its address once a copy of it was told
// request-expired. The request is 14m50s old when DeviceCheck answers;
// another part of the office holds the store; the clock passes the
// request's age limit and a copy arrives; then the store is free and the
// two run in either order.
func TestLateCheckRace(t *testing.T) {
	ctx := context.Background()
	w, p := namesWorld(t, 3)
	o := w.offices["a.test"]
	var armed atomic.Bool
	entered, release := make(chan struct{}, 1), make(chan struct{})
	orig := p.dc.Server.Config.Handler
	p.dc.Server.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "query") && armed.CompareAndSwap(true, false) {
			entered <- struct{}{}
			<-release
		}
		orig.ServeHTTP(rw, r)
	})
	for i := range 20 {
		addr := fmt.Sprintf("race%02d@a.test", i)
		app := p.ios(w.clk, fmt.Sprintf("race-apple-%d", i))
		c := w.newClient(addr)
		if err := c.Device.SetActiveFrom(uint64(w.clk.Now().Add(-dearpost.MaxRegisterAge + 10*time.Second).Unix())); err != nil {
			t.Fatal(err)
		}
		rec, err := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := c.Device.MakePrekeys(1, true, w.clk.Now())
		ch, err := c.Challenge(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req := dearpost.RegisterRequest{Record: rec, Prekeys: keys, Challenge: ch.Challenge}
		if req.Attestation, err = app.Attest(ctx, req.Binding()); err != nil {
			t.Fatal(err)
		}
		body := dearpost.MustMarshal(req)
		armed.Store(true)
		first := make(chan string, 1)
		go func() { first <- postBody(o, body) }()
		<-entered
		hold := holdStore(t, o, w.clk.Now())
		release <- struct{}{}
		time.Sleep(50 * time.Millisecond) // the request goes on and waits for the store
		w.clk.Advance(30 * time.Second)   // it is too old now
		copied := make(chan string, 1)
		go func() { copied <- postBody(o, body) }() // a copy, the same bytes
		time.Sleep(50 * time.Millisecond)
		hold()
		a, b := <-first, <-copied
		_, _, rerr := o.store.Record(ctx, addr)
		exists := rerr == nil
		for _, got := range []string{a, b} {
			if strings.HasSuffix(got, dearpost.ErrCodeRequestExpired) && exists {
				t.Fatalf("trial %d: the request answered %q, its copy %q, and the address was created", i, a, b)
			}
		}
	}
}

// TestRegisterWriteDeadline: a registration the store did not take within
// its time is answered unavailable and creates nothing, so the same bytes
// may come again: they create the address while the request is young
// enough; in its last minute they are told to come back, and once it is
// too old they are refused request-expired. (On an attested
// office the attestation of a new App Attest key is kept whatever happens
// to the request, so the app builds the request again with an assertion:
// TestRegisterRetryAfterUnavailable.)
func TestRegisterWriteDeadline(t *testing.T) {
	ctx := context.Background()
	w, _ := namesWorld(t, 0)
	o := w.offices["a.test"]
	o.cfg.Registration = RegistrationOpen
	bodies := map[string][]byte{}
	for _, addr := range []string{"vera.lind@a.test", "olga.lind@a.test"} {
		bodies[addr] = registerBody(t, w, addr, nil)
	}
	o.registerWrite = time.Nanosecond
	for addr, body := range bodies {
		if got := postBody(o, body); got != "503 "+dearpost.ErrCodeUnavailable {
			t.Fatalf("%s, store too slow: %s", addr, got)
		}
		if _, _, err := o.store.Record(ctx, addr); err == nil {
			t.Fatalf("%s: created by a request answered unavailable", addr)
		}
	}
	o.registerWrite = registerWriteTimeout
	if got := postBody(o, bodies["vera.lind@a.test"]); got != "201 " {
		t.Fatalf("sent again: %s", got)
	}
	w.clk.Advance(dearpost.MaxRegisterAge - lateAgeMargin + time.Second)
	if got := postBody(o, bodies["olga.lind@a.test"]); got != "503 "+dearpost.ErrCodeUnavailable {
		t.Fatalf("sent again in the request's last minute: %s", got)
	}
	w.clk.Advance(lateAgeMargin)
	if got := postBody(o, bodies["olga.lind@a.test"]); got != "403 "+dearpost.ErrCodeRequestExpired {
		t.Fatalf("sent again too late: %s", got)
	}
	if _, _, err := o.store.Record(ctx, "olga.lind@a.test"); err == nil {
		t.Fatal("created by a request answered request-expired")
	}
}

// TestLateCheckWindow: request-expired is final. A request passes the late
// check with a little more than a minute to spare and then waits for the
// store; a copy of the same bytes reaches the late check in the request's
// last minute, while the first may still be storing the address. The copy
// is told to come back, not request-expired; the first creates the
// address, and the copy, sent again once the request is too old, gets it.
func TestLateCheckWindow(t *testing.T) {
	for _, kind := range []string{"ios-assertion", "android"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			w, p := namesWorld(t, 3)
			o := w.offices["a.test"]
			addr := "petra.lind@a.test"
			var app client.Attester
			if kind == "android" {
				app = p.android(w.clk, "petra-google", "petra-phone")
			} else {
				ios := p.ios(w.clk, "petra-apple")
				// Its key is attested by an earlier address; this request
				// carries an assertion.
				if _, err := w.register("petra.work@a.test", ios, nil); err != nil {
					t.Fatal(err)
				}
				app = ios
			}
			c := w.newClient(addr)
			if err := c.Device.SetActiveFrom(uint64(w.clk.Now().Add(-dearpost.MaxRegisterAge + lateAgeMargin + 2*time.Second).Unix())); err != nil {
				t.Fatal(err)
			}
			body := clientBody(t, w, c, app)
			var armed atomic.Bool
			armed.Store(true)
			entered, gate := make(chan struct{}, 1), make(chan struct{})
			o.beforeStore = func(a string) {
				if a == addr && armed.CompareAndSwap(true, false) {
					entered <- struct{}{}
					<-gate
				}
			}
			first := make(chan string, 1)
			go func() { first <- postBody(o, body) }()
			<-entered // past the late check, 2 seconds to spare, waiting for the store
			w.clk.Advance(5 * time.Second)
			copied := postBody(o, body)
			close(gate)
			if got := <-first; got != "201 " {
				t.Fatalf("first: %s", got)
			}
			if copied != "503 "+dearpost.ErrCodeUnavailable {
				t.Fatalf("a copy in the request's last minute, while the first was storing the address: %s", copied)
			}
			if _, _, err := o.store.Record(ctx, addr); err != nil {
				t.Fatal(err)
			}
			w.clk.Advance(time.Minute)
			if got := postBody(o, body); got != "201 " {
				t.Fatalf("the copy sent again once the request is too old: %s", got)
			}
		})
	}
}
