package office

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The people in these tests are made up.

// issueName issues an address directly in the store, for setting up.
func issueName(t testing.TB, o *testOffice, addr string, now time.Time) {
	t.Helper()
	if err := o.store.Register(context.Background(), store.Registration{
		Address: addr, NameHash: dearpost.AddressHash(addr), Skeleton: dearpost.SkeletonHash(addr),
		Record: []byte("record"), DeviceID: []byte(addr),
	}, now); err != nil {
		t.Fatal(err)
	}
}

// registerBody builds the bytes of a register request for a new device of
// address, attested by app if it is not nil.
func registerBody(t testing.TB, w *world, address string, app client.Attester) []byte {
	t.Helper()
	return clientBody(t, w, w.newClient(address), app)
}

// clientBody is registerBody for the device of c as it is.
func clientBody(t testing.TB, w *world, c *client.Client, app client.Attester) []byte {
	t.Helper()
	ctx := context.Background()
	rec, err := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := c.Device.MakePrekeys(1, true, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := dearpost.RegisterRequest{Record: rec, Prekeys: keys, Attestation: dearpost.Attestation{Kind: dearpost.AttestNone}}
	if app != nil {
		ch, err := c.Challenge(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req.Challenge = ch.Challenge
		if req.Attestation, err = app.Attest(ctx, req.Binding()); err != nil {
			t.Fatal(err)
		}
	}
	return dearpost.MustMarshal(req)
}

// postFrom posts a register request as if from client behind the office's
// trusted proxy, and returns the status and error code.
func postFrom(o *testOffice, body []byte, from string) (int, string, error) {
	req, err := http.NewRequest(http.MethodPost, o.base+"/v0/register", bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", dearpost.ContentType)
	req.Header.Set("X-Forwarded-For", from)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, "", err
	}
	var e dearpost.ErrorResponse
	dearpost.Unmarshal(data, &e)
	return resp.StatusCode, e.Error, nil
}

// TestNameRefusalsTogether: requests of one account that arrive together,
// each from another network, learn at most maxNameRefusals taken names: a
// refusal's slot is taken in the same statement that checks the limit.
func TestNameRefusalsTogether(t *testing.T) {
	for _, platform := range []string{"ios", "android"} {
		t.Run(platform, func(t *testing.T) {
			w, p := namesWorld(t, 0)
			o := w.offices["a.test"]
			o.cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
			o.registerLimit = newNetLimiter(30, 10, 120, 30, 100_000)
			const n = 3 * maxNameRefusals
			bodies := make([][]byte, n)
			for i := range n {
				addr := fmt.Sprintf("taken%02d@a.test", i)
				issueName(t, o, addr, w.clk.Now())
				var app client.Attester = p.ios(w.clk, "sweep-apple")
				if platform == "android" {
					app = p.android(w.clk, "sweep-google", fmt.Sprintf("phone-%d", i))
				}
				bodies[i] = registerBody(t, w, addr, app)
			}
			var taken, limited atomic.Int64
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i, body := range bodies {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					status, code, err := postFrom(o, body, fmt.Sprintf("198.18.%d.7", i))
					switch {
					case err != nil:
						t.Error(err)
					case code == dearpost.ErrCodeNameTaken:
						taken.Add(1)
					case status == http.StatusTooManyRequests && code == dearpost.ErrCodeRateLimited:
						limited.Add(1)
					default:
						t.Errorf("%d %s", status, code)
					}
				}()
			}
			close(start)
			wg.Wait()
			if taken.Load() != maxNameRefusals || limited.Load() != n-maxNameRefusals {
				t.Fatalf("%d requests at once: %d told name-taken, %d rate-limited; at most %d may learn a name", n, taken.Load(), limited.Load(), maxNameRefusals)
			}
		})
	}
}

// TestNameRefusalSlotGivenBack: a name that is free gives its slot back,
// so a person who registers never uses up refusals.
func TestNameRefusalSlotGivenBack(t *testing.T) {
	ctx := context.Background()
	w, p := namesWorld(t, 0)
	o := w.offices["a.test"]
	app := p.ios(w.clk, "anna-apple")
	for range maxNameRefusals - 1 {
		if got := postRegister(t, w, "boris.novak@a.test", true, app); got.code() != dearpost.ErrCodeNameTaken {
			t.Fatalf("%d %s", got.status, got.code())
		}
	}
	if got := postRegister(t, w, "anna.kolar@a.test", true, app); got.status != http.StatusCreated {
		t.Fatalf("free name: %d %s", got.status, got.code())
	}
	acct := o.secrets.accountHash("apple", "anna-apple")
	if n, _, err := o.store.NameRefusals(ctx, acct, w.clk.Now()); err != nil || n != maxNameRefusals-1 {
		t.Fatalf("refusals after a free name: %d %v", n, err)
	}
	// The last refusal is still there to use.
	if got := postRegister(t, w, "boris.novak@a.test", true, app); got.code() != dearpost.ErrCodeNameTaken {
		t.Fatalf("last refusal: %d %s", got.status, got.code())
	}
	if got := postRegister(t, w, "boris.novak@a.test", true, app); got.code() != dearpost.ErrCodeRateLimited {
		t.Fatalf("after the last refusal: %d %s", got.status, got.code())
	}
}

// TestDeviceLimitBeforeNames: a device that used up its registrations is
// refused device-limit for every name, taken, listed or free, under any
// account, so it learns nothing about names.
func TestDeviceLimitBeforeNames(t *testing.T) {
	w, p := namesWorld(t, 1)
	app := p.ios(w.clk, "elena-apple")
	if got := postRegister(t, w, "elena.kolar@a.test", true, app); got.status != http.StatusCreated {
		t.Fatalf("first address of the device: %d %s", got.status, got.code())
	}
	for i, name := range []string{"marta.kolar", "boris.novak", "b0ris.novak", "kolar.m", "hana.kolar"} {
		other := p.ios(w.clk, fmt.Sprintf("other-apple-%d", i))
		other.deviceToken = app.deviceToken
		if got := postRegister(t, w, name+"@a.test", true, other); got.code() != dearpost.ErrCodeDeviceLimit {
			t.Fatalf("%s from a device over its limit: %d %s", name, got.status, got.code())
		}
	}
}
