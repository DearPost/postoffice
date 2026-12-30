package office

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A descriptor is signed once in a few minutes however often it is asked
// for, and at once when anything it says changes.
func TestDescriptorSignatureIsKept(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	o := w.offices["a.test"]
	get := func() dearpost.OfficeDescriptor {
		t.Helper()
		d, err := o.Descriptor("a.test")
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Verify(w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		return d
	}
	same := func(a, b dearpost.OfficeDescriptor) bool {
		return bytes.Equal(dearpost.MustMarshal(a), dearpost.MustMarshal(b))
	}
	first := get()
	w.clk.Advance(descriptorKept - time.Second)
	if !same(first, get()) {
		t.Error("signed again within the time it is kept")
	}
	w.clk.Advance(2 * time.Second)
	second := get()
	if second.ValidUntil <= first.ValidUntil {
		t.Error("not renewed")
	}
	for what, change := range map[string]func(){
		"registration":  func() { o.cfg.Registration = RegistrationClosed },
		"push gateway":  func() { o.push.gateways = append([]string{"https://push.example.org"}, o.push.gateways...) },
		"key of before": func() { o.keyChange = &dearpost.KeyChange{Previous: o.key.Public()} },
	} {
		before, _ := o.Descriptor("a.test")
		change()
		after, _ := o.Descriptor("a.test")
		if same(before, after) {
			t.Errorf("%s: the old descriptor is still given out", what)
		}
	}
}

// The domains whose descriptors are kept are bounded.
func TestKeptDescriptorsAreBounded(t *testing.T) {
	var c ownDescriptors
	now := time.Unix(1_800_000_000, 0)
	d := func(i int) dearpost.OfficeDescriptor {
		return dearpost.OfficeDescriptor{Domain: string(rune('a'+i%26)) + dearpost.B64([]byte{byte(i >> 8), byte(i)})}
	}
	for i := range keptDescriptors + 50 {
		c.put(d(i), d(i), now)
	}
	if len(c.m) != keptDescriptors {
		t.Fatalf("%d kept", len(c.m))
	}
	c.put(d(keptDescriptors), d(keptDescriptors), now.Add(descriptorKept))
	if len(c.m) != 1 {
		t.Fatalf("%d kept after all were old", len(c.m))
	}
}

// Checking who opens a stream counts like the check of any other request,
// and only while it lasts.
func TestStreamCheckIsCounted(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	here := httptest.NewRequest(http.MethodGet, "/v0/stream", nil)
	here.RemoteAddr = "127.0.0.1:4711"
	check := o.checkCaps(here, "hd:")
	n := check[0].limit
	if !takeAll(n, check[0]) {
		t.Fatal("slots taken before")
	}
	resp, _ := signedDo(t, w, o, alice, http.MethodGet, "/v0/stream", nil)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("no slot left: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	giveAll(n, check[0])
	s, err := alice.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	o.requests.mu.Lock()
	defer o.requests.mu.Unlock()
	for k, v := range o.requests.m {
		t.Errorf("an open stream holds %d of %s", v, k)
	}
}

// Claims at once take no more one-time prekeys than the share holds, and
// the refused ones spend nothing of the device's.
func TestPrekeySharesAtOnce(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	o := &Office{}
	for round := range 300 {
		device, share := newLimiter(1, 20), newLimiter(1, 3)
		var given atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if o.allowOneTime(now, device, "device", shareKey{share, "claimant"}) {
					given.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if n := given.Load(); n > 3 || n < 1 || device.tokens("device", now) != float64(20-n) {
			t.Fatalf("round %d: %d claims got one of 3, the device has %v of 20 left", round, n, device.tokens("device", now))
		}
	}
	// One at a time, the share goes to the last.
	device, share := newLimiter(1, 20), newLimiter(1, 3)
	for i := range 5 {
		if got := o.allowOneTime(now, device, "device", shareKey{share, "claimant"}); got != (i < 3) {
			t.Fatalf("claim %d: %v", i+1, got)
		}
	}
}
