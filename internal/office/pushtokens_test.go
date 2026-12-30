package office

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/pushgw/pushtest"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// deadTokens makes the push service call the tokens added to it invalid.
type deadTokens struct {
	mu    sync.Mutex
	dead  map[string]bool
	calls int // pushes to them
}

func newDeadTokens(pw *pushWorld) *deadTokens {
	d := &deadTokens{dead: map[string]bool{}}
	pw.apns.SetAnswer(func(tok string) (int, string) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.dead[strings.ToLower(tok)] {
			d.calls++
			return http.StatusBadRequest, pushtest.APNsError("BadDeviceToken")
		}
		return http.StatusOK, ""
	})
	return d
}

func (d *deadTokens) add(tok []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dead[hex.EncodeToString(tok)] = true
}

func (d *deadTokens) pushes() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls
}

// tryAPNs registers a new token for c's device.
func (pw *pushWorld) tryAPNs(c *client.Client) ([]byte, error) {
	tok := randomToken(32)
	_, err := c.RegisterPush(context.Background(), pw.pinned, dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: tok, App: pushIOSApp})
	return tok, err
}

// A device whose tokens the push service calls invalid registers a few a
// day, and the next one when it is told to: until then it fetches without
// pushes. The new devices of everybody else at the post office are woken
// all the time.
func TestInvalidPushTokensOfOneDevice(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	dead := newDeadTokens(pw)
	friend, c := pw.user("friend@a.test"), pw.stocked("dead@a.test")
	letter := func(to string) {
		t.Helper()
		send(t, friend, to, "Hello.")
		pw.flush("a.test")
	}
	var refused *client.APIError
	for i := range 10 {
		tok, err := pw.tryAPNs(c)
		if err != nil {
			if !errors.As(err, &refused) {
				t.Fatal(err)
			}
			break
		}
		if i == goneTokensPerDevice {
			t.Fatalf("token %d of the day registered", i+1)
		}
		dead.add(tok)
		letter("dead@a.test")
	}
	if refused == nil || refused.Status != http.StatusTooManyRequests || refused.Code != dearpost.ErrCodeRateLimited || refused.RetryAfter <= 0 || refused.RetryAfter > 24*time.Hour {
		t.Fatalf("the token after them: %+v, want 429 with a wait of at most a day", refused)
	}
	if n := dead.pushes(); n != goneTokensPerDevice {
		t.Errorf("%d pushes to invalid tokens, want %d", n, goneTokensPerDevice)
	}
	a := pw.offices["a.test"]
	if got := strings.Join(a.metrics.limitLines(), "\n"); !strings.Contains(got, `{limit="push-tokens"} 1`) {
		t.Errorf("the refusal is not counted: %q", got)
	}
	for _, name := range []string{"new1@a.test", "new2@a.test"} {
		_, tok := pw.iphone(name)
		letter(name)
		if pw.apnsFor(tok) != 1 {
			t.Errorf("%s was not woken", name)
		}
	}
	// The letters wait as for any device without a handle, and once told
	// time has passed a good token wakes it again.
	if n := len(openAll(t, c)); n != goneTokensPerDevice {
		t.Errorf("%d letters fetched, want %d", n, goneTokensPerDevice)
	}
	pw.clk.Advance(refused.RetryAfter)
	tok, err := pw.tryAPNs(c)
	if err != nil {
		t.Fatalf("after the wait: %v", err)
	}
	letter("dead@a.test")
	if pw.apnsFor(tok) != 1 {
		t.Error("not woken after the wait")
	}
}

// What the devices of one person cause together is bounded as well, below
// what makes a gateway slow the new devices of a post office, and one
// device alone does not use it up: the person's others still register.
func TestInvalidPushTokensOfOnePerson(t *testing.T) {
	pw := newPushWorld(t, "a.test")
	dead := newDeadTokens(pw)
	friend, first := pw.user("friend@a.test"), pw.stocked("dead@a.test")
	d := addDevice(t, first, pw.clk.Now())
	second := client.New(pw.offices["a.test"].base, d)
	second.Now = pw.clk.Now
	if _, err := second.UploadPrekeys(context.Background(), 40, true); err != nil {
		t.Fatal(err)
	}
	round := func(c *client.Client) error {
		tok, err := pw.tryAPNs(c)
		if err != nil {
			return err
		}
		dead.add(tok)
		send(t, friend, "dead@a.test", "Hello.")
		pw.flush("a.test")
		return nil
	}
	for range goneTokensPerDevice {
		if err := round(first); err != nil {
			t.Fatal(err)
		}
	}
	for i := goneTokensPerDevice; i < goneTokensPerPerson; i++ {
		if err := round(second); err != nil {
			t.Fatalf("invalid token %d of the person, on another device: %v", i+1, err)
		}
	}
	var refused *client.APIError
	if err := round(second); !errors.As(err, &refused) || refused.Status != http.StatusTooManyRequests {
		t.Fatalf("the token after them: %v, want 429", err)
	}
	if n := dead.pushes(); n != goneTokensPerPerson {
		t.Errorf("%d pushes to invalid tokens, want %d", n, goneTokensPerPerson)
	}
}
