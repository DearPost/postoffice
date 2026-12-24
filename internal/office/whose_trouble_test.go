package office

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// Whose the trouble is decides whether a letter comes back to its sender
// after 7 days (PROTOCOL.md, sections 8.4 and 9.2). Whatever a device asks
// that another post office answers, 502 office-down is every failure of the
// other one, 503 office-down is ours, and what the other one refuses with a
// reason passes through.
func TestWhoseTroubleItIs(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	alice := w.user("alice@a.test")
	w.user("bob@b.test")
	b := w.offices["b.test"]
	real := *b.handler.Load()
	type answer struct {
		status int
		body   []byte
		header map[string]string
	}
	var says atomic.Pointer[answer]
	var h http.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		a := says.Load()
		if a == nil || !strings.HasPrefix(r.URL.Path, "/v0/federation/") {
			real.ServeHTTP(rw, r)
			return
		}
		io.Copy(io.Discard, r.Body)
		for k, v := range a.header {
			rw.Header().Set(k, v)
		}
		rw.WriteHeader(a.status)
		rw.Write(a.body)
	})
	b.handler.Store(&h)

	last := []dearpost.Envelope{sealFor(t, alice, "bob@b.test", "One."), sealFor(t, alice, "bob@b.test", "Two.")}
	next := func() dearpost.Envelope { return fakeEnvelope("bob@b.test", 100) }
	asks := map[string]func() error{
		"lookup": func() error { _, err := alice.Lookup(ctx, "bob@b.test"); return err },
		"claim":  func() error { _, err := alice.Claim(ctx, "bob@b.test"); return err },
		"letter": func() error { return alice.Post(ctx, next()) },
		"upload": func() error { return alice.SendUpload(ctx, next(), client.UploadOptions{}) },
	}
	says503 := func(code string) []byte {
		return dearpost.MustMarshal(dearpost.ErrorResponse{Error: code})
	}
	wait := map[string]string{"Retry-After": "77"}
	check := func(what string, status int, code string, retry bool) {
		t.Helper()
		for ask, do := range asks {
			err := do()
			var e *client.APIError
			if !errors.As(err, &e) || e.Status != status || e.Code != code {
				t.Errorf("%s, %s: %v, want %d %s", what, ask, err, status, code)
				continue
			}
			if retry != (e.RetryAfter > 0) {
				t.Errorf("%s, %s: Retry-After %v", what, ask, e.RetryAfter)
			}
		}
	}
	for _, c := range []struct {
		what string
		a    answer
		want int
		code string
	}{
		{"a web server in front of a dead post office", answer{503, []byte("<html>down</html>"), wait}, 502, dearpost.ErrCodeOfficeDown},
		{"the same with 502", answer{502, []byte("<html>down</html>"), nil}, 502, dearpost.ErrCodeOfficeDown},
		{"the web site is there, the post office is not", answer{404, []byte("<html>no such page</html>"), nil}, 502, dearpost.ErrCodeOfficeDown},
		{"its disk is broken", answer{503, says503(dearpost.ErrCodeOfficeDown), wait}, 502, dearpost.ErrCodeOfficeDown},
		{"an error of its own", answer{500, says503("internal"), nil}, 502, dearpost.ErrCodeOfficeDown},
		{"it does not know our key", answer{401, says503(dearpost.ErrCodeUnauthorized), nil}, 502, dearpost.ErrCodeOfficeDown},
		{"no prekeys", answer{503, says503(dearpost.ErrCodeNoPrekeys), wait}, 503, dearpost.ErrCodeNoPrekeys},
		{"cache full", answer{503, says503(dearpost.ErrCodeCacheFull), wait}, 503, dearpost.ErrCodeCacheFull},
		{"limits", answer{429, says503(dearpost.ErrCodeRateLimited), wait}, 429, dearpost.ErrCodeRateLimited},
		{"stale record", answer{409, says503(dearpost.ErrCodeStaleRecord), nil}, 409, dearpost.ErrCodeStaleRecord},
		{"a refusal we do not know", answer{403, says503("something-new"), nil}, 403, "something-new"},
	} {
		says.Store(&c.a)
		check(c.what, c.want, c.code, c.a.header != nil)
	}

	// The connection is refused, or cut.
	says.Store(nil)
	var cut http.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) })
	b.handler.Store(&cut)
	check("no answer", 502, dearpost.ErrCodeOfficeDown, false)
	b.handler.Store(&h)

	// Our own database fails: ours, whoever the letter is for.
	a := w.offices["a.test"]
	was := a.fed.keyCounts
	a.fed.keyCounts = func(context.Context, string, dearpost.OfficeDescriptor, time.Time) error {
		return errors.New("disk I/O error")
	}
	check("our database", 503, dearpost.ErrCodeOfficeDown, true)
	a.fed.keyCounts = was

	// And our own disk, in the middle of a letter on its way out.
	_, err := a.fed.call(ctx, "b.test", outbound{method: http.MethodPost, path: "/v0/federation/envelopes", signer: "a.test",
		body: io.MultiReader(strings.NewReader("half"), failingReader{}), size: 100, sum: make([]byte, 32), limit: 1 << 10})
	if !errors.Is(err, errOwnTrouble) {
		t.Fatalf("a read that failed here: %v", err)
	}
	next = func() dearpost.Envelope {
		e := last[0]
		last = last[1:]
		return e
	}
	for ask, do := range asks {
		if err := do(); err != nil {
			t.Errorf("all is well again, %s: %v", ask, err)
		}
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("disk I/O error") }
