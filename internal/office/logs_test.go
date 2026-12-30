package office

import (
	"errors"
	"io"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A panic of a handler or of a stream is logged with its kind and stack,
// and a handler's with its route, never with the client's address, the
// path, which may name an address, or the value of the panic, which may
// quote anything; the client gets no answer.
func TestPanicLoggedWithoutAddress(t *testing.T) {
	var logs lockedBuffer
	o := &Office{log: slog.New(slog.NewTextHandler(&logs, nil))}
	var bug func()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v0/address/{address}", func(http.ResponseWriter, *http.Request) { bug() })
	srv := httptest.NewUnstartedServer(o.logPanics(mux, mux))
	srv.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	srv.Start()
	defer srv.Close()
	request := func() {
		if resp, err := http.Get(srv.URL + "/v0/address/anna@a.test"); err == nil {
			resp.Body.Close()
			t.Fatal("a panicking handler answered")
		}
	}
	stream := func() {
		defer o.endStreamPanic()
		bug()
	}
	var letters []string
	for _, c := range []struct {
		name string
		bug  func()
		kind string
	}{
		{"a text", func() { panic("control text of anna") }, "panic=string "},
		{"an error", func() { panic(errors.New("control text of anna")) }, "panic=*errors.errorString "},
		{"a runtime error", func() { _ = letters[len(letters)] }, "index out of range [0] with length 0"},
	} {
		bug = c.bug
		for _, where := range []struct {
			run  func()
			want []string
		}{
			{request, []string{"request handler panicked", "method=GET", "/v0/address/{address}", "logs_test.go"}},
			{stream, []string{"stream panicked", "logs_test.go"}},
		} {
			logs.mu.Lock()
			logs.b.Reset()
			logs.mu.Unlock()
			where.run()
			got := logs.String()
			for _, want := range append(where.want, c.kind) {
				if !strings.Contains(got, want) {
					t.Errorf("%s: no %q in the log: %q", c.name, want, got)
				}
			}
			for _, not := range []string{"127.0.0.1", "anna", "control text"} {
				if strings.Contains(got, not) {
					t.Errorf("%s: the log has %q: %q", c.name, not, got)
				}
			}
		}
	}
}
