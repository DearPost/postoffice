package office

import (
	"io"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A handler's panic is logged with its route and stack, never with the
// client's address or the path, which may name an address; the client
// gets no answer.
func TestPanicLoggedWithoutAddress(t *testing.T) {
	var logs lockedBuffer
	o := &Office{log: slog.New(slog.NewTextHandler(&logs, nil))}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v0/address/{address}", func(http.ResponseWriter, *http.Request) { panic("a bug") })
	srv := httptest.NewUnstartedServer(o.logPanics(mux, mux))
	srv.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	srv.Start()
	defer srv.Close()
	if resp, err := http.Get(srv.URL + "/v0/address/anna@a.test"); err == nil {
		resp.Body.Close()
		t.Fatal("a panicking handler answered")
	}
	got := logs.String()
	if !strings.Contains(got, "request handler panicked") || !strings.Contains(got, "/v0/address/{address}") || !strings.Contains(got, "a bug") {
		t.Fatalf("the panic was not logged with its route: %q", got)
	}
	if strings.Contains(got, "127.0.0.1") || strings.Contains(got, "anna") {
		t.Fatalf("the log names the client or the address: %q", got)
	}
}
