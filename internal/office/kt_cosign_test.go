package office

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A cosign request is signed over its body's hash, and the witness checks
// the signature before it takes a place for the body: requests that are not
// from the log, or not signed that way, are refused at once and never hold
// a place. A body that comes too slowly, even from the log, is cut off at
// its deadline (section 16.9).
func TestKTCosignSlowBody(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	cosigs := func() int {
		t.Helper()
		h := w.head("a.test", w.meta("a.test").Published)
		var cs []dearpost.Cosignature
		if err := dearpost.Unmarshal(h.Cosigs, &cs); err != nil {
			t.Fatal(err)
		}
		return len(cs)
	}
	if n := cosigs(); n != 1 {
		t.Fatalf("cosignatures %d", n)
	}
	wit := w.offices["w.test"].kt.witness
	addr := w.offices["w.test"].srv.Listener.Addr().String()
	// open sends the headers of a cosign request from a.test, signed with
	// key, announcing a body of length bytes, and one byte of the body.
	open := func(key *dearpost.SigningKey, hashed bool, length int) net.Conn {
		t.Helper()
		body := make([]byte, length)
		r := httptest.NewRequest(http.MethodPost, "/v0/federation/kt/cosign/w.test", nil)
		if err := dearpost.SignRequest(r, body, dearpost.HeaderOffice, "a.test", key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		fmt.Fprintf(c, "POST /v0/federation/kt/cosign/w.test HTTP/1.1\r\nHost: w.test\r\n")
		hs := []string{dearpost.HeaderOffice, dearpost.HeaderTime, dearpost.HeaderNonce, dearpost.HeaderSignature}
		if hashed {
			hs = append(hs, dearpost.HeaderBodySHA256)
		}
		for _, h := range hs {
			fmt.Fprintf(c, "%s: %s\r\n", h, r.Header.Get(h))
		}
		fmt.Fprintf(c, "Content-Length: %d\r\n\r\n", length)
		c.Write(body[:1])
		return c
	}
	status := func(c net.Conn) int {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("no answer: %v", err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	stranger, _ := dearpost.NewSigningKey()
	for _, tc := range []struct {
		name   string
		key    *dearpost.SigningKey
		hashed bool
		want   int
	}{
		{"without the body hash", w.offices["a.test"].key, false, http.StatusBadRequest},
		{"signed by another key", stranger, true, http.StatusUnauthorized},
	} {
		var conns []net.Conn
		for i := 0; i < ktCosignInflight; i++ {
			conns = append(conns, open(tc.key, tc.hashed, 1<<20))
		}
		for _, c := range conns {
			if s := status(c); s != tc.want {
				t.Fatalf("%s: %d", tc.name, s)
			}
		}
		w.epoch()
		if n := cosigs(); n != 1 {
			t.Fatalf("%s: the next epoch has %d cosignatures", tc.name, n)
		}
	}

	// The log itself, sending its body too slowly: cut off at the deadline.
	wit.mu.Lock()
	wit.readBase = 200 * time.Millisecond
	wit.mu.Unlock()
	var conns []net.Conn
	for i := 0; i < ktCosignPerLog; i++ {
		conns = append(conns, open(w.offices["a.test"].key, true, 1000))
	}
	for _, c := range conns {
		if s := status(c); s != http.StatusRequestTimeout {
			t.Fatalf("slow body: %d", s)
		}
	}
	if m := w.offices["w.test"].KTMetrics(context.Background()); m["cosign_slow"] != ktCosignPerLog {
		t.Fatalf("metrics %v", m)
	}
	wit.mu.Lock()
	left := wit.inflightAll
	wit.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d left in flight", left)
	}
	w.epoch()
	if n := cosigs(); n != 1 {
		t.Fatalf("after the slow bodies: %d cosignatures", n)
	}
	// A body that does not match the hash it was signed over is refused.
	body := []byte{0xa0}
	r := httptest.NewRequest(http.MethodPost, "/v0/federation/kt/cosign/w.test", bytes.NewReader(body))
	if err := dearpost.SignRequest(r, []byte{0xa1}, dearpost.HeaderOffice, "a.test", w.offices["a.test"].key, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	rw := httptest.NewRecorder()
	w.offices["w.test"].Handler().ServeHTTP(rw, r)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("body another than signed: %d", rw.Code)
	}
}
