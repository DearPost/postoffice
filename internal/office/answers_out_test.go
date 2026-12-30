package office

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// An answer goes out under the floor of PROTOCOL.md, section 9.2: a reader
// that stopped is cut off, a slow one gets the whole of it.
func TestAnswersHaveADeadline(t *testing.T) {
	oldIdle, oldRate := readIdle, minDeviceRate
	readIdle, minDeviceRate = 500*time.Millisecond, 1<<20
	defer func() { readIdle, minDeviceRate = oldIdle, oldRate }()
	large := bytes.Repeat([]byte{0x5a}, 6<<20)
	ended := make(chan time.Duration, 1)
	write := map[string]func(http.ResponseWriter){
		"writeRaw":  func(w http.ResponseWriter) { writeRaw(w, http.StatusOK, large) },
		"writeCBOR": func(w http.ResponseWriter) { writeCBOR(w, http.StatusOK, large) },
		"stepped": func(w http.ResponseWriter) {
			(&stepWriter{ResponseWriter: w, status: http.StatusOK, buf: large}).send()
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		write[strings.TrimPrefix(r.URL.Path, "/")](w)
		ended <- time.Since(start)
	}))
	defer srv.Close()
	ask := func(name string) net.Conn {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.(*net.TCPConn).SetReadBuffer(8 << 10)
		io.WriteString(c, "GET /"+name+" HTTP/1.1\r\nHost: x\r\n\r\n")
		return c
	}
	for name := range write {
		c := ask(name)
		select {
		case took := <-ended:
			if took < readIdle/2 {
				t.Errorf("%s: the answer fitted the socket, the test shows nothing (%v)", name, took)
			}
		case <-time.After(8 * time.Second):
			t.Errorf("%s: a reader that stopped still holds the request", name)
			c.Close()
			<-ended
		}
		c.Close()

		// Half as fast again as the floor, in small sips.
		c = ask(name)
		start, got := time.Now(), 0
		buf := make([]byte, 16<<10)
		for {
			if ahead := float64(got)/(1.5*float64(minDeviceRate)) - time.Since(start).Seconds(); ahead > 0 {
				time.Sleep(time.Duration(ahead * float64(time.Second)))
			}
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, err := c.Read(buf)
			got += n
			if err != nil || got > len(large) {
				break
			}
		}
		if got < len(large) {
			t.Errorf("%s: a slow reader got %d of %d bytes", name, got, len(large))
		}
		c.Close()
		<-ended
	}
}

// Every request that may take the writer is on the step: all with a method
// that changes something but the ones that only look something up.
func TestWritingRoutesAreStepped(t *testing.T) {
	reads := map[string]bool{
		"POST /v0/register/challenge":           true, // nothing is stored
		"POST /v0/address/{address}":            true, // counted in memory
		"POST /v0/federation/address/{address}": true,
	}
	named := map[string]string{
		"PathAddressChange":  dearpost.PathAddressChange,
		"PathAddressDelete":  dearpost.PathAddressDelete,
		"PathDeletionCancel": dearpost.PathDeletionCancel,
	}
	route := regexp.MustCompile(`mux\.HandleFunc\("(POST|PUT|DELETE|PATCH) ([^"]*)"(?:\+dearpost\.(\w+))?`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range route.FindAllStringSubmatch(string(src), -1) {
			path := m[2]
			if m[3] != "" {
				if named[m[3]] == "" {
					t.Fatalf("unknown path dearpost.%s", m[3])
				}
				path = named[m[3]]
			}
			pattern := m[1] + " " + path
			found++
			if steppedRoutes[pattern] == reads[pattern] {
				t.Errorf("%s: stepped %v", pattern, steppedRoutes[pattern])
			}
		}
	}
	if found < len(steppedRoutes) {
		t.Errorf("found %d routes, %d are stepped", found, len(steppedRoutes))
	}

	const step = 150 * time.Millisecond
	w := newWorldCfg(t, func(c *Config) { c.answerStep = step }, "a.test", "b.test")
	a := w.offices["a.test"]
	alice := w.user("alice@a.test")
	timed := func(what string, do func() int) {
		t.Helper()
		start := time.Now()
		status := do()
		if took := time.Since(start); took < step || status != http.StatusBadRequest {
			t.Errorf("%s: %d after %v, want 400 after a step of %v", what, status, took, step)
		}
	}
	bad := []byte{0xff}
	for _, r := range [][2]string{{http.MethodPut, "/v0/settings"}, {http.MethodPost, "/v0/reports"}} {
		timed(r[1], func() int {
			resp, _ := signedDo(t, w, a, alice, r[0], r[1], bad)
			return resp.StatusCode
		})
	}
	timed("a report of another post office", func() int {
		req, err := http.NewRequest(http.MethodPost, a.base+"/v0/federation/reports", bytes.NewReader(bad))
		if err != nil {
			t.Fatal(err)
		}
		if err := dearpost.SignRequest(req, bad, dearpost.HeaderOffice, "b.test", w.offices["b.test"].key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	})
}

// stuckWriter is a client that does not take its answer until let.
type stuckWriter struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	let     chan struct{}
}

func (s *stuckWriter) Write(p []byte) (int, error) {
	select {
	case s.writing <- struct{}{}:
	default:
	}
	<-s.let
	return s.ResponseRecorder.Write(p)
}

// What is passed on from another post office is counted as held until the
// client has taken it, and one person cannot hold more of it than their
// part.
func TestPassedOnAnswersAreCounted(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	alice, carol := w.user("alice@a.test"), w.user("carol@a.test")
	a, b := w.offices["a.test"], w.offices["b.test"]
	real := *b.handler.Load()
	var long []byte // a record with a proof of 600 KiB
	var h http.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v0/federation/address/") {
			real.ServeHTTP(rw, r)
			return
		}
		io.Copy(io.Discard, r.Body)
		rw.Write(long)
	})
	b.handler.Store(&h)
	let := make(chan struct{})
	w.user("bob@b.test")
	ask := func(c *client.Client, method, path string) (*stuckWriter, chan struct{}) {
		req := httptest.NewRequest(method, c.Base+path, http.NoBody)
		if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		s := &stuckWriter{httptest.NewRecorder(), make(chan struct{}, 1), let}
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.Handler().ServeHTTP(s, req)
		}()
		select {
		case <-s.writing:
		case <-time.After(10 * time.Second):
			t.Fatal("no answer")
		}
		return s, done
	}
	// A record that is found is counted like a refusal.
	b.handler.Store(&real)
	found, end := ask(carol, http.MethodGet, "/v0/address/bob@b.test")
	if a.sendMem.inUse() == 0 {
		t.Error("a record on its way is not counted")
	}
	let <- struct{}{}
	<-end
	if found.Code != http.StatusOK || a.sendMem.inUse() != 0 {
		t.Fatalf("lookup: %d, then %d bytes counted", found.Code, a.sendMem.inUse())
	}
	var lr dearpost.LookupResponse
	if err := dearpost.Unmarshal(found.Body.Bytes(), &lr); err != nil || lr.KTProof == nil {
		t.Fatal(err)
	}
	lr.KTProof.Path.Siblings = make([]byte, 600<<10)
	long = dearpost.MustMarshal(lr)
	b.handler.Store(&h)

	most := int(smallCap(a.sendMem) >> 20) // each answer takes 1 MiB
	var held []*stuckWriter
	var ends []chan struct{}
	for i := range most {
		method, path := http.MethodGet, "/v0/address/bob@b.test"
		if i%2 == 1 {
			method, path = http.MethodPost, "/v0/address/bob@b.test/prekeys"
		}
		s, end := ask(alice, method, path)
		held, ends = append(held, s), append(ends, end)
		if got := a.sendMem.inUse(); got < int64((i+1)*len(long)) {
			t.Fatalf("%d answers of %d bytes on their way, %d counted", i+1, len(long), got)
		}
	}
	over, end := ask(alice, http.MethodGet, "/v0/address/bob@b.test")
	ends = append(ends, end)
	other, end := ask(carol, http.MethodGet, "/v0/address/bob@b.test")
	ends = append(ends, end)
	close(let)
	for _, e := range ends {
		<-e
	}
	for _, s := range append(held, other) {
		if s.Code != http.StatusOK || s.Body.Len() != len(long) {
			t.Errorf("passed on: %d, %d of %d bytes", s.Code, s.Body.Len(), len(long))
		}
	}
	if over.Code != http.StatusServiceUnavailable || over.Header().Get("Retry-After") == "" {
		t.Errorf("one more than a person may hold: %d, Retry-After %q", over.Code, over.Header().Get("Retry-After"))
	}
	eventually(t, "memory given back", func() bool { return a.sendMem.inUse() == 0 })
}
