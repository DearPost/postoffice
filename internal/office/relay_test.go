package office

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// What another post office answers reaches the apps as it came, so what an
// app cannot rely on stops here (relay.go).

// saying makes the post office of b.test answer every request about an
// address and every letter with the status and body that say holds.
type saying struct {
	status int
	body   []byte
}

func (s saying) serve(o *testOffice) (undo func()) {
	real := *o.handler.Load()
	var h http.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v0/federation/") {
			real.ServeHTTP(rw, r)
			return
		}
		io.Copy(io.Discard, r.Body)
		rw.WriteHeader(s.status)
		rw.Write(s.body)
	})
	o.handler.Store(&h)
	return func() { o.handler.Store(&real) }
}

// askAbout looks an address up, claims its prekeys and writes to it.
func askAbout(t *testing.T, c *client.Client, address string) map[string]saying {
	t.Helper()
	out := map[string]saying{}
	for _, what := range []struct {
		name, method, path string
		body               []byte
	}{
		{"lookup", http.MethodGet, "/v0/address/" + address, nil},
		{"claim", http.MethodPost, "/v0/address/" + address + "/prekeys", dearpost.MustMarshal(dearpost.ClaimRequest{})},
		{"letter", http.MethodPost, "/v0/envelopes", dearpost.MustMarshal(fakeEnvelope(address, 100))},
	} {
		status, data := rawSigned(t, c, what.method, what.path, what.body)
		out[what.name] = saying{status, data}
	}
	return out
}

type passedOwner struct {
	identity *dearpost.SigningKey
	device   *dearpost.Device
}

func newPassedOwner(t *testing.T, address string, now time.Time) passedOwner {
	t.Helper()
	identity, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	device, err := dearpost.NewDevice(address, identity, now)
	if err != nil {
		t.Fatal(err)
	}
	return passedOwner{identity, device}
}

func (p passedOwner) record(t *testing.T, version uint64, change func(*dearpost.AddressRecord)) *dearpost.AddressRecord {
	t.Helper()
	rec := dearpost.AddressRecord{Address: p.device.Address, Version: version, Devices: []dearpost.DeviceCertificate{p.device.Cert}, Revoked: [][]byte{}}
	if change != nil {
		change(&rec)
	}
	if err := rec.Sign(p.identity); err != nil {
		t.Fatal(err)
	}
	return &rec
}

func TestBrokenRefusalsAreNotPassedOn(t *testing.T) {
	const anna = "anna@b.test"
	w := newWorld(t, 64<<20, "a.test", "b.test")
	left := w.user(anna)
	b := w.offices["b.test"]
	now := w.clk.Now()

	// An honest answer about an address its person left.
	mustMove(t, left, "fresh@b.test", client.ChangeOptions{})
	_, data := rawSigned(t, left, http.MethodGet, "/v0/address/"+anna, nil)
	var honest dearpost.ErrorResponse
	if err := dearpost.Unmarshal(data, &honest); err != nil || honest.Record == nil || honest.KTProof == nil || honest.Move == nil {
		t.Fatalf("no moved answer to start from: %v", err)
	}

	p, q := newPassedOwner(t, anna, now), newPassedOwner(t, anna, now)
	pointer := func(from passedOwner, address string) *dearpost.MovePointer {
		m, err := dearpost.NewMovePointer(from.identity, address, "fresh@b.test", now)
		if err != nil {
			t.Fatal(err)
		}
		return &m
	}
	moved := func(rec *dearpost.AddressRecord, m *dearpost.MovePointer) dearpost.ErrorResponse {
		return dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Record: rec, Move: m, KTProof: honest.KTProof}
	}
	rebinds := func(previous, version uint64, activeFrom uint64) *dearpost.AddressRecord {
		return p.record(t, version, func(r *dearpost.AddressRecord) {
			r.Rebind = &dearpost.Rebind{ActiveFrom: activeFrom, Previous: *q.record(t, previous, nil)}
		})
	}
	proof := func(change func(*dearpost.KTProof)) *dearpost.KTProof {
		k := *honest.KTProof
		change(&k)
		return &k
	}
	other := newPassedOwner(t, "bea@b.test", now)
	device, err := dearpost.NewDevice(anna, p.identity, time.Unix(1<<55, 0))
	if err != nil {
		t.Fatal(err)
	}

	for i, c := range []struct {
		what   string
		status int
		e      dearpost.ErrorResponse
	}{
		{"a rebind of the last version there is", 410, moved(rebinds(math.MaxUint64, 1, uint64(now.Unix())), pointer(p, anna))},
		{"a rebind of a version out of order", 410, moved(rebinds(4, 7, uint64(now.Unix())), pointer(p, anna))},
		{"a version no address reaches", 410, moved(p.record(t, 1<<53, nil), pointer(p, anna))},
		{"a device from a time no clock shows", 410, moved(p.record(t, 1, func(r *dearpost.AddressRecord) {
			r.Devices = []dearpost.DeviceCertificate{device.Cert}
		}), pointer(p, anna))},
		{"a record signed by another key", 410, moved(func() *dearpost.AddressRecord {
			r := p.record(t, 1, nil)
			r.Sig = q.record(t, 1, nil).Sig
			return r
		}(), pointer(p, anna))},
		{"a pointer of another key", 410, moved(p.record(t, 1, nil), pointer(q, anna))},
		{"a pointer of another address", 410, moved(p.record(t, 1, nil), pointer(p, "bea@b.test"))},
		{"another address altogether", 410, moved(other.record(t, 1, nil), pointer(other, "bea@b.test"))},
		{"no pointer", 410, moved(honest.Record, nil)},
		{"no record", 410, moved(nil, honest.Move)},
		{"no proof", 410, dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Record: honest.Record, Move: honest.Move}},
		{"a leaf of a version no address reaches", 410, dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Record: honest.Record, Move: honest.Move,
			KTProof: proof(func(k *dearpost.KTProof) { k.Leaf = &dearpost.KTLeaf{Version: math.MaxUint64} })}},
		{"a head of an epoch no log reaches", 404, dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress,
			KTProof: proof(func(k *dearpost.KTProof) { k.Leaf, k.Head.Head.Epoch = nil, 1<<53 })}},
		{"no such address, with a record", 404, dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress, KTProof: honest.KTProof, Record: honest.Record}},
		{"closed, with a record that breaks the rules", 410, dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressClosed, KTProof: honest.KTProof,
			Record: rebinds(math.MaxUint64, 1, uint64(now.Unix()))}},
		{"closed, with a pointer of another address", 410, dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressClosed, Move: pointer(other, "bea@b.test")}},
		{"a limit, with a record", 429, dearpost.ErrorResponse{Error: dearpost.ErrCodeRateLimited, Record: honest.Record, KTProof: honest.KTProof}},
		{"a limit until a time no clock shows", 429, dearpost.ErrorResponse{Error: dearpost.ErrCodeRateLimited, Until: math.MaxUint64}},
		{"a pointer without a reason", 404, dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress, Move: honest.Move}},
		{"a refusal as long as a book", 403, dearpost.ErrorResponse{Error: "something-new", Message: strings.Repeat("x", 100<<10)}},
	} {
		// Somebody new each time: "no such address" spends what a writer
		// may ask for in vain.
		writer := w.user(fmt.Sprintf("writer%d@a.test", i))
		undo := saying{c.status, dearpost.MustMarshal(c.e)}.serve(b)
		for name, got := range askAbout(t, writer, anna) {
			var e dearpost.ErrorResponse
			_ = dearpost.Unmarshal(got.body, &e)
			if got.status != http.StatusBadGateway || e.Error != dearpost.ErrCodeOfficeDown || e.Record != nil || e.KTProof != nil {
				t.Errorf("%s, %s: %d %q (%d bytes)", c.what, name, got.status, e.Error, len(got.body))
			}
		}
		undo()
	}
}

// Honest refusals keep every byte: signatures and proofs cover them.
func TestHonestRefusalsPassAsTheyCame(t *testing.T) {
	const anna = "anna@b.test"
	w := newWorld(t, 64<<20, "a.test", "b.test")
	alice, left := w.user("alice@a.test"), w.user(anna)
	b := w.offices["b.test"]
	now := w.clk.Now()
	mustMove(t, left, "fresh@b.test", client.ChangeOptions{})

	// From the post office itself: an address left, and one never issued.
	for _, address := range []string{anna, "nobody@b.test"} {
		var seen atomic.Pointer[saying]
		real := *b.handler.Load()
		var h http.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rec := &recorder{ResponseWriter: rw}
			real.ServeHTTP(rec, r)
			seen.Store(&saying{rec.status, rec.b.Bytes()})
		})
		b.handler.Store(&h)
		for _, path := range []string{"/v0/address/" + address, "/v0/address/" + address + "/prekeys"} {
			method, body := http.MethodGet, []byte(nil)
			if strings.HasSuffix(path, "prekeys") {
				method, body = http.MethodPost, dearpost.MustMarshal(dearpost.ClaimRequest{})
			}
			status, data := rawSigned(t, alice, method, path, body)
			if from := seen.Load(); from == nil || status/100 != 4 || status != from.status || !bytes.Equal(data, from.body) {
				t.Errorf("%s %s: %d, %d bytes, not what the post office said", method, path, status, len(data))
			}
		}
		b.handler.Store(&real)
	}

	// The last record of an address may still show an old rebind, and a
	// later version may say more than this one knows.
	_, data := rawSigned(t, left, http.MethodGet, "/v0/address/"+anna, nil)
	var honest dearpost.ErrorResponse
	if err := dearpost.Unmarshal(data, &honest); err != nil || honest.KTProof == nil {
		t.Fatal(err)
	}
	p, q := newPassedOwner(t, anna, now), newPassedOwner(t, anna, now.Add(-30*24*time.Hour))
	rec := p.record(t, 5, func(r *dearpost.AddressRecord) {
		r.Rebind = &dearpost.Rebind{ActiveFrom: p.device.Cert.ActiveFrom, Previous: *q.record(t, 4, nil)}
	})
	m, err := dearpost.NewMovePointer(p.identity, anna, "fresh@b.test", now)
	if err != nil {
		t.Fatal(err)
	}
	more := func(e dearpost.ErrorResponse) []byte {
		var fields map[string]any
		if err := dearpost.Unmarshal(dearpost.MustMarshal(e), &fields); err != nil {
			t.Fatal(err)
		}
		maps.Copy(fields, map[string]any{"later": map[string]any{"n": uint64(math.MaxUint64)}})
		return dearpost.MustMarshal(fields)
	}
	n := 0
	for what, s := range map[string]saying{
		"moved, after a rebind": {410, dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Message: "the person has another address",
			Record: rec, Move: &m, KTProof: honest.KTProof})},
		"moved, with a field of a later version":        {410, more(honest)},
		"closed":                                        {410, dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressClosed, Message: "the address is closed"})},
		"closed, with a pointer":                        {410, dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressClosed, Move: &m})},
		"no such address, without a proof":              {404, dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress})},
		"a limit":                                       {429, dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeRateLimited, Until: uint64(now.Unix()) + 86400})},
		"a code of a later version, with a field of it": {403, more(dearpost.ErrorResponse{Error: "something-new", Message: "wait a little"})},
	} {
		undo := s.serve(b)
		n++
		for name, got := range askAbout(t, w.user(fmt.Sprintf("writer%d@a.test", n)), anna) {
			if got.status != s.status || !bytes.Equal(got.body, s.body) {
				t.Errorf("%s, %s: %d, %d bytes, want %d with the %d it came in", what, name, got.status, len(got.body), s.status, len(s.body))
			}
		}
		undo()
	}
}

type recorder struct {
	http.ResponseWriter
	status int
	b      bytes.Buffer
}

func (r *recorder) WriteHeader(status int) { r.status = status; r.ResponseWriter.WriteHeader(status) }
func (r *recorder) Write(p []byte) (int, error) {
	r.b.Write(p)
	return r.ResponseWriter.Write(p)
}

// What an address is found with, and the heads of another log, hold only
// numbers that a clock, a log or an address reaches.
func TestAnswersWithImpossibleNumbers(t *testing.T) {
	const anna = "anna@b.test"
	w := newWorld(t, 64<<20, "a.test", "b.test")
	alice := w.user("alice@a.test")
	w.user(anna)
	b := w.offices["b.test"]

	status, data := rawSigned(t, alice, http.MethodGet, "/v0/address/"+anna, nil)
	var found dearpost.LookupResponse
	if status != http.StatusOK || dearpost.Unmarshal(data, &found) != nil || found.KTProof == nil {
		t.Fatalf("lookup: %d", status)
	}
	status, data = rawSigned(t, alice, http.MethodGet, "/v0/kt/log/b.test", nil)
	var log dearpost.KTLogResponse
	if status != http.StatusOK || dearpost.Unmarshal(data, &log) != nil {
		t.Fatalf("log: %d", status)
	}
	head := log.Head.Head
	made, err := alice.Device.MakePrekeys(1, false, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	numbered := func(id uint64) dearpost.PrekeyBundle {
		k := made[0]
		k.PrekeyID = id
		return dearpost.PrekeyBundle{Record: found.Record, KTProof: found.KTProof, Prekeys: []dearpost.Prekey{k}}
	}

	for _, c := range []struct {
		what, method, path string
		honest, broken     any
	}{
		{"lookup", http.MethodGet, "/v0/address/" + anna, found, func() dearpost.LookupResponse {
			f, k := found, *found.KTProof
			k.Pending = &dearpost.PendingBinding{Version: math.MaxUint64}
			f.KTProof = &k
			return f
		}()},
		{"claim", http.MethodPost, "/v0/address/" + anna + "/prekeys", numbered(1<<53 - 1), numbered(1 << 53)},
		{"log", http.MethodGet, "/v0/kt/log/b.test", log, func() dearpost.KTLogResponse {
			l := log
			l.Head.Head.Time = math.MaxUint64
			return l
		}()},
		{"heads", http.MethodGet, "/v0/kt/log/b.test/heads?from=0&to=0", dearpost.KTHeadsResponse{Descriptor: log.Descriptor, Heads: []dearpost.TreeHead{head}},
			func() dearpost.KTHeadsResponse {
				h := head
				h.Epoch = math.MaxUint64
				return dearpost.KTHeadsResponse{Descriptor: log.Descriptor, Heads: []dearpost.TreeHead{head, h}}
			}()},
	} {
		var body []byte
		if c.method == http.MethodPost {
			body = dearpost.MustMarshal(dearpost.ClaimRequest{})
		}
		says := saying{200, dearpost.MustMarshal(c.honest)}
		undo := says.serve(b)
		if status, data := rawSigned(t, alice, c.method, c.path, body); status != 200 || !bytes.Equal(data, says.body) {
			t.Errorf("%s: an honest answer gave %d", c.what, status)
		}
		undo()
		undo = saying{200, dearpost.MustMarshal(c.broken)}.serve(b)
		if status, _ := rawSigned(t, alice, c.method, c.path, body); status != http.StatusBadGateway {
			t.Errorf("%s: a number out of range gave %d", c.what, status)
		}
		undo()
	}
}
