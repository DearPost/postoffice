package office

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// What the addresses nobody takes letters at any more answer (PROTOCOL.md,
// sections 5.2, 6.8, 6.9 and 10).

// answers collects what an address answers to people who are not its owner:
// a lookup, a claim and a letter, each from the same post office, from
// another one through it, and as the request between post offices.
func answers(t *testing.T, w *world, local, remote *client.Client, peer *testOffice, env dearpost.Envelope, address string) map[string]string {
	t.Helper()
	out := map[string]string{}
	add := func(name string, status int, body []byte) {
		out[name] = http.StatusText(status) + " " + string(body)
	}
	for name, c := range map[string]*client.Client{"local": local, "remote": remote} {
		for _, what := range []struct{ name, method, path string }{
			{"lookup", http.MethodGet, "/v0/address/" + address},
			{"claim", http.MethodPost, "/v0/address/" + address + "/prekeys"},
		} {
			var body []byte
			if what.method == http.MethodPost {
				body = dearpost.MustMarshal(dearpost.ClaimRequest{})
			}
			status, data := rawSigned(t, c, what.method, what.path, body)
			add(name+" "+what.name, status, data)
		}
		e := env
		e.To, e.EnvelopeID = address, dearpost.RandomBytes(dearpost.EnvelopeIDSize)
		status, data := rawSigned(t, c, http.MethodPost, "/v0/envelopes", dearpost.MustMarshal(e))
		add(name+" letter", status, data)
	}
	asked := dearpost.MustMarshal(dearpost.ClaimRequest{From: remote.Device.Address})
	resp, data, err := peer.fed.do(context.Background(), "a.test", http.MethodPost, "/v0/federation/address/"+address, "b.test", asked)
	if err != nil {
		t.Fatal(err)
	}
	add("federation lookup", resp.StatusCode, data)
	resp, data, err = peer.fed.do(context.Background(), "a.test", http.MethodPost, "/v0/federation/address/"+address+"/prekeys", "b.test", asked)
	if err != nil {
		t.Fatal(err)
	}
	add("federation claim", resp.StatusCode, data)
	return out
}

func rawSigned(t *testing.T, c *client.Client, method, path string, body []byte) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, c.Base+path, bytes.NewReader(body))
	if body != nil {
		req.Header.Set("Content-Type", dearpost.ContentType)
	}
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), c.Device.Key, c.Now()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// An address that was left without showing where its person went, a
// deleted one and a closed one give one answer, byte for byte.
func TestHiddenDeletedAndClosedAnswerAlike(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	a, b := w.offices["a.test"], w.offices["b.test"]
	hidden, deleted := w.user("hidden@a.test"), w.user("deleted@a.test")
	both := w.user("both@a.test") // left, not shown, then deleted
	local, remote := w.user("local@a.test"), w.user("remote@b.test")
	env := send1(t, remote, "local@a.test", "A letter", client.SendOptions{})

	mustMove(t, hidden, "elsewhere@a.test", client.ChangeOptions{Hide: true})
	mustMove(t, both, "both.now@a.test", client.ChangeOptions{})
	for _, c := range []*client.Client{deleted, both} {
		if _, err := c.DeleteAddress(ctx); err != nil {
			t.Fatal(err)
		}
	}
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	a.Sweep(ctx)
	// The same office holds a closed address of a hosted domain.
	rec := httptestRecorder(func(rw http.ResponseWriter) { a.writeClosed(rw, ctx, "closed@hosted.test", 0, false) })

	want := answers(t, w, local, remote, b, env, "hidden@a.test")
	for name, got := range want {
		if got != http.StatusText(http.StatusGone)+" "+string(rec) {
			t.Errorf("%s of an address left without a trace: %q", name, got)
		}
	}
	for _, address := range []string{"deleted@a.test", "both@a.test", "both.now@a.test"} {
		for name, got := range answers(t, w, local, remote, b, env, address) {
			if got != want[name] {
				t.Errorf("%s of %s: %q, want %q", name, address, got, want[name])
			}
		}
	}
	// None of these are misses that a stranger could count.
	if _, err := local.Lookup(ctx, "never@a.test"); errCode(err) != dearpost.ErrCodeNoSuchAddress {
		t.Errorf("an address never issued: %v", err)
	}
}

func httptestRecorder(f func(http.ResponseWriter)) []byte {
	r := &bodyRecorder{h: http.Header{}}
	f(r)
	return r.b.Bytes()
}

type bodyRecorder struct {
	h http.Header
	b bytes.Buffer
}

func (r *bodyRecorder) Header() http.Header         { return r.h }
func (r *bodyRecorder) Write(p []byte) (int, error) { return r.b.Write(p) }
func (r *bodyRecorder) WriteHeader(int)             {}

// A shown address answers address-moved with the last record, its proof
// and the pointer to everyone, and another post office passes it on as it
// came.
func TestMovedAnswerPassesThrough(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	b := w.offices["b.test"]
	anna, local, remote := w.user("anna@a.test"), w.user("local@a.test"), w.user("remote@b.test")
	env := send1(t, remote, "local@a.test", "A letter", client.SendOptions{})
	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	got := answers(t, w, local, remote, b, env, "anna@a.test")
	for name, ans := range got {
		prefix := http.StatusText(http.StatusGone) + " "
		var e dearpost.ErrorResponse
		if len(ans) < len(prefix) || dearpost.Unmarshal([]byte(ans[len(prefix):]), &e) != nil {
			t.Fatalf("%s: %q", name, ans)
		}
		if e.Error != dearpost.ErrCodeAddressMoved || e.Record == nil || e.Move == nil || e.Move.To != "fresh@a.test" {
			t.Errorf("%s: %+v", name, e)
			continue
		}
		if m, err := e.CheckMoved("anna@a.test", nil); err != nil || m.To != "fresh@a.test" {
			t.Errorf("%s: %+v %v", name, m, err)
		}
		if e.KTProof == nil {
			t.Errorf("%s: no proof", name)
		}
	}
	if got["remote lookup"] != got["federation lookup"] || got["remote claim"] != got["federation claim"] {
		t.Error("the answer changed on its way through the other post office")
	}
}
