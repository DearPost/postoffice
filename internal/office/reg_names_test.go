package office

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The people in these tests are made up.

// registerAnswer is what the office answered a register request: status,
// headers but Date, and body.
type registerAnswer struct {
	status int
	header http.Header
	body   []byte
}

func (a registerAnswer) equal(b registerAnswer) bool {
	return a.status == b.status && bytes.Equal(a.body, b.body) &&
		maps.EqualFunc(a.header, b.header, func(x, y []string) bool { return slices.Equal(x, y) })
}

func (a registerAnswer) code() string {
	var e dearpost.ErrorResponse
	dearpost.Unmarshal(a.body, &e)
	return e.Error
}

func (a registerAnswer) message() string {
	var e dearpost.ErrorResponse
	dearpost.Unmarshal(a.body, &e)
	return e.Message
}

// postRegister builds a register request for a new device of address
// and posts it. With withChallenge it carries a fresh challenge; with an
// app it is attested by it.
func postRegister(t *testing.T, w *world, address string, withChallenge bool, app client.Attester) registerAnswer {
	t.Helper()
	return postRegisterGrant(t, w, address, withChallenge, app, nil)
}

// postRegisterGrant is postRegister for a request that carries grant.
func postRegisterGrant(t *testing.T, w *world, address string, withChallenge bool, app client.Attester, grant []byte) registerAnswer {
	t.Helper()
	ctx := context.Background()
	c := w.newClient(address)
	rec, err := dearpost.NewRecord(c.Device.Identity, c.Device.Address, 1, []dearpost.DeviceCertificate{c.Device.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := c.Device.MakePrekeys(1, true, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := dearpost.RegisterRequest{Record: rec, Prekeys: keys, Grant: grant, Attestation: dearpost.Attestation{Kind: dearpost.AttestNone}}
	if withChallenge {
		ch, err := c.Challenge(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req.Challenge = ch.Challenge
	}
	if app != nil {
		if req.Attestation, err = app.Attest(ctx, req.Binding()); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := http.Post(c.Base+"/v0/register", dearpost.ContentType, bytes.NewReader(dearpost.MustMarshal(req)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	h := resp.Header.Clone()
	h.Del("Date")
	return registerAnswer{resp.StatusCode, h, body}
}

// namesWorld is an attested office whose reserved file lists a person and
// a mailbox, with one address issued.
func namesWorld(t *testing.T, deviceLimit int) (*world, *providers) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "reserved")
	if err := os.WriteFile(file, []byte("person: marta | kolar\nfront.desk\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, p := newAttestedWorld(t, deviceLimit, "a.test")
	names, err := NewNames(file)
	if err != nil {
		t.Fatal(err)
	}
	w.offices["a.test"].names = names
	if _, err := w.register("boris.novak@a.test", p.ios(w.clk, "boris-apple"), nil); err != nil {
		t.Fatal(err)
	}
	return w, p
}

// TestNamesHiddenBeforeAttestation: until a request is attested, a name
// listed in the operator's file, an issued name, a look-alike of one and a
// free name get the same answer, at each step a request can stop at; only
// the public rules refuse a name before that.
func TestNamesHiddenBeforeAttestation(t *testing.T) {
	w, p := namesWorld(t, 0)
	names := []string{
		"marta.kolar@a.test", "m.kolar@a.test", "front.desk@a.test", // listed
		"boris.novak@a.test", "b0ris.novak@a.test", // issued, and a look-alike
		"elena.kolar@a.test", // free
	}
	for _, step := range []struct {
		name      string
		challenge bool
		app       func(string) client.Attester
	}{
		{"no challenge", false, nil},
		{"no attestation", true, nil},
		{"no sign-in", true, func(sub string) client.Attester {
			a := p.ios(w.clk, sub)
			a.p = &providers{apple: p.google, ca: p.ca} // a token from the wrong issuer
			return a
		}},
	} {
		var first registerAnswer
		for i, name := range names {
			var app client.Attester
			if step.app != nil {
				app = step.app("probe-" + name)
			}
			got := postRegister(t, w, name, step.challenge, app)
			if got.status/100 == 2 || got.code() == dearpost.ErrCodeNameTaken || got.code() == dearpost.ErrCodeNameReserved {
				t.Errorf("%s: %s: %d %s", step.name, name, got.status, got.code())
			}
			if i == 0 {
				first = got
				t.Logf("%s: %d %s %q", step.name, got.status, got.code(), got.message())
			} else if !got.equal(first) {
				t.Errorf("%s: %s: %d %s %v, %s: %d %s %v", step.name, name, got.status, got.code(), got.header, names[0], first.status, first.code(), first.header)
			}
		}
	}
	// The public rules are in the code: they may refuse at once.
	if got := postRegister(t, w, "postmaster@a.test", false, nil); got.code() != dearpost.ErrCodeNameReserved {
		t.Errorf("a public rule: %d %s", got.status, got.code())
	}
}

// TestNamesSameAnswerAttested: once attested, a name listed in the
// operator's file, whether a form of a person's name or a name line, gets
// exactly the answer an issued name and a look-alike of one get.
func TestNamesSameAnswerAttested(t *testing.T) {
	w, p := namesWorld(t, 0)
	var first registerAnswer
	for i, name := range []string{"boris.novak@a.test", "marta.kolar@a.test", "kolar.m@a.test", "front.desk@a.test", "b0ris.novak@a.test"} {
		got := postRegister(t, w, name, true, p.ios(w.clk, "anna-apple"))
		if got.code() != dearpost.ErrCodeNameTaken {
			t.Fatalf("%s: %d %s", name, got.status, got.code())
		}
		if i == 0 {
			first = got
		} else if !got.equal(first) {
			t.Errorf("%s: %d %v %x, an issued name: %d %v %x", name, got.status, got.header, got.body, first.status, first.header, first.body)
		}
	}
	// The same account still gets a free name.
	if got := postRegister(t, w, "elena.kolar@a.test", true, p.ios(w.clk, "anna-apple")); got.status != http.StatusCreated {
		t.Fatalf("a free name: %d %s", got.status, got.code())
	}
}

// TestNameRefusalLimit: an account that was refused maxNameRefusals names
// within a day is refused every name until the day is over, so it cannot
// sweep a list of names; other accounts are not.
func TestNameRefusalLimit(t *testing.T) {
	w, p := namesWorld(t, 0)
	app := p.ios(w.clk, "sweep-apple")
	for i := range maxNameRefusals {
		name := "marta.kolar@a.test"
		if i%2 == 1 {
			name = "boris.novak@a.test"
		}
		if got := postRegister(t, w, name, true, app); got.code() != dearpost.ErrCodeNameTaken {
			t.Fatalf("refusal %d: %d %s", i+1, got.status, got.code())
		}
		w.clk.Advance(time.Minute)
	}
	// Taken, listed and free names alike.
	for _, name := range []string{"boris.novak@a.test", "marta.kolar@a.test", "elena.kolar@a.test"} {
		got := postRegister(t, w, name, true, app)
		if got.status != http.StatusTooManyRequests || got.code() != dearpost.ErrCodeRateLimited {
			t.Fatalf("%s after the limit: %d %s", name, got.status, got.code())
		}
		if ra := got.header.Get("Retry-After"); ra == "" {
			t.Fatalf("%s: no Retry-After", name)
		}
	}
	// Another account is not limited.
	if got := postRegister(t, w, "elena.kolar@a.test", true, p.ios(w.clk, "elena-apple")); got.status != http.StatusCreated {
		t.Fatalf("another account: %d %s", got.status, got.code())
	}
	// A day after the first refusal the account may ask again.
	w.clk.Advance(nameRefusalWindow - maxNameRefusals*time.Minute)
	if got := postRegister(t, w, "anna.kolar@a.test", true, app); got.status != http.StatusCreated {
		t.Fatalf("a day later: %d %s", got.status, got.code())
	}
}

// lockedBuffer is a log destination safe for concurrent writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestOperatorNameGrant: the operator's grant of a name is a one-time
// code (postoffice grant-name). Only a request that carries it passes the
// reserved file, for exactly that address, once, until it expires; a
// squatter who asks for the name while the grant is open is refused as
// before. The public rules still apply, and neither the log nor the
// database holds the name or the code.
func TestOperatorNameGrant(t *testing.T) {
	ctx := context.Background()
	w, p := namesWorld(t, 1)
	o := w.offices["a.test"]
	var logs lockedBuffer
	o.log = slog.New(slog.NewTextHandler(&logs, nil))
	grant := func(addr string, d time.Duration) []byte {
		t.Helper()
		code, err := GrantName(ctx, o.cfg.DataDir, addr, false, w.clk.Now().Add(d))
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	open := func(addr string, code []byte) bool {
		t.Helper()
		g, err := o.store.OpenNameGrant(ctx, o.secrets.nameGrant(addr, code).Name, w.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		return g.Code != nil
	}
	code := grant("marta.kolar@a.test", time.Hour)
	w.clk.Advance(5 * time.Minute)
	// While the grant is open, anyone without its code is refused the
	// name, and the grant stays.
	other := grant("hana.kolar@a.test", time.Hour)
	for i, try := range []struct {
		name  string
		grant []byte
	}{
		{"marta.kolar@a.test", nil},
		{"marta.kolar@a.test", []byte("0123456789abcdef")},
		{"marta.kolar@a.test", other},     // the code of another name
		{"m.kolar@a.test", code},          // another form of the name
		{"marta.kolar@a.test", code[:15]}, // part of the code
	} {
		if got := postRegisterGrant(t, w, try.name, true, p.ios(w.clk, fmt.Sprintf("squatter-%d", i)), try.grant); got.code() != dearpost.ErrCodeNameTaken {
			t.Fatalf("squatter %d (%s): %d %s", i, try.name, got.status, got.code())
		}
	}
	if !open("marta.kolar@a.test", code) {
		t.Fatal("a squatter used the grant up")
	}
	// A device over its limit is refused before the name: the grant stays.
	app := p.ios(w.clk, "marta-apple")
	if got := postRegister(t, w, "elena.kolar@a.test", true, app); got.status != http.StatusCreated {
		t.Fatalf("first address of the device: %d %s", got.status, got.code())
	}
	if got := postRegisterGrant(t, w, "marta.kolar@a.test", true, app, code); got.code() != dearpost.ErrCodeDeviceLimit || !open("marta.kolar@a.test", code) {
		t.Fatalf("refused by the device limit: %d %s, open %v", got.status, got.code(), open("marta.kolar@a.test", code))
	}
	// The holder of the code gets the name, through the app's client, and
	// the registration uses the grant up.
	marta := w.newClient("marta.kolar@a.test")
	if _, err := marta.RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Attester: p.ios(w.clk, "marta-2-apple"), Grant: code}); err != nil {
		t.Fatalf("the holder of the code: %v", err)
	}
	if open("marta.kolar@a.test", code) {
		t.Fatal("the grant was not used up")
	}
	// It expires.
	mcode := grant("m.kolar@a.test", time.Hour)
	w.clk.Advance(time.Hour)
	if got := postRegisterGrant(t, w, "m.kolar@a.test", true, p.ios(w.clk, "m-apple"), mcode); got.code() != dearpost.ErrCodeNameTaken {
		t.Fatalf("expired grant: %d %s", got.status, got.code())
	}
	// A new grant of a name voids the code before it.
	old := grant("kolar.m@a.test", time.Hour)
	cur := grant("kolar.m@a.test", time.Hour)
	if got := postRegisterGrant(t, w, "kolar.m@a.test", true, p.ios(w.clk, "km-apple"), old); got.code() != dearpost.ErrCodeNameTaken {
		t.Fatalf("a replaced code: %d %s", got.status, got.code())
	}
	if got := postRegisterGrant(t, w, "kolar.m@a.test", true, p.ios(w.clk, "km-2-apple"), cur); got.status != http.StatusCreated {
		t.Fatalf("the new code: %d %s", got.status, got.code())
	}
	// The public rules still apply.
	pm := grant("postmaster@a.test", time.Hour)
	if got := postRegisterGrant(t, w, "postmaster@a.test", true, p.ios(w.clk, "pm-apple"), pm); got.code() != dearpost.ErrCodeNameReserved {
		t.Fatalf("public rule: %d %s", got.status, got.code())
	}
	// Neither the log nor the database holds a name or a code.
	l := logs.String()
	if !strings.Contains(l, "an operator's grant of a name was used") {
		t.Fatalf("log: %s", l)
	}
	db, err := os.ReadFile(filepath.Join(o.cfg.DataDir, "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	wal, _ := os.ReadFile(filepath.Join(o.cfg.DataDir, "postoffice.db-wal"))
	for _, c := range [][]byte{code, other, mcode, old, cur, pm} {
		for _, form := range []string{string(c), dearpost.B64(c), hex.EncodeToString(c)} {
			if strings.Contains(l, form) || bytes.Contains(db, []byte(form)) || bytes.Contains(wal, []byte(form)) {
				t.Fatal("a code is stored or logged")
			}
		}
	}
	if strings.Contains(l, "kolar") || bytes.Contains(db, []byte("hana.kolar")) || bytes.Contains(wal, []byte("hana.kolar")) {
		t.Fatal("a granted name is stored or logged")
	}
}
