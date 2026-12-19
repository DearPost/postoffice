package office

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// TestClosedOfficeGrant: a closed post office lets in one person with the
// operator's grant of exactly their address (postoffice grant-name), with
// neither a sign-in nor an attestation: the operator vouches for them. The
// grant is used once, for that address alone, until it expires; without
// it, or with a wrong one, every request gets the same refusal, as at a
// closed office. The public name rules still apply, a name kept in the
// reserved file can be granted, and an issued name cannot.
func TestClosedOfficeGrant(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "reserved")
	if err := os.WriteFile(file, []byte("person: marta | kolar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := newWorldWith(t, 64<<20, func(w *world, c *Config) {
		c.Registration = RegistrationClosed
		c.ReservedFile = file
	}, "a.test", "b.test")
	o := w.offices["a.test"]
	grant := func(addr string, d time.Duration) []byte {
		t.Helper()
		code, err := GrantName(ctx, o.cfg.DataDir, addr, w.clk.Now().Add(d))
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	closed := func(what string, got registerAnswer) {
		t.Helper()
		if got.status != http.StatusForbidden || got.code() != dearpost.ErrCodeForbidden {
			t.Fatalf("%s: %d %s", what, got.status, got.code())
		}
	}
	code := grant("anna@a.test", time.Hour)
	other := grant("elena@a.test", time.Hour)
	closed("no grant", postRegisterGrant(t, w, "anna@a.test", false, nil, nil))
	closed("a made-up code", postRegisterGrant(t, w, "anna@a.test", false, nil, []byte("0123456789abcdef")))
	closed("the code of another address", postRegisterGrant(t, w, "anna@a.test", false, nil, other))
	closed("another address", postRegisterGrant(t, w, "anna2@a.test", false, nil, code))
	closed("part of the code", postRegisterGrant(t, w, "anna@a.test", false, nil, code[:15]))
	// A hosted domain's addresses are its owner's to give out; a closed
	// office takes no grant for them.
	closed("a domain served elsewhere", postRegisterGrant(t, w, "anna@b.test", false, nil, code))

	// The holder of the code registers with the app's client: no
	// challenge, no attestation, the device active from the office's time.
	anna := w.newClient("anna@a.test")
	rec, err := anna.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Grant: code})
	if err != nil {
		t.Fatalf("the holder of the code: %v", err)
	}
	if rec.Address != "anna@a.test" || len(rec.ActiveDevices(w.clk.Now())) != 1 {
		t.Fatalf("record: %+v", rec)
	}
	// The address works: a letter from a second granted person reaches it.
	elena := w.newClient("elena@a.test")
	if _, err := elena.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Grant: other}); err != nil {
		t.Fatalf("second person: %v", err)
	}
	if _, err := elena.Send(ctx, "anna@a.test", "Hello", client.SendOptions{}); err != nil {
		t.Fatalf("letter: %v", err)
	}
	if items, err := anna.Inbox(ctx); err != nil || len(items) != 1 {
		t.Fatalf("inbox: %d %v", len(items), err)
	}
	// The grant is used up: a second registration with it is refused, and
	// the same request sent again gets its address back.
	closed("a used grant", postRegisterGrant(t, w, "anna@a.test", false, nil, code))
	if again, err := anna.RegisterWith(ctx, client.RegisterOptions{Prekeys: 2, Grant: code}); err != nil || !again.IdentityKey.Equal(rec.IdentityKey) {
		t.Fatalf("the app registering again: %v", err)
	}

	// A grant expires.
	late := grant("hana@a.test", 10*time.Minute)
	w.clk.Advance(10 * time.Minute)
	if _, err := w.newClient("hana@a.test").RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Grant: late}); errCode(err) != dearpost.ErrCodeForbidden {
		t.Fatalf("an expired grant: %v", err)
	}
	// A name kept for a person in the reserved file is granted to them.
	kept := grant("marta.kolar@a.test", time.Hour)
	if _, err := w.newClient("marta.kolar@a.test").RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Grant: kept}); err != nil {
		t.Fatalf("a kept name: %v", err)
	}
	// The public rules still apply.
	pm := grant("postmaster@a.test", time.Hour)
	if got := postRegisterGrant(t, w, "postmaster@a.test", false, nil, pm); got.code() != dearpost.ErrCodeNameReserved {
		t.Fatalf("a public rule: %d %s", got.status, got.code())
	}
	// An issued name is never granted.
	if _, err := GrantName(ctx, o.cfg.DataDir, "anna@a.test", w.clk.Now().Add(time.Hour)); err == nil {
		t.Fatal("an issued name was granted")
	}
	// A look-alike of an issued name is taken, grant or not.
	maria := grant("maria@a.test", time.Hour)
	if _, err := w.newClient("maria@a.test").RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Grant: maria}); err != nil {
		t.Fatal(err)
	}
	look := grant("rnaria@a.test", time.Hour)
	if got := postRegisterGrant(t, w, "rnaria@a.test", false, nil, look); got.code() != dearpost.ErrCodeNameTaken {
		t.Fatalf("a look-alike of an issued name: %d %s", got.status, got.code())
	}
}

// TestAttestedOfficeGrantKeepsChecks: at an attested post office a grant
// lets a kept name through, and every other check stays: a request with
// the grant but without a sign-in and an attestation is refused, and the
// grant stays open for the person.
func TestAttestedOfficeGrantKeepsChecks(t *testing.T) {
	ctx := context.Background()
	w, p := namesWorld(t, 0)
	o := w.offices["a.test"]
	code, err := GrantName(ctx, o.cfg.DataDir, "marta.kolar@a.test", w.clk.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := postRegisterGrant(t, w, "marta.kolar@a.test", true, nil, code); got.status == http.StatusCreated {
		t.Fatal("a grant stood in for the attestation at an attested office")
	}
	if got := postRegisterGrant(t, w, "marta.kolar@a.test", false, nil, code); got.status == http.StatusCreated {
		t.Fatal("a grant stood in for the challenge at an attested office")
	}
	marta := w.newClient("marta.kolar@a.test")
	if _, err := marta.RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Attester: p.ios(w.clk, "marta-apple"), Grant: code}); err != nil {
		t.Fatalf("with the grant and the app: %v", err)
	}
	// A grant of a free name is used up too, so it never serves twice.
	free, err := GrantName(ctx, o.cfg.DataDir, "elena.novak@a.test", w.clk.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.newClient("elena.novak@a.test").RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Attester: p.ios(w.clk, "elena-apple"), Grant: free}); err != nil {
		t.Fatal(err)
	}
	if stored, err := o.store.NameGrantCode(ctx, o.secrets.nameGrant("elena.novak@a.test", free).Name, w.clk.Now()); err != nil || stored != nil {
		t.Fatalf("the grant of a free name stayed open: %v", err)
	}
}
