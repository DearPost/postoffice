package office

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// changeKey restarts an office with a new domain key. With lost, its old key
// is gone and signs nothing.
func (w *world) changeKey(domain string, lost bool) {
	w.t.Helper()
	w.restart(domain, func(c *Config) { changeKeyIn(w.t, c.DataDir, lost) })
}

func changeKeyIn(t *testing.T, dir string, lost bool) {
	t.Helper()
	if lost {
		if err := os.Remove(filepath.Join(dir, domainKeyFile)); err != nil {
			t.Fatal(err)
		}
		// A new key in place of a lost one is the operator's decision.
		if _, err := New(Config{Domains: []string{"a.test"}, APIBase: "http://a.test", DataDir: dir, Registration: RegistrationOpen}); err == nil || !strings.Contains(err.Error(), "new-domain-key") {
			t.Fatalf("an office without its domain key starts: %v", err)
		}
	}
	previous, next, err := NewDomainKey(dir, lost)
	if err != nil || (previous == nil) != lost || next == nil {
		t.Fatalf("%v %v %v", previous, next, err)
	}
}

// withKT gives a client a verifier of key transparency on the world's
// clock.
func (w *world) withKT(c *client.Client) *client.Client {
	c.KT = kt.NewVerifier()
	c.KT.Now = w.clk.Now
	return c
}

// wantLetter checks that the client's inbox holds one letter with body, and
// acknowledges it.
func wantLetter(t *testing.T, c *client.Client, body string) {
	t.Helper()
	if l := openAll(t, c); len(l) != 1 || l[0].Letter.Body != body {
		t.Fatalf("want a letter %q, got %d", body, len(l))
	}
}

// retriable reports whether a client keeps a letter to send it again.
func retriable(err error) bool {
	var e *client.APIError
	return errors.Is(err, client.ErrKTDown) ||
		errors.As(err, &e) && e.Code == dearpost.ErrCodeOfficeDown && e.Status >= 500
}

// A post office that replaces its domain key with a signed change goes on
// at once, in both directions, and its log too (PROTOCOL.md, sections 5.1
// and 16.12).
func TestDomainKeyChangeSigned(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	alice, boris := w.withKT(w.user("alice@a.test")), w.withKT(w.user("boris@b.test"))
	exchange := func(say string) {
		t.Helper()
		if _, err := boris.Send(ctx, "alice@a.test", say, client.SendOptions{}); err != nil {
			t.Fatalf("%s from the changed office: %v", say, err)
		}
		wantLetter(t, alice, say)
		if _, err := alice.Send(ctx, "boris@b.test", say, client.SendOptions{}); err != nil {
			t.Fatalf("%s to the changed office: %v", say, err)
		}
		wantLetter(t, boris, say)
	}
	exchange("before")
	if _, err := boris.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	b := w.offices["b.test"]
	before, gen := b.DomainKey(), b.kt.gen
	// Old email sealed before the change still opens after it.
	d := dialMail(t, w.startReceiver("b.test", smtpd.LMTP, nil))
	d.cmd("LHLO front.b.test", 250)
	if r := d.send("friend@example.org", []string{"boris@b.test"}, friendMessage, true); !strings.HasPrefix(r[0], "250") {
		t.Fatal(r)
	}
	w.changeKey("b.test", false)
	if b = w.offices["b.test"]; b.DomainKey().Equal(before) || b.kt.gen != gen {
		t.Fatalf("key changed: %v, generation %d, was %d", !b.DomainKey().Equal(before), b.kt.gen, gen)
	}
	if mails := openOldEmail(t, boris); len(mails) != 1 {
		t.Fatalf("%d old emails", len(mails))
	}
	// Other offices fetch a descriptor at most once a minute.
	w.clk.Advance(2 * time.Minute)
	exchange("after")
	if known, waits, err := w.offices["a.test"].store.DomainKey(ctx, "b.test"); err != nil || waits || !bytes.Equal(known, b.DomainKey().Fingerprint()) {
		t.Fatalf("a.test remembers another key: %v %v", waits, err)
	}
	// The log goes on: the owner's check and the sender's memory hold.
	w.clk.Advance(2 * time.Hour)
	if evs, err := boris.Monitor(ctx, kt.Owner{}); err != nil || len(evs) != 0 {
		t.Fatalf("%v %+v", err, evs)
	}
	exchange("later")
}

// A post office that lost its domain key waits 72 hours at the others, who
// answer so that its letters and theirs wait too. Nothing is lost, and
// nobody has to do anything.
func TestDomainKeyChangeUnsigned(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	alice, boris := w.withKT(w.user("alice@a.test")), w.withKT(w.user("boris@b.test"))
	if _, err := boris.Send(ctx, "alice@a.test", "before", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	wantLetter(t, alice, "before")
	if _, err := alice.Send(ctx, "boris@b.test", "before", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	wantLetter(t, boris, "before")
	// Sealed for boris, and not sent yet when the key changes.
	waiting := sealFor(t, alice, "boris@b.test", "sealed before")
	gen := w.offices["b.test"].kt.gen
	w.changeKey("b.test", true)
	if got := w.offices["b.test"].kt.gen; got != gen+1 {
		t.Fatalf("generation %d after %d: the log must start anew", got, gen)
	}
	w.clk.Advance(2 * time.Minute)
	a := w.offices["a.test"]
	looks := newKeyLooks()
	start := w.clk.Now()
	for w.clk.Now().Sub(start) < 71*time.Hour {
		if _, err := boris.Send(ctx, "alice@a.test", "waits", client.SendOptions{}); !retriable(err) {
			t.Fatalf("from the changed office after %v: %v", w.clk.Now().Sub(start), err)
		}
		if err := alice.Post(ctx, waiting); !retriable(err) {
			t.Fatalf("to the changed office after %v: %v", w.clk.Now().Sub(start), err)
		}
		if _, err := alice.Send(ctx, "boris@b.test", "waits", client.SendOptions{}); !retriable(err) {
			t.Fatalf("a new letter to the changed office after %v: %v", w.clk.Now().Sub(start), err)
		}
		w.clk.Advance(8 * time.Hour)
		a.lookAtWaitingKeys(ctx, looks)
	}
	if items := openAll(t, alice); len(items) != 0 {
		t.Fatalf("%d letters came before the key counts", len(items))
	}
	w.clk.Advance(2 * time.Hour)
	a.lookAtWaitingKeys(ctx, looks)
	if _, err := boris.Send(ctx, "alice@a.test", "after", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	wantLetter(t, alice, "after")
	if err := alice.Post(ctx, waiting); err != nil {
		t.Fatal(err)
	}
	wantLetter(t, boris, "sealed before")
	// Alice first wrote to boris less than 7 days before the log started
	// anew: her app asks her once to confirm the address.
	if _, err := alice.Send(ctx, "boris@b.test", "asks", client.SendOptions{}); !errors.Is(err, client.ErrRelinked) {
		t.Fatalf("the first letter after the change: %v", err)
	}
	if err := alice.ConfirmAddress("boris@b.test"); err != nil {
		t.Fatal(err)
	}
	// Her tries of the 72 hours claimed prekeys and no letter came of them,
	// so her next claim waits (section 13.5); her app sends when it is over.
	w.clk.Advance(maxClaimDelay)
	if _, err := alice.Send(ctx, "boris@b.test", "after", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	wantLetter(t, boris, "after")
}

// While a letter waits in a person's drafts, their app only looks at the
// other post office, for its own 72 hours. The post office's run at the same
// time, so that the letter goes when the app says it can, not 3 days later.
func TestDomainKeyWaitStartsAtALookup(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	alice, boris := w.withKT(w.user("alice@a.test")), w.withKT(w.user("boris@b.test"))
	if _, err := boris.Send(ctx, "alice@a.test", "before", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	wantLetter(t, alice, "before")
	waiting := sealFor(t, alice, "boris@b.test", "sealed before")
	w.changeKey("b.test", true)
	w.clk.Advance(time.Hour + time.Minute) // a.test fetches the descriptor again
	a, looks := w.offices["a.test"], newKeyLooks()
	if _, err := alice.Lookup(ctx, "boris@b.test"); !retriable(err) {
		t.Fatalf("a lookup while the new key waits: %v", err)
	}
	if ws, err := a.store.KeyWaits(ctx); err != nil || len(ws) != 1 {
		t.Fatalf("the lookup starts no wait: %+v %v", ws, err)
	}
	for range 9 {
		w.clk.Advance(8*time.Hour + time.Minute)
		a.lookAtWaitingKeys(ctx, looks)
	}
	if err := alice.Post(ctx, waiting); err != nil {
		t.Fatalf("after 72 hours: %v", err)
	}
	wantLetter(t, boris, "sealed before")
}

// A key that a domain shows for a while and then not any more never counts:
// whoever holds a domain for three days less an hour gains nothing.
func TestDomainKeyShownForAWhile(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	boris := w.user("boris@b.test")
	w.user("alice@a.test")
	send := func() error {
		_, err := boris.Send(ctx, "alice@a.test", "hello", client.SendOptions{})
		return err
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	dir := w.offices["b.test"].conf.DataDir
	own, err := os.ReadFile(filepath.Join(dir, domainKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	a, looks := w.offices["a.test"], newKeyLooks()
	w.changeKey("b.test", true)
	for range 8 {
		w.clk.Advance(8*time.Hour + time.Minute)
		if err := send(); !retriable(err) {
			t.Fatal(err)
		}
		a.lookAtWaitingKeys(ctx, looks)
	}
	if ws, err := a.store.KeyWaits(ctx); err != nil || len(ws) != 1 || ws[0].Seen-ws[0].Since < 50*3600 {
		t.Fatalf("%+v %v", ws, err)
	}
	// The domain shows its own key again.
	w.restart("b.test", func(c *Config) {
		if err := os.WriteFile(filepath.Join(dir, domainKeyFile), own, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	w.clk.Advance(2 * time.Minute)
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if ws, err := a.store.KeyWaits(ctx); err != nil || len(ws) != 0 {
		t.Fatalf("the wait goes on: %+v %v", ws, err)
	}
}

// The operator accepts a new key at once, while the office runs.
func TestAcceptDomainKey(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test")
	boris := w.user("boris@b.test")
	alice := w.user("alice@a.test")
	dir := w.offices["a.test"].conf.DataDir
	if _, err := OtherDomainKey(ctx, dir, "b.test", nil); err == nil {
		t.Fatal("a key is known before the first request")
	}
	if _, err := boris.Send(ctx, "alice@a.test", "before", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	wantLetter(t, alice, "before")
	old := w.offices["b.test"].DomainKey()
	w.changeKey("b.test", true)
	w.clk.Advance(2 * time.Minute)
	if _, err := boris.Send(ctx, "alice@a.test", "waits", client.SendOptions{}); !retriable(err) {
		t.Fatal(err)
	}
	next := w.offices["b.test"].DomainKey().Fingerprint()
	k, err := OtherDomainKey(ctx, dir, "b.test", nil)
	if err != nil || !bytes.Equal(k.Known, old.Fingerprint()) || !bytes.Equal(k.Waiting, next) || k.Until.Sub(k.Since) != 72*time.Hour {
		t.Fatalf("%+v %v", k, err)
	}
	if k, err = OtherDomainKey(ctx, dir, "b.test", next); err != nil || !bytes.Equal(k.Known, next) || k.Waiting != nil {
		t.Fatalf("%+v %v", k, err)
	}
	if _, err := boris.Send(ctx, "alice@a.test", "after", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	wantLetter(t, alice, "after")
}

// A witness goes on with a log whose domain key changed with a signature of
// the old one, and starts anew with one whose key was lost, once the key
// counts.
func TestWitnessOfAChangedDomainKey(t *testing.T) {
	for _, lost := range []bool{false, true} {
		w := newKTWorld(t,
			ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, skipStartCheck: true},
			ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, skipStartCheck: true},
		)
		w.userAt("a.test", "alice@a.test", nil)
		w.epoch()
		w.epoch()
		cosigned := func() bool {
			t.Helper()
			_, h, err := w.offices["a.test"].kt.latestHead(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			return len(h.Cosigs) == 1
		}
		if !cosigned() {
			t.Fatal("no cosignature before the change")
		}
		before := w.meta("a.test")
		if err := w.restart("a.test", "", func(c *Config) { changeKeyIn(t, c.DataDir, lost) }); err != nil {
			t.Fatal(err)
		}
		w.epoch()
		after := w.meta("a.test")
		if !lost {
			if !cosigned() || after.Generation != before.Generation || after.Published != before.Published+1 {
				t.Fatalf("after a signed change: cosigned %v, %+v", cosigned(), after)
			}
			// The updates it serves are signed again too: a witness that
			// was away audits them under the new key.
			st, err := w.offices["w.test"].kt.witness.state(context.Background(), "a.test")
			if err != nil || st.head.Head.Epoch != after.Published {
				t.Fatalf("%v %+v", err, st.head.Head)
			}
			continue
		}
		if cosigned() || after.Generation != before.Generation+1 {
			t.Fatalf("after a lost key: cosigned %v, %+v", cosigned(), after)
		}
		for range 80 {
			w.epoch("w.test", "a.test")
		}
		if !cosigned() {
			t.Fatal("no cosignature once the key counts")
		}
		st, err := w.offices["w.test"].kt.witness.state(context.Background(), "a.test")
		if err != nil || st.head.Head.Gen != after.Generation || st.stalled != nil {
			t.Fatalf("%v %+v", err, st)
		}
	}
}

// The owner of a hosted domain need not change their TXT record when the
// post office changes its key with a signature of the old one; after a lost
// key they publish a new one (section 5.3).
func TestHostedDomainAfterAKeyChange(t *testing.T) {
	ctx := context.Background()
	w, p := newAttestedWorld(t, 0, "a.test")
	owner, err := w.register("holder@a.test", p.ios(w.clk, "owner-apple"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := owner.AddDomain(ctx, testHostedName)
	if err != nil {
		t.Fatal(err)
	}
	p.dns.set(st)
	verify := func() dearpost.DomainStatus {
		t.Helper()
		st, err := owner.VerifyDomain(ctx, testHostedName)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := verify(); st.State != dearpost.DomainActive || st.Problem != "" {
		t.Fatalf("%+v", st)
	}
	w.changeKey("a.test", false)
	if now := verify(); now.Problem != "" || now.TXTValue == st.TXTValue {
		t.Fatalf("after a signed change: %+v", now)
	}
	w.changeKey("a.test", true)
	now := verify()
	if now.Problem == "" {
		t.Fatal("the record still names a key that is gone")
	}
	p.dns.set(now)
	if now = verify(); now.Problem != "" {
		t.Fatalf("with the new record: %+v", now)
	}
}
