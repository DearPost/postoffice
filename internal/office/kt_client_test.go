package office

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/kt"
)

// TestKTClientState checks that a client keeps what it verified across
// restarts when it is given a state file.
func TestKTClientState(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"}, ktSpec{name: "b.test", domain: "b.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	path := filepath.Join(t.TempDir(), "kt-state")
	if err := bob.LoadKT(path); err != nil {
		t.Fatal(err)
	}
	w.epoch()
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	addDevice(t, alice, w.clk.Now())
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", err, fi)
	}

	// Bob's app restarts: the new client knows the domain, the version and
	// the promise it holds.
	again := client.New(w.offices["b.test"].base, bob.Device)
	again.Now = w.clk.Now
	again.KT = kt.NewVerifier()
	again.KT.Now = w.clk.Now
	if err := again.LoadKT(path); err != nil {
		t.Fatal(err)
	}
	a, ok := again.KT.Anchor("alice@a.test")
	if !ok || a.Version != 2 || a.Promise == nil || !again.KT.KnowsDomain("a.test") {
		t.Fatalf("restored anchor %+v", a)
	}
	// So the promise is still checked when it is due, and the client
	// carries on from the version it knew.
	w.epoch()
	if _, err := again.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if a, _ := again.KT.Anchor("alice@a.test"); a.Version != 2 || a.Promise != nil {
		t.Fatalf("anchor after the promise was kept %+v", a)
	}

	// A damaged file is an error, not a fresh start.
	if err := os.WriteFile(path, []byte("not cbor"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken := client.New(w.offices["b.test"].base, bob.Device)
	if err := broken.LoadKT(path); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("damaged state accepted: %v", err)
	}
}
