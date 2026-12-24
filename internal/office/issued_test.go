package office

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// A name given out after the last backup is not given out again by the
// office that backup brings back, to nobody: not the name, not one that
// looks like it, and not a name somebody changed to.
func TestRestoredOfficeKeepsNamesGivenOutSince(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test")
	a := w.offices["a.test"]
	early := w.user("early.bird@a.test")
	out := filepath.Join(t.TempDir(), "a.db")
	if err := Backup(ctx, a.conf.DataDir, out); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(a.conf.DataDir, issuedFile)

	// The machine stopped in the middle of a name once.
	names, err := os.ReadFile(list)
	if err != nil || len(names) != issuedSize {
		t.Fatalf("the list after one name: %d bytes, %v", len(names), err)
	}
	if err := os.WriteFile(list, append(names, "part of a name"...), 0o600); err != nil {
		t.Fatal(err)
	}
	w.user("anna.novak@a.test")
	mustMove(t, early, "boris.lang@a.test", client.ChangeOptions{})
	mustMove(t, early, "early.bird@a.test", client.ChangeOptions{}) // taken back: no new name
	names, err = os.ReadFile(list)
	if err != nil || len(names) != 3*issuedSize {
		t.Fatalf("the list after three names: %d bytes, %v", len(names), err)
	}
	if !bytes.Equal(names[issuedSize:issuedSize+32], dearpost.AddressHash("anna.novak@a.test")) {
		t.Fatal("the name after the cut one is not whole")
	}

	gen := a.kt.gen
	w.restart("a.test", func(c *Config) {
		for _, f := range []string{databaseFile, databaseFile + "-wal", databaseFile + "-shm"} {
			os.Remove(filepath.Join(c.DataDir, f))
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c.DataDir, databaseFile), data, 0o600); err != nil {
			t.Fatal(err)
		}
		c.KTNewGeneration = gen + 1
	})
	a = w.offices["a.test"]
	w.clk.Advance(2 * time.Minute)
	if n, err := a.RestoreIssuedNames(ctx); err != nil || n != 2 {
		t.Fatalf("%d names were missing, %v", n, err)
	}
	try := func(address string) error {
		_, err := w.newClient(address).RegisterWith(ctx, client.RegisterOptions{Prekeys: 1})
		return err
	}
	for _, address := range []string{"early.bird@a.test", "anna.novak@a.test", "annanovak@a.test", "boris.lang@a.test"} {
		if code := errCode(try(address)); code != dearpost.ErrCodeNameTaken {
			t.Errorf("%s after the restore: %q", address, code)
		}
	}
	if err := try("clara.vogel@a.test"); err != nil {
		t.Errorf("a new name after the restore: %v", err)
	}
}
