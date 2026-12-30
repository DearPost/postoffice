package office

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
)

// A database restored from a backup made before the office ran key
// transparency is not bound to vrf.key, but the log under the key
// published: with the mark of the last head lost too, the office must not
// start generation 0 again (section 16.12).
func TestKTPreKTBackupRefused(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "a.test", domain: "a.test"},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	for i := 0; i < 3; i++ {
		w.epoch()
	}
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	dir := w.dirs["a.test"]
	if err := os.Remove(filepath.Join(dir, ktMarkFile)); err != nil {
		t.Fatal(err)
	}
	// The backup has none of the log, and no binding to a VRF key: the
	// migrations of key transparency run when it is restored.
	bpath := filepath.Join(t.TempDir(), "old.db")
	st, err := store.Open(bpath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	w.clk.Advance(time.Minute)
	if err := w.restart("a.test", bpath, nil); err == nil || !strings.Contains(err.Error(), "-kt-new-generation") {
		t.Fatalf("restart on a backup from before key transparency: %v", err)
	}
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	w.userAt("a.test", "carol@a.test", nil)
	for i := 0; i < 3; i++ {
		w.epoch()
	}
	if _, err := bob.Lookup(ctx, "carol@a.test"); err != nil {
		t.Fatalf("lookup in the new generation: %v", err)
	}
}

// dbAt opens a database file outside the world.
func (w *ktWorld) dbAt(path string) *sql.DB {
	w.t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		w.t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	return db
}

// A new VRF key starts a new generation of the same log: the office
// refuses to start with a vrf.key that does not belong to its log unless
// told to, and clients and witnesses follow the new generation (sections
// 16.2 and 16.12).
func TestKTNewVRFKeyGeneration(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	for i := 0; i < 2; i++ {
		w.epoch()
	}
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	old := w.meta("a.test").VRFKey
	if err := os.Remove(filepath.Join(w.dirs["a.test"], "vrf.key")); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(time.Minute)
	if err := w.restart("a.test", "", nil); err == nil || !strings.Contains(err.Error(), "-kt-new-generation=1") {
		t.Fatalf("restart with a new vrf.key: %v", err)
	}
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	m := w.meta("a.test")
	if m.Generation != 1 || m.Log != "a.test" || bytes.Equal(m.VRFKey, old) {
		t.Fatalf("meta %+v", m)
	}
	for i := 0; i < 2; i++ {
		w.epoch()
	}
	// Bob first looked Alice up minutes before the generation started:
	// her owner's devices can no longer check what the old one showed
	// him, so he confirms her address once, as after a key change.
	if _, err := bob.Lookup(ctx, "alice@a.test"); !errors.Is(err, client.ErrRelinked) {
		t.Fatalf("lookup in the generation with the new key: %v", err)
	}
	if err := bob.ConfirmAddress("alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("lookup after confirming: %v", err)
	}
	w.offices["w.test"].kt.witness.wait()
	rep, err := w.offices["w.test"].kt.witness.report(ctx, "a.test")
	if err != nil || len(rep.Evidence) != 0 || rep.Head == nil || rep.Head.Head.Gen != 1 || !bytes.Equal(rep.Head.Head.VRFKey, m.VRFKey) {
		t.Fatalf("witness after the new key: %v %+v", err, rep)
	}
}
