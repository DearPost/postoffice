package store

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Every table is in the list of what goes into a backup, and so in
// section 14 of PROTOCOL.md, which the list refers to.
func TestEveryTableIsInBackupList(t *testing.T) {
	s, _, _ := openTest(t)
	if _, err := s.OpenDirectory(ctx); err != nil { // makes its table
		t.Fatal(err)
	}
	rows, err := s.db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if _, ok := backupTables[name]; !ok {
			t.Errorf("table %s is not in backupTables: document it in PROTOCOL.md, section 14, and decide whether a backup holds it", name)
		}
		n++
	}
	if n != len(backupTables) {
		t.Errorf("%d tables, %d in backupTables", n, len(backupTables))
	}
}

// A backup of a running post office holds what it needs to go on and
// nothing of the letters that wait or of who wrote to whom.
func TestBackup(t *testing.T) {
	s, clk, dir := openTest(t)
	now := clk.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.CreateAddress(ctx, "alice@a.test", []byte("h"), []byte("record of alice"), dev2, now))
	must(s.CreateAddress(ctx, "bob@a.test", []byte("g"), []byte("record of bob"), dev1, now))
	letter := envelope("carol@c.test", 5000, now.Add(time.Hour))
	put(t, s, letter, Quota{})
	gone := envelope("dora@d.test", 1000, now.Add(time.Minute))
	put(t, s, gone, Quota{})
	clk.Advance(2 * time.Minute)
	if _, _, err := s.ExpireBatch(ctx, clk.Now(), 10); err != nil {
		t.Fatal(err)
	}
	if due, err := s.DueReturns(ctx, clk.Now(), 10); err != nil || len(due) != 1 {
		t.Fatalf("%d returns, %v", len(due), err)
	}
	alert := Item{Kind: KindRebind, ID: randBytes(16), Address: "alice@a.test", Expires: now.Add(time.Hour).Unix(), Data: []byte("someone takes your address")}
	must(s.PutInline(ctx, alert, [][]byte{dev2}, InlineQuota{}))
	if ok, err := s.PinDomainKey(ctx, "c.test", []byte("key of c.test"), now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	must(s.flushPins(ctx))

	out := filepath.Join(t.TempDir(), "with spaces & 100% odd?.db")
	live := filepath.Join(dir, "postoffice.db")
	must(Backup(ctx, live, out))
	if err := Backup(ctx, live, out); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("written over another backup: %v", err)
	}
	if st, err := os.Stat(out); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode(), err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(out)); len(entries) != 1 {
		t.Fatalf("%d files beside the backup", len(entries)-1)
	}
	data, err := os.ReadFile(out)
	must(err)
	for _, secret := range [][]byte{letter.ID, gone.ID, []byte("carol@c.test"), []byte("dora@d.test")} {
		if bytes.Contains(data, secret) {
			t.Errorf("the backup holds %q", secret)
		}
	}
	for _, kept := range []string{"record of alice", "record of bob", "someone takes your address", "key of c.test"} {
		if !bytes.Contains(data, []byte(kept)) {
			t.Errorf("the backup lacks %q", kept)
		}
	}

	// The post office opens it like its own.
	dir2 := t.TempDir()
	must(os.Rename(out, filepath.Join(dir2, "postoffice.db")))
	r := openAt(t, dir2, testArea, clk)
	defer r.Close()
	checkInvariants(t, r)
	if got := pending(t, r, dev2); len(got) != 1 || got[0].Kind != KindRebind {
		t.Fatalf("alice's device: %+v", got)
	}
	if got := pending(t, r, dev1); len(got) != 0 {
		t.Fatalf("bob's device: %+v", got)
	}
	for _, table := range []string{"addresses", "kt_inbox", "schema_migrations", "domain_keys"} {
		var a, b int
		must(s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&a))
		must(r.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&b))
		if a != b || a == 0 {
			t.Errorf("%s: %d rows, %d in the backup", table, a, b)
		}
	}
	put(t, r, envelope("carol@c.test", 5000, now.Add(time.Hour)), Quota{})

	// And the program copies a post office that does not run.
	must(r.Close())
	must(Backup(ctx, filepath.Join(dir2, "postoffice.db"), filepath.Join(dir2, "cold.db")))
	// One of a newer version it leaves alone.
	if _, err := s.db.Exec(`CREATE TABLE of_a_newer_version (x)`); err != nil {
		t.Fatal(err)
	}
	if err := Backup(ctx, live, out); err == nil {
		t.Fatal("an unknown table was left out in silence")
	}
	if entries, _ := os.ReadDir(filepath.Dir(out)); len(entries) != 0 {
		t.Fatalf("%d files left of a failed backup", len(entries))
	}
}
