package store

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// The directory is kept across restarts and goes into a backup.
func TestDirectoryIsKept(t *testing.T) {
	s, clk, dir := openTest(t)
	want := func(s *Store, answer []byte) {
		t.Helper()
		got, err := s.OpenDirectory(ctx)
		if err != nil || !bytes.Equal(got, answer) || (got == nil) != (answer == nil) {
			t.Fatalf("%d bytes, %v; want %d", len(got), err, len(answer))
		}
	}
	want(s, nil)
	for _, answer := range [][]byte{[]byte("one"), randBytes(1 << 20), []byte("two")} {
		if err := s.PutDirectory(ctx, answer); err != nil {
			t.Fatal(err)
		}
		want(s, answer)
	}
	var rows int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM directory`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("%d rows, %v", rows, err)
	}
	out := filepath.Join(t.TempDir(), "postoffice.db")
	if err := Backup(ctx, filepath.Join(dir, "postoffice.db"), out); err != nil {
		t.Fatal(err)
	}
	s.Close()
	for _, dir := range []string{dir, filepath.Dir(out)} {
		s := openAt(t, dir, testArea, clk)
		want(s, []byte("two"))
		s.Close()
	}
}

// The version before the directory knows nothing of its table and starts
// on the database: the table adds no migration, which it would refuse.
func TestVersionBeforeTheDirectoryStarts(t *testing.T) {
	s, clk, dir := openTest(t)
	if _, err := s.OpenDirectory(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.PutDirectory(ctx, []byte("answer")); err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations {
		if strings.Contains(m.sql, "TABLE directory") {
			t.Errorf("migration %s is about the directory: that version would refuse the database", m.name)
		}
	}
	var applied int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil || applied != len(migrations) {
		t.Fatalf("%d migrations applied, %d registered (%v)", applied, len(migrations), err)
	}
	s.Close()

	// What that version does: it opens the store, works, and never asks
	// for the directory.
	s = openAt(t, dir, testArea, clk)
	if err := s.CreateAddress(ctx, "alice@a.test", []byte("h"), []byte("record"), dev1, clk.Now()); err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	s.Close()

	// And the directory is there when the new one comes back.
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	if got, err := s.OpenDirectory(ctx); err != nil || string(got) != "answer" {
		t.Fatalf("%q, %v", got, err)
	}
}
