package store

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The key is a file of its own, 0600, next to the database; the database
// holds no copy, and a restart uses the same key.
func TestHashKeyFile(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	c := ChargeOf(1000)
	q := Quota{SenderShare: c}
	put(t, s, envelope("a@a.test", 1000, clk.Now().Add(week)), q)
	s.Close()
	path := filepath.Join(dir, HashKeyFile)
	key, err := os.ReadFile(path)
	if err != nil || len(key) != hashKeyLen {
		t.Fatalf("key file: %d bytes, %v", len(key), err)
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", fi.Mode())
	}
	for _, f := range []string{"postoffice.db", "postoffice.db-wal"} {
		if b, _ := os.ReadFile(filepath.Join(dir, f)); bytes.Contains(b, key) {
			t.Fatalf("%s holds the key", f)
		}
	}
	s = openAt(t, dir, testArea, clk)
	if full := fullErr(t, s.PutItem(ctx, envelope("a@a.test", 1000, clk.Now().Add(week)), [][]byte{dev1}, q)); full.Scope != ScopeSender {
		t.Fatalf("share forgotten across a restart: %+v", full)
	}
	s.Close()
	// Without the key, the shares, the tags and the finished uploads start
	// over; nothing else is lost.
	os.Remove(path)
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	put(t, s, envelope("a@a.test", 1000, clk.Now().Add(week)), q)
	if st, _ := s.Stats(ctx); st.Items != 2 {
		t.Fatalf("stats %+v", st)
	}
	checkInvariants(t, s)
}

// A key file that is not a key stops the store rather than starting over
// silently.
func TestHashKeyFileDamaged(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, HashKeyFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(filepath.Join(dir, "postoffice.db"), Options{NoFullFsync: true})
	if err == nil || !strings.Contains(err.Error(), "not a key") {
		t.Fatalf("damaged key file: %v", err)
	}
}
