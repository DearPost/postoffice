package main

import (
	"os"
	"path/filepath"
	"testing"
)

// A unix socket is for the office's user and group only, and one left over
// from a previous run is replaced.
func TestListenOnASocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "l") // short: a socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	for range 2 {
		ln, err := listen("unix:" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o660 {
			t.Fatalf("%v %v", fi, err)
		}
	}
}
