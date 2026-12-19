package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/office"
	"github.com/DearPost/postoffice/internal/store"
)

func TestAcceptKey(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Unix(1_900_000_000, 0)
	old, next, third := sha256.Sum256([]byte("old")), sha256.Sum256([]byte("next")), sha256.Sum256([]byte("third"))
	if ok, err := st.PinDomainKey(t.Context(), "b.test", old[:], now); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := st.EndKeyWait(t.Context(), "b.test"); err != nil { // any write stores the key
		t.Fatal(err)
	}
	if taken, err := st.LookDomainKey(t.Context(), "b.test", "b.test", old[:], next[:], now); err != nil || taken {
		t.Fatal(taken, err)
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := acceptKey(append(args, "-data", dir), noEnv, &out, now)
		return out.String(), err
	}
	out, err := run("B.test.")
	if err != nil || !strings.Contains(out, hex.EncodeToString(old[:])) || !strings.Contains(out, hex.EncodeToString(next[:])) || !strings.Contains(out, now.Add(72*time.Hour).UTC().Format(time.RFC3339)) {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, args := range [][]string{{}, {"c.test"}, {"b.test", "00"}, {"b.test", "xyz"}, {"b.test", hex.EncodeToString(third[:])}, {"b.test", "a", "b"}} {
		if out, err := run(args...); err == nil {
			t.Fatalf("%v: %s", args, out)
		}
	}
	for range 2 { // the second time it is in use already
		if out, err := run("b.test", hex.EncodeToString(next[:])); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	if fp, waits, err := st.DomainKey(t.Context(), "b.test"); err != nil || waits || !bytes.Equal(fp, next[:]) {
		t.Fatalf("%x %v %v", fp, waits, err)
	}
}

func TestNewDomainKey(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) error {
		return newDomainKey(append(args, "-data", dir), noEnv, io.Discard, time.Now())
	}
	if run() == nil || run("-lost") == nil {
		t.Fatal("a key for a directory without a post office")
	}
	start := func() *office.Office {
		t.Helper()
		o, err := office.New(office.Config{Domains: []string{"a.test"}, APIBase: "https://post.a.test", DataDir: dir, Registration: office.RegistrationClosed, CacheBytes: 64 << 20, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	o := start()
	old := o.DomainKey()
	o.Close()
	if run("-lost") == nil {
		t.Fatal("-lost while the key is there")
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	o = start()
	defer o.Close()
	d, err := o.Descriptor("a.test")
	if err != nil || d.DomainKey.Equal(old) || !d.Follows(old.Fingerprint()) {
		t.Fatalf("%v: the descriptor does not carry the change", err)
	}
}

func TestBackupCommand(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	out := filepath.Join(t.TempDir(), "backup.db")
	if err := backup([]string{out, "-data", dir}, noEnv, io.Discard, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{out, "-data", dir}, {"-data", dir}, {out + "2", "-data", t.TempDir()}} {
		if backup(args, noEnv, io.Discard, time.Now()) == nil {
			t.Fatalf("%v", args)
		}
	}
}
