package office

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/vrf"
)

// The database is bound to the VRF key its log was started with
// (Store.KTBinding): an office starts no log from a database that is not
// bound to its vrf.key without -kt-new-generation, whatever the times of
// the files say.

// openAt starts an office on dir, starting generation want if not 0.
func openAt(t *testing.T, dir string, want uint64) (*Office, error) {
	t.Helper()
	return New(Config{
		Domains:         []string{"a.test"},
		APIBase:         "http://127.0.0.1:1",
		DataDir:         dir,
		CacheBytes:      64 << 20,
		Registration:    RegistrationOpen,
		Now:             func() time.Time { return time.Unix(1_900_000_000, 0) },
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		KTNewGeneration: want,
		noFullFsync:     true,
	})
}

// mustOpenAt starts an office on dir and stops it: an office holds its
// database locked while it runs, so the test reads the database after.
func mustOpenAt(t *testing.T, dir string, want uint64) {
	t.Helper()
	o, err := openAt(t, dir, want)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
}

// boundTo returns the SHA-256 of the VRF public key the database in dir is
// bound to, nil if none.
func boundTo(t *testing.T, dir string) []byte {
	t.Helper()
	st, err := store.Open(filepath.Join(dir, "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	b, ok, err := st.KTBound(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return nil
	}
	return b.VRFKeySHA256
}

// keyIn returns the SHA-256 of the VRF public key in dir/vrf.key.
func keyIn(t *testing.T, dir string) []byte {
	t.Helper()
	seed, err := os.ReadFile(filepath.Join(dir, "vrf.key"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := vrf.NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(k.Public())
	return fp[:]
}

// bindTo makes the database in dir, bound to fp.
func bindTo(t *testing.T, dir string, fp []byte) {
	t.Helper()
	// The office makes its domain key before its database.
	if _, _, err := loadDomainKey(dir, nil); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "postoffice.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.KTBind(context.Background(), store.KTBinding{VRFKeySHA256: fp, Log: "a.test"}); err != nil {
		t.Fatal(err)
	}
}

func newVRFSeed(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "vrf.key"), dearpost.RandomBytes(vrf.SecretKeySize), 0o600); err != nil {
		t.Fatal(err)
	}
}

// With neither a vrf.key nor a database, the office makes both, the
// database bound to the key, and starts from them again.
func TestKTBindingNew(t *testing.T) {
	dir := t.TempDir()
	o, err := openAt(t, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, err := o.kt.meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	o.Close()
	fp := sha256.Sum256(m.VRFKey)
	if got := boundTo(t, dir); !bytes.Equal(got, fp[:]) || !bytes.Equal(keyIn(t, dir), fp[:]) {
		t.Fatalf("bound to %x, vrf.key %x, the log's key %x", got, keyIn(t, dir), fp)
	}
	mustOpenAt(t, dir, 0)
}

// A vrf.key with a database that is bound to no key, such as a backup
// from before the office ran key transparency or a new database, starts
// no log without -kt-new-generation; with it, the office binds the
// database to the key.
func TestKTBindingKeyWithoutBinding(t *testing.T) {
	dir := t.TempDir()
	newVRFSeed(t, dir)
	if _, err := openAt(t, dir, 0); err == nil || !strings.Contains(err.Error(), "-kt-new-generation") {
		t.Fatalf("a vrf.key and a database bound to none: %v", err)
	}
	mustOpenAt(t, dir, 3)
	if !bytes.Equal(boundTo(t, dir), keyIn(t, dir)) {
		t.Fatal("not bound to vrf.key after a new generation")
	}
}

// A database bound to another key than vrf.key starts no log without
// -kt-new-generation, whether or not it has one.
func TestKTBindingOtherKey(t *testing.T) {
	t.Run("no log", func(t *testing.T) {
		dir := t.TempDir()
		other := sha256.Sum256([]byte("another key"))
		bindTo(t, dir, other[:])
		newVRFSeed(t, dir)
		if _, err := openAt(t, dir, 0); err == nil || !strings.Contains(err.Error(), "-kt-new-generation") || !strings.Contains(err.Error(), "put back the vrf.key") {
			t.Fatalf("a database bound to another key: %v", err)
		}
		mustOpenAt(t, dir, 1)
		if !bytes.Equal(boundTo(t, dir), keyIn(t, dir)) {
			t.Fatal("not bound to vrf.key after a new generation")
		}
	})
	t.Run("log", func(t *testing.T) {
		dir := t.TempDir()
		o, err := openAt(t, dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		o.Close()
		newVRFSeed(t, dir)
		if _, err := openAt(t, dir, 0); err == nil || !strings.Contains(err.Error(), "-kt-new-generation=1") {
			t.Fatalf("a log under another key: %v", err)
		}
		mustOpenAt(t, dir, 1)
		if !bytes.Equal(boundTo(t, dir), keyIn(t, dir)) {
			t.Fatal("not bound to vrf.key after a new generation")
		}
	})
}

// A crash after the office bound a new database to a key it made, before
// it wrote the key, leaves a binding without a key and without a log: the
// office makes a new key, binds the database to it and starts.
func TestKTBindingCrashBeforeKey(t *testing.T) {
	dir := t.TempDir()
	lost := sha256.Sum256([]byte("a key never written"))
	bindTo(t, dir, lost[:])
	mustOpenAt(t, dir, 0)
	if got := boundTo(t, dir); bytes.Equal(got, lost[:]) || !bytes.Equal(got, keyIn(t, dir)) {
		t.Fatalf("bound to %x, vrf.key %x", got, keyIn(t, dir))
	}
}

// The check depends on no time: an office starts on its data directory
// however many times, under load, and from copies that keep or reset the
// times of the files, or whose times are far off.
func TestKTBindingRestarts(t *testing.T) {
	dir := t.TempDir()
	o, err := openAt(t, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	o.Close()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) * 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x := 0
			for {
				select {
				case <-stop:
					return
				default:
					for i := range 1 << 16 {
						x += i
					}
				}
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()
	for i := range 20 {
		o, err := openAt(t, dir, 0)
		if err != nil {
			t.Fatalf("restart %d under load: %v", i, err)
		}
		o.Close()
	}
	for _, tc := range []struct {
		name string
		at   func(src time.Time) time.Time // the copy's file times
	}{
		{"times reset", func(time.Time) time.Time { return time.Now() }},
		{"times kept", func(src time.Time) time.Time { return src }},
		{"times a year ahead", func(time.Time) time.Time { return time.Now().AddDate(1, 0, 0) }},
		{"times a year back", func(time.Time) time.Time { return time.Now().AddDate(-1, 0, 0) }},
		{"key a year newer than the database", nil},
	} {
		to := t.TempDir()
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range ents {
			src := filepath.Join(dir, ent.Name())
			data, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			fi, err := os.Stat(src)
			if err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(to, ent.Name())
			if err := os.WriteFile(dst, data, 0o600); err != nil {
				t.Fatal(err)
			}
			at := time.Now()
			switch {
			case tc.at != nil:
				at = tc.at(fi.ModTime())
			case ent.Name() == "vrf.key":
				at = at.AddDate(1, 0, 0)
			}
			if err := os.Chtimes(dst, at, at); err != nil {
				t.Fatal(err)
			}
		}
		o, err := openAt(t, to, 0)
		if err != nil {
			t.Fatalf("a copy with %s: %v", tc.name, err)
		}
		o.Close()
	}
}
