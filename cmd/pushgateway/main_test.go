package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/pushgw"
	"github.com/DearPost/postoffice/internal/pushgw/pushtest"
	"github.com/DearPost/protocol/go/dearpost"
)

func TestParsePrefixes(t *testing.T) {
	got, err := parsePrefixes("127.0.0.1, 172.17.0.0/16,::1,10.1.2.3/8")
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/32"),
		netip.MustParsePrefix("172.17.0.0/16"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
	if _, err := parsePrefixes("proxy.local"); err == nil {
		t.Fatal("accepted a host name")
	}
}

func TestSplitList(t *testing.T) {
	if got := splitList(" a.test, ,b.test,"); !slices.Equal(got, []string{"a.test", "b.test"}) {
		t.Fatal(got)
	}
	if splitList("") != nil {
		t.Fatal("empty list")
	}
}

// Limits too small for their bursts are refused naming the flag set.
func TestCheckBursts(t *testing.T) {
	if err := checkBursts(120, 24); err != nil {
		t.Fatal(err)
	}
	if err := checkBursts(119, 24); err == nil || !strings.HasPrefix(err.Error(), "-office-requests-per-hour ") {
		t.Fatalf("119 requests an hour: %v", err)
	}
	if err := checkBursts(720_000, 23); err == nil || !strings.HasPrefix(err.Error(), "-new-offices-per-domain ") {
		t.Fatalf("23 new offices an hour: %v", err)
	}
}

// Without both flags no post office can show a notice, and the gateway says
// so once; half of them, or a file without keys, stops it.
func TestOpenDirectory(t *testing.T) {
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	ctx, data := context.Background(), t.TempDir()
	if d, err := openDirectory(ctx, "", "", data, logger); err != nil || d != nil {
		t.Fatalf("no flags: %v %v", d, err)
	}
	if n := strings.Count(log.String(), "no post office directory is set"); n != 1 {
		t.Fatalf("said %d times:\n%s", n, log.String())
	}
	dir := pushtest.NewDirectory(t)
	keys := ""
	for i, k := range dir.Keys {
		keys += fmt.Sprintf("test-%d %s\n", i, dearpost.B64(dearpost.MustMarshal(k)))
	}
	file := filepath.Join(t.TempDir(), "keys.txt")
	if err := os.WriteFile(file, []byte(keys), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{dir.URL, ""}, {"", file}, {dir.URL, file + ".missing"}, {dir.URL, os.DevNull}} {
		if _, err := openDirectory(ctx, c[0], c[1], data, logger); err == nil {
			t.Fatalf("started with %q", c)
		}
	}
	// The newest one is kept with the gateway's other files.
	office, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	dir.Publish(time.Now(), pushtest.Listed{Domain: "main.example", Key: office.Public()})
	if _, err := openDirectory(ctx, dir.URL, file, data, logger); err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(filepath.Join(data, "directory.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := dearpost.AcceptDirectory(kept, dir.Keys, time.Now(), nil); err != nil || d.Offices[0].Domains[0] != "main.example" {
		t.Fatalf("kept %+v: %v", d, err)
	}
}

func TestCheckExposure(t *testing.T) {
	local := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	for _, c := range []struct {
		acme, direct bool
		header       string
		proxies      []netip.Prefix
		ok           bool
	}{
		{false, false, "", nil, false},          // behind a proxy that is not named
		{false, false, "X-Real-IP", nil, false}, // a header believed from anyone
		{false, false, "X-Real-IP", local, true},
		{false, false, "", local, false}, // proxies without the header
		{false, true, "", nil, true},
		{true, false, "", nil, true},
		{false, true, "X-Real-IP", local, false},
		{true, false, "X-Forwarded-For", local, false},
	} {
		if err := checkExposure(c.acme, c.direct, c.header, c.proxies); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestDiscoveryClientGuardsPrivateAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer other.Close()
	// Without -peer, nothing on a private address is reached.
	if resp, err := discoveryClient(nil, 5*time.Second).Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("reached a loopback address")
	}
	// A -peer override opens exactly that address, not the others.
	c := discoveryClient(map[string]string{"office.test": srv.URL}, 5*time.Second)
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatalf("named peer: %v", err)
	}
	resp.Body.Close()
	if resp, err := c.Get(other.URL); err == nil {
		resp.Body.Close()
		t.Fatal("a -peer override opened other private addresses")
	}
}

// A store that cannot be opened is moved aside and a new one started; a
// second process on the same store is refused.
func TestOpenOfficeStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "offices.db")
	if err := os.WriteFile(path, []byte("not a database, but long enough to look like a header of one....................................................."), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, err := openOfficeStore(path, log)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SaveOffices([]pushgw.StoredOffice{{Domain: "a.example", Key: []byte{1}}}, nil); err != nil {
		t.Fatal(err)
	}
	aside, _ := filepath.Glob(path + ".broken-*")
	if len(aside) != 1 {
		t.Fatalf("moved aside: %v", aside)
	}
	if _, err := openOfficeStore(path, log); !errors.Is(err, pushgw.ErrOfficeDBInUse) {
		t.Fatalf("a second process: %v", err)
	}
	if aside2, _ := filepath.Glob(path + ".broken-*"); len(aside2) != 1 {
		t.Fatal("a store in use was moved aside")
	}
}

// A store with a damaged page is moved aside; one the gateway may not read
// is an error and stays where it is.
func TestOpenOfficeStoreMovesAsideOnlyDamage(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	path := filepath.Join(dir, "offices.db")
	db, err := pushgw.OpenOfficeDB(path)
	if err != nil {
		t.Fatal(err)
	}
	var put []pushgw.StoredOffice
	for i := range 2000 {
		put = append(put, pushgw.StoredOffice{Domain: fmt.Sprintf("o%d.example", i), Key: bytes.Repeat([]byte{byte(i)}, 64)})
	}
	if err := db.SaveOffices(put, nil); err != nil {
		t.Fatal(err)
	}
	db.Close()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xa5}, 4096), 3*4096); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if db, err = openOfficeStore(path, log); err != nil {
		t.Fatalf("damaged store: %v", err)
	}
	db.Close()
	if aside, _ := filepath.Glob(path + ".broken-*"); len(aside) != 1 {
		t.Fatalf("damaged store not moved aside: %v", aside)
	}

	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	locked := filepath.Join(t.TempDir(), "offices.db")
	db, err = pushgw.OpenOfficeDB(locked)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o600)
	if _, err := openOfficeStore(locked, log); err == nil || errors.Is(err, pushgw.ErrOfficeDBCorrupt) {
		t.Fatalf("unreadable store: %v", err)
	}
	if aside, _ := filepath.Glob(locked + ".broken-*"); len(aside) != 0 {
		t.Fatal("an unreadable store was moved aside")
	}
}
