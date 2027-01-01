package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DearPost/protocol/go/dearpost"
)

// The office gets its directory and the keys of it from two flags or their
// environment variables. A mistake there is logged and costs the directory,
// not the start.
func TestFlagsOfTheDirectory(t *testing.T) {
	args := []string{"-domains", "a.test", "-api", "https://post.a.test", "-registration", "open"}
	file := filepath.Join(t.TempDir(), "keys.txt")
	text := "# the keys\n"
	for i := range 3 {
		k, err := dearpost.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		text += fmt.Sprintf("test-%d %s\n", i, dearpost.B64(dearpost.MustMarshal(k.Public())))
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		directory, keys string
		want            int    // keys read
		logged          string // nothing if empty
	}{
		{"", "", 0, ""},
		{"/d.cbor", file, 3, ""},
		{"", file, 3, ""},
		{"/d.cbor", "", 0, "-directory-keys"},
		{"/d.cbor", file + ".missing", 0, "cannot be read"},
		{"/d.cbor", os.DevNull, 0, "cannot be read"},
	} {
		env := map[string]string{"DEARPOST_DIRECTORY": c.directory, "DEARPOST_DIRECTORY_KEYS": c.keys}
		for name, parse := range map[string]func() (*options, error){
			"flags": func() (*options, error) {
				return parseFlags(append(args, "-directory", c.directory, "-directory-keys", c.keys), noEnv)
			},
			"environment": func() (*options, error) { return parseFlags(args, func(n string) string { return env[n] }) },
		} {
			o, err := parse()
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := o.config()
			if err != nil || cfg.DirectoryFile != c.directory {
				t.Fatalf("%s %+v: %q, %v", name, c, cfg.DirectoryFile, err)
			}
			var log strings.Builder
			if got := o.readDirectoryKeys(slog.New(slog.NewTextHandler(&log, nil))); len(got) != c.want {
				t.Errorf("%s %+v: %d keys", name, c, len(got))
			}
			if got := log.String(); (got == "") != (c.logged == "") || !strings.Contains(got, c.logged) {
				t.Errorf("%s %+v: logged %q", name, c, got)
			}
		}
	}
}
