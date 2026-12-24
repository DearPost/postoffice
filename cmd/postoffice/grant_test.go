package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// The people in these tests are made up. The office side of a grant is
// tested in the office package (TestOperatorNameGrant).

// grantOutput is what grant-name printed: the code, and the address and
// code the link carries.
type grantOutput struct {
	code, linkName, linkCode string
}

func parseGrantOutput(t *testing.T, out, base string) grantOutput {
	t.Helper()
	var g grantOutput
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "Code: "):
			g.code = strings.TrimPrefix(line, "Code: ")
		case strings.HasPrefix(line, "Link: "):
			u, err := url.Parse(strings.TrimPrefix(line, "Link: "))
			if err != nil {
				t.Fatal(err)
			}
			if u.Scheme+"://"+u.Host+u.Path != base || u.RawQuery != "" {
				t.Fatalf("link %q", line)
			}
			// The name and the code are in the fragment only.
			f, err := url.ParseQuery(u.Fragment)
			if err != nil {
				t.Fatal(err)
			}
			g.linkName, g.linkCode = f.Get("name"), f.Get("grant")
		}
	}
	if c, err := dearpost.FromB64(g.code); err != nil || len(c) != 16 || g.linkCode != g.code {
		t.Fatalf("output %q", out)
	}
	return g
}

// beyondGrants reports whether the one grant in a database passes the
// limits.
func beyondGrants(t *testing.T, db string) (beyond bool) {
	t.Helper()
	d, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.QueryRow(`SELECT beyond FROM reg_name_grants`).Scan(&beyond); err != nil {
		t.Fatal(err)
	}
	return beyond
}

func TestGrantName(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "postoffice.db")
	now := time.Unix(1_800_000_000, 0)
	env := func(k string) string {
		if k == "DEARPOST_DOMAINS" {
			return "example.org, example.net"
		}
		return ""
	}
	// No database: nothing is created.
	if err := grantName([]string{"-data", dir, "marta.kolar@example.org"}, noEnv, io.Discard, now); err == nil || !strings.Contains(err.Error(), "no post office database") {
		t.Fatalf("no database: %v", err)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.CreateAddress(ctx, "boris.novak@example.org", dearpost.AddressHash("boris.novak@example.org"), []byte("record"), []byte("device"), now); err != nil {
		t.Fatal(err)
	}
	st.Close()
	// No registration.key: the office never ran here.
	if err := grantName([]string{"-data", dir, "marta.kolar@example.org"}, noEnv, io.Discard, now); err == nil || !strings.Contains(err.Error(), "registration.key") {
		t.Fatalf("no registration.key: %v", err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	if err := os.WriteFile(filepath.Join(dir, "registration.key"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	// A name on the first domain, flags after it.
	var out bytes.Buffer
	if err := grantName([]string{"Marta.Kolar", "-for", "2h", "-data", dir}, env, &out, now); err != nil {
		t.Fatal(err)
	}
	first := parseGrantOutput(t, out.String(), registerLink)
	if first.linkName != "marta.kolar@example.org" || !strings.Contains(out.String(), "2027-01-15T10:00:00Z") {
		t.Fatalf("output %q", out.String())
	}
	// Each grant has a code of its own.
	out.Reset()
	if err := grantName([]string{"-data", dir, "marta.kolar@example.org"}, env, &out, now); err != nil {
		t.Fatal(err)
	}
	if again := parseGrantOutput(t, out.String(), registerLink); again.code == first.code {
		t.Fatal("the same code twice")
	}
	// The link of another app, by flag or environment.
	const own = "https://app.example.org/join"
	out.Reset()
	if err := grantName([]string{"-data", dir, "-register-base", own, "marta.kolar@example.org"}, env, &out, now); err != nil {
		t.Fatal(err)
	}
	parseGrantOutput(t, out.String(), own)
	out.Reset()
	if err := grantName([]string{"-data", dir, "marta.kolar@example.org"}, func(k string) string {
		if k == "DEARPOST_REGISTER_BASE" {
			return own
		}
		return env(k)
	}, &out, now); err != nil {
		t.Fatal(err)
	}
	parseGrantOutput(t, out.String(), own)
	// Beyond the limits only when asked for; the flag may follow the name.
	for _, beyond := range []bool{false, true} {
		args := []string{"-data", dir, "marta.kolar@example.org"}
		if beyond {
			args = append(args, "-beyond-limits")
		}
		out.Reset()
		if err := grantName(args, env, &out, now); err != nil {
			t.Fatal(err)
		}
		parseGrantOutput(t, out.String(), registerLink)
		if strings.Contains(out.String(), "limits of the account and the device") != beyond {
			t.Fatalf("beyond limits %v: %q", beyond, out.String())
		}
		if got := beyondGrants(t, db); got != beyond {
			t.Fatalf("beyond limits %v: stored %v", beyond, got)
		}
	}
	for _, c := range []struct {
		args []string
		env  func(string) string
		want string
	}{
		{[]string{"marta.kolar"}, noEnv, "NAME@DOMAIN"},
		{[]string{"a@example.org", "b@example.org"}, env, "usage"},
		{[]string{}, env, "usage"},
		{[]string{"-for", "0s", "marta.kolar"}, env, "-for"},
		{[]string{"-for", "169h", "marta.kolar"}, env, "-for"},
		{[]string{"-for", "soon", "marta.kolar"}, env, "invalid value"},
		{[]string{"marta.kolar@other.test"}, env, "not one of -domains"},
		{[]string{"marta kolar@example.org"}, env, "not an address"},
		{[]string{"boris.novak@example.org"}, env, "already issued"},
		{[]string{"-register-base", own + "#x", "marta.kolar"}, env, "without #"},
	} {
		if err := grantName(append(c.args, "-data", dir), c.env, io.Discard, now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v", c.args, err)
		}
	}
}
