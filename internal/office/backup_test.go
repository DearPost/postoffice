package office

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/kt"
)

// A backup taken while the office runs brings it back, on its own server or
// on a new one, with its keys and a new generation of the log: people write
// on, and nothing in the backup says who wrote to whom.
func TestBackupBringsAnOfficeBack(t *testing.T) {
	ctx := context.Background()
	for _, newServer := range []bool{false, true} {
		w := newWorld(t, 1<<30, "a.test", "b.test")
		alice, boris := w.withKT(w.user("alice@a.test")), w.withKT(w.user("boris@b.test"))
		w.user("absent@a.test")
		say := func(from, to *client.Client, body string) {
			t.Helper()
			if _, err := from.Send(ctx, to.Device.Address, body, client.SendOptions{}); err != nil {
				t.Fatalf("%s: %v", body, err)
			}
			wantLetter(t, to, body)
		}
		say(alice, boris, "before")
		say(boris, alice, "before")
		// Letters and their traces that no backup may hold.
		waiting, err := boris.Send(ctx, "absent@a.test", "waits", client.SendOptions{})
		if err != nil {
			t.Fatal(err)
		}
		a := w.offices["a.test"]
		out := filepath.Join(t.TempDir(), "a.db")
		if err := Backup(ctx, a.conf.DataDir, out); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, waiting.EnvelopeID) || bytes.Contains(data, []byte("boris@b.test")) {
			t.Fatal("the backup says who wrote")
		}
		// The office goes on for a while, and is lost.
		say(boris, alice, "after the backup")
		w.clk.Advance(3 * time.Hour)
		a.kt.closeEpoch(ctx)
		gen := a.kt.gen

		w.restart("a.test", func(c *Config) {
			old := c.DataDir
			if newServer {
				c.DataDir = t.TempDir()
				for _, f := range []string{domainKeyFile, "registration.key", "vrf.key", "office.secret"} {
					key, err := os.ReadFile(filepath.Join(old, f))
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(c.DataDir, f), key, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				for _, f := range []string{databaseFile, databaseFile + "-wal", databaseFile + "-shm"} {
					os.Remove(filepath.Join(old, f))
				}
			}
			if err := os.WriteFile(filepath.Join(c.DataDir, databaseFile), data, 0o600); err != nil {
				t.Fatal(err)
			}
			c.KTNewGeneration = gen + 1
		})
		a = w.offices["a.test"]
		if n, err := a.ForgetOneTimePrekeys(ctx); err != nil || n != 0 {
			t.Fatalf("the backup held %d one-time prekeys, %v", n, err)
		}
		w.clk.Advance(2 * time.Minute)

		// Alice's app finds its stock gone, fills it up, and writes.
		if err := alice.MaintainPrekeys(ctx, 10, 5); err != nil {
			t.Fatal(err)
		}
		say(alice, boris, "again")
		if _, err := boris.Send(ctx, "alice@a.test", "asks", client.SendOptions{}); err != client.ErrRelinked {
			t.Fatalf("boris first wrote to alice less than a week before the log started anew: %v", err)
		}
		if err := boris.ConfirmAddress("alice@a.test"); err != nil {
			t.Fatal(err)
		}
		say(boris, alice, "again")
		w.clk.Advance(2 * time.Hour)
		a.kt.closeEpoch(ctx)
		if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
			t.Fatal(err)
		}
	}
}
