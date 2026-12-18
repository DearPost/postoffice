package store

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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

// Migration 0506 and the next start move a database of migration 0505 to
// keyed names: the key moves to its file, finished uploads lose their
// sender, size and id, the returns their recipient, and the tags keep
// working under a party of their own. The charges keep counting.
func TestUpgradeToKeyedNames(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "postoffice.db")
	old := migrations
	var upTo []migration
	for _, m := range old {
		if m.name <= "0505_cache_repeats" {
			upTo = append(upTo, m)
		}
	}
	migrations = upTo
	db := openAtRaw(t, path)
	migrations = old
	key := bytes.Repeat([]byte{7}, hashKeyLen)
	k := &Store{hashKey: key}
	clk := newClock()
	exp := clk.Now().Add(week).Unix()
	c := ChargeOf(1000)
	sum := sumOf([]byte("letter"))
	uploadID := randBytes(16)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO cache_meta(key, value) VALUES ('charge_key', ?)`, []any{key}},
		{`INSERT INTO cache_charges(party, until, bytes, items) VALUES (?, ?, ?, 1)`, []any{k.party(partySender, "a@a.test"), chargeEnd(exp), c}},
		{`INSERT INTO cache_repeats(tag, until) VALUES (?, ?)`, []any{k.repeatTag("a@a.test", sum), chargeEnd(exp)}},
		{`INSERT INTO cache_usage(key, bytes, items) VALUES ('t', 0, 1)`, nil},
		{`INSERT INTO uploads_done(upload_id, sender, size, expires) VALUES (?, 'a@a.test', 1234, ?)`, []any{uploadID, clk.Now().Add(time.Hour).Unix()}},
		{`INSERT INTO outbox_returns(envelope_id, address, sender, domain, reason, next_try, expires) VALUES (x'01', 'bob@b.test', 'carol@c.test', 'c.test', 'expired', ?, ?)`, []any{clk.Now().Unix(), exp}},
		{`INSERT INTO outbox_domains(domain, next_try) VALUES ('c.test', ?)`, []any{clk.Now().Unix()}},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	db.Close()

	s := openAt(t, dir, testArea, clk)
	if got, err := os.ReadFile(filepath.Join(dir, HashKeyFile)); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("key file %x, %v", got, err)
	}
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM cache_meta WHERE key = 'charge_key'`).Scan(&n)
	if n != 0 {
		t.Fatal("the database keeps the key")
	}
	// The charge still counts: the share is full.
	if full := fullErr(t, s.PutItem(ctx, envelope("a@a.test", 1000, clk.Now().Add(week)), [][]byte{dev1}, Quota{SenderShare: c})); full.Scope != ScopeSender {
		t.Fatalf("charge lost in the upgrade: %+v", full)
	}
	// The tag still answers, under the party of the old tags.
	if r, err := s.IsRepeat(ctx, "a@a.test", sum); err != nil || !r {
		t.Fatalf("tag lost in the upgrade: %v %v", r, err)
	}
	if st, _ := s.Stats(ctx); st.RepeatsBy["legacy"] != 1 || st.Repeats != 1 {
		t.Fatalf("stats %+v", st)
	}
	// The finished upload answers by its keyed name; the old table is gone.
	if _, ok, err := s.UploadDone(ctx, uploadID, "a@a.test"); err != nil || !ok {
		t.Fatalf("finished upload lost: %v %v", ok, err)
	}
	s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'uploads_done'`).Scan(&n)
	if n != 0 {
		t.Fatal("uploads_done kept")
	}
	// The return goes out, without its recipient.
	due, err := s.DueReturnsFor(ctx, "c.test", clk.Now(), 10)
	if err != nil || len(due) != 1 || due[0].Sender != "carol@c.test" || !bytes.Equal(due[0].EnvelopeID, []byte{1}) {
		t.Fatalf("return %+v, %v", due, err)
	}
	if cols := columns(t, s, "outbox_returns"); strings.Contains(cols, "address") {
		t.Fatalf("outbox columns %s", cols)
	}
	if err := s.ReturnSent(ctx, due[0]); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.OutboxStats(ctx, clk.Now()); st.Queued != 0 {
		t.Fatalf("outbox %+v", st)
	}
	checkInvariants(t, s)
	// No name of the old rows is left in the database files.
	s.Close()
	for _, f := range []string{"postoffice.db", "postoffice.db-wal"} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		for _, name := range [][]byte{[]byte("bob@b.test"), uploadID} {
			if bytes.Contains(b, name) {
				t.Fatalf("%s still holds %q", f, name)
			}
		}
	}
	s = openAt(t, dir, testArea, clk)
	checkInvariants(t, s)
	s.Close()
}
