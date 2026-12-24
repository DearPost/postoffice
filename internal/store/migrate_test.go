package store

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestMigrationChecksums: the store keeps the checksum of each migration
// it applied and refuses to open a database where one differs from the
// code's.
func TestMigrationChecksums(t *testing.T) {
	path := filepath.Join(t.TempDir(), "postoffice.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE length(checksum) = 32`).Scan(&n); err != nil || n != len(migrations) {
		t.Fatalf("%d checksums of %d migrations: %v", n, len(migrations), err)
	}
	s.Close()

	// A migration edited after it was applied.
	i := len(migrations) - 1
	saved := migrations[i].sql
	t.Cleanup(func() { migrations[i].sql = saved })
	migrations[i].sql = saved + "\n-- edited"
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), migrations[i].name) {
		t.Fatalf("an edited migration: %v", err)
	}
	migrations[i].sql = saved
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	s.Close()
}

// TestLaterMigrations: a database in use gets the migrations registered
// since, also those that sort before the ones it has, and keeps its data.
func TestLaterMigrations(t *testing.T) {
	dir := t.TempDir()
	later := map[string]bool{"0301_registration_meta": true, "0508_cache_marks": true, "0800_domain_key_waits": true, "0801_domain_key_day": true, "0900_address_change": true, "0901_own_domain_changes": true, "0902_limits_come_back": true, "1000_push_notices": true}
	all := migrations
	migrations = slices.DeleteFunc(slices.Clone(all), func(m migration) bool { return later[m.name] })
	defer func() { migrations = all }()
	if len(migrations) != len(all)-len(later) {
		t.Fatal("a migration of the test is gone")
	}
	db := openAtRaw(t, filepath.Join(dir, "postoffice.db"))
	migrations = all
	seen := time.Date(2026, 12, 19, 11, 30, 0, 0, time.UTC)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		// What an office that has run once leaves.
		{`DROP TABLE uploads_done`, nil},
		{`DELETE FROM cache_meta WHERE key = 'charges_from_items'`, nil},
		{`INSERT INTO reg_meta(key, value) VALUES ('skeletons_backfilled', x'01')`, nil},
		{`INSERT INTO addresses(address, version, record, created) VALUES ('anna@a.test', 1, x'01', ?)`, []any{seen.Unix()}},
		{`INSERT INTO reg_skeletons(hash) VALUES (x'0102')`, nil},
		{`INSERT INTO domain_keys(domain, fingerprint, first_seen) VALUES ('b.test', x'05', ?)`, []any{seen.Unix()}},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	db.Close()
	for range 2 {
		s := openAt(t, dir, testArea, newClock())
		if rec, _, err := s.Record(ctx, "anna@a.test"); err != nil || len(rec) != 1 {
			t.Fatalf("address: %x, %v", rec, err)
		}
		if taken, err := s.SkeletonTaken(ctx, []byte{1, 2}); err != nil || !taken {
			t.Fatalf("skeleton: %v, %v", taken, err)
		}
		var day int64
		if err := s.db.QueryRow(`SELECT first_seen FROM domain_keys WHERE domain = 'b.test'`).Scan(&day); err != nil || day != seen.Truncate(24*time.Hour).Unix() {
			t.Fatalf("first contact %d, %v", day, err)
		}
		checkInvariants(t, s)
		s.Close()
	}
}

// A binary refuses a database that a newer version migrated, naming the
// migration it does not know.
func TestRefuseNewerDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "newer.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO schema_migrations(name, applied) VALUES ('9999_later', 1)`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err == nil {
		s.Close()
		t.Fatal("a database with a migration this version does not know was opened")
	}
	if !strings.Contains(err.Error(), "9999_later") {
		t.Fatalf("the refusal does not name the migration: %v", err)
	}
}
