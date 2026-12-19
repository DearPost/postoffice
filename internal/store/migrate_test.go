package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// TestMigrationChecksums: the store keeps the checksum of each migration
// it applied and refuses to open a database where one differs from the
// code's; a database from before checksums were kept, with only the
// initial schema released then, gets them on first sight.
func TestMigrationChecksums(t *testing.T) {
	path := filepath.Join(t.TempDir(), "postoffice.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// A database of the release from before checksums: the initial schema
	// alone, and no checksum column.
	for _, q := range []string{
		`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied INTEGER NOT NULL)`,
		schemaInitial,
		`INSERT INTO schema_migrations(name, applied) VALUES ('0001_initial', 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("a database from before checksums: %v", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE length(checksum) = 32`).Scan(&n); err != nil || n != len(migrations) {
		t.Fatalf("after the first sight, %d checksums of %d migrations: %v", n, len(migrations), err)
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

// TestMigrationWithoutChecksum: a database where a migration other than
// the initial schema was applied before checksums were kept is refused,
// whichever version of it was applied: an unreleased build's 0300 may
// differ from this one, and taking the code's checksum for it would hide
// that for good. The refusal stays until the operator starts afresh.
func TestMigrationWithoutChecksum(t *testing.T) {
	for _, c := range []struct {
		name, sql string
	}{
		// An earlier build's version: the table of grants is missing.
		{"an earlier 0300", earlier0300(t)},
		{"this 0300", schemaRegistration},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "postoffice.db")
			db, err := sql.Open("sqlite", "file:"+path)
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied INTEGER NOT NULL)`,
				schemaInitial, c.sql,
				`INSERT INTO schema_migrations(name, applied) VALUES ('0001_initial', 1), ('0300_registration', 1)`,
			} {
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			db.Close()
			for range 2 {
				s, err := Open(path)
				if err == nil {
					s.Close()
					t.Fatal("opened")
				}
				if !strings.Contains(err.Error(), "0300_registration") || !strings.Contains(err.Error(), "start with an empty one") {
					t.Fatalf("refused with %v", err)
				}
			}
		})
	}
}

// earlier0300 is this build's 0300 without the table of grants, as an
// earlier build made it.
func earlier0300(t *testing.T) string {
	start := strings.Index(schemaRegistration, "CREATE TABLE reg_name_grants (")
	end := strings.Index(schemaRegistration, "CREATE TABLE reg_meta (")
	if start < 0 || end < start {
		t.Fatal("no table of grants in 0300")
	}
	return schemaRegistration[:start] + schemaRegistration[end:]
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
