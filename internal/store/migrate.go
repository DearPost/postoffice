package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Schema changes are named migrations. Each feature registers its own
// migrations from its own file in an init function, so parallel work never
// edits a shared schema string. Migrations are applied once each, in name
// order, every one in its own transaction. Names start with a number that
// fixes the order: 0001 initial schema, then one hundred block per feature.
// A migration is never edited or removed after it has been released: the
// SHA-256 of each applied migration is kept, and the store refuses to open
// a database where an applied migration differs from the code's. A binary
// also refuses a database that has a migration it does not know: a newer
// version wrote it, and this one would read its tables wrongly. Of the
// migrations applied before checksums were kept, only 0001_initial, the
// one released then, gets the code's checksum on first sight; for any
// other the store cannot tell which version was applied, so it refuses to
// open the database rather than take the code's checksum for it and hide
// a difference for good.

// releasedBeforeChecksums is the one migration released before checksums
// were kept.
const releasedBeforeChecksums = "0001_initial"

type migration struct {
	name string
	sql  string
}

var migrations []migration

func register(name, sql string) {
	for _, m := range migrations {
		if m.name == name {
			panic("store: duplicate migration " + name)
		}
	}
	migrations = append(migrations, migration{name, sql})
}

func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied INTEGER NOT NULL, checksum BLOB)`); err != nil {
		return fmt.Errorf("store: migrations table: %w", err)
	}
	var has int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('schema_migrations') WHERE name = 'checksum'`).Scan(&has); err != nil {
		return fmt.Errorf("store: migrations table: %w", err)
	}
	if has == 0 {
		if _, err := db.ExecContext(ctx, `ALTER TABLE schema_migrations ADD COLUMN checksum BLOB`); err != nil {
			return fmt.Errorf("store: migrations table: %w", err)
		}
	}
	if err := refuseUnknown(ctx, db); err != nil {
		return err
	}
	ms := append([]migration(nil), migrations...)
	sort.Slice(ms, func(i, j int) bool { return ms[i].name < ms[j].name })
	for _, m := range ms {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(m.sql))
		var applied []byte
		err = tx.QueryRowContext(ctx, `SELECT COALESCE(checksum, x'') FROM schema_migrations WHERE name = ?`, m.name).Scan(&applied)
		switch {
		case err == nil && len(applied) == 0 && m.name != releasedBeforeChecksums:
			tx.Rollback()
			return fmt.Errorf("store: migration %s was applied by a build from before checksums were kept, so whether it is the version in this build cannot be told; it was never released: move this data directory aside and start with an empty one", m.name)
		case err == nil && len(applied) == 0:
			// Applied before checksums were kept.
			if _, err := tx.ExecContext(ctx, `UPDATE schema_migrations SET checksum = ? WHERE name = ?`, sum[:], m.name); err != nil {
				tx.Rollback()
				return err
			}
		case err == nil && !bytes.Equal(applied, sum[:]):
			tx.Rollback()
			return fmt.Errorf("store: migration %s differs from the one applied to this database; a released migration must never change", m.name)
		case err == nil:
			tx.Rollback()
			continue
		case !errors.Is(err, sql.ErrNoRows):
			tx.Rollback()
			return err
		default:
			if _, err := tx.ExecContext(ctx, m.sql); err != nil {
				tx.Rollback()
				return fmt.Errorf("store: migration %s: %w", m.name, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(name, applied, checksum) VALUES (?, ?, ?)`, m.name, time.Now().Unix(), sum[:]); err != nil {
				tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// refuseUnknown returns an error if the database lists a migration that
// this binary does not register.
func refuseUnknown(ctx context.Context, db *sql.DB) error {
	known := make(map[string]bool, len(migrations))
	for _, m := range migrations {
		known[m.name] = true
	}
	rows, err := db.QueryContext(ctx, `SELECT name FROM schema_migrations ORDER BY name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if !known[name] {
			return fmt.Errorf("store: the database has migration %s, which this version does not know: it was written by a newer version, run that one", name)
		}
	}
	return rows.Err()
}
