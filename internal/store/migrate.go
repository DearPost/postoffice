package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"
)

// Schema changes are named migrations. Each feature registers its own
// migrations from its own file in an init function, so parallel work never
// edits a shared schema string. Migrations are applied once each, in name
// order, every one in its own transaction. Names start with a number that
// fixes the order: 0001 initial schema, then one hundred block per feature.
// A migration is never edited or removed after it has been released.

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
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("store: migrations table: %w", err)
	}
	ms := append([]migration(nil), migrations...)
	sort.Slice(ms, func(i, j int) bool { return ms[i].name < ms[j].name })
	for _, m := range ms {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE name = ?`, m.name).Scan(&n); err != nil {
			tx.Rollback()
			return err
		}
		if n > 0 {
			tx.Rollback()
			continue
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: migration %s: %w", m.name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(name, applied) VALUES (?, ?)`, m.name, time.Now().Unix()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
