package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
)

// backupTables says which rows of each table go into a backup: a condition
// on its rows, "1" for all and "0" for none. What the post office forgets
// after delivery stays out, with everything that says who wrote to whom,
// so a backup never keeps it longer than the post office itself. What else
// the database holds is listed in PROTOCOL.md, section 14: a new table goes
// there first, then here.
var backupTables = map[string]string{
	// Letters and their traces: only alerts to the owner of an address or
	// a domain, those of an added device too, and what the devices of a person learn of a change or a
	// deletion of the address, go along.
	"items":                `kind IN ('` + KindRebind + `', '` + KindDomain + `', '` + KindAddress + `', '` + KindDevice + `')`,
	"item_pending":         `kind IN ('` + KindRebind + `', '` + KindDomain + `', '` + KindAddress + `', '` + KindDevice + `')`,
	"outbox_returns":       "0",
	"outbox_domains":       "0",
	"outbox_reports":       "0",
	"seen_hashes":          "0",
	"oldmail_delivered":    "0",
	"uploads_finished":     "0",
	"push_outbox":          "0",
	"cache_charges":        "0",
	"cache_extents":        "0",
	"cache_free":           "0",
	"cache_held":           "0",
	"cache_live":           "0",
	"cache_meta":           "0", // names the cache area of this database
	"cache_repeat_parties": "0",
	"cache_repeats":        "0",
	"cache_usage":          "0",

	// Each is handed out once: never again from a copy.
	"prekeys":        `kind <> 'one-time'`,
	"reg_challenges": "0",

	// A person's addresses, those they left with their pointers, the
	// changes that still count and a deletion that waits: without them a
	// restored post office would give a name out again, forget a limit or
	// keep an address its person asked to delete.
	"address_changes":   "1",
	"address_deletions": "1",
	"address_left":      "1",
	"address_people":    "1",

	"acceptance_keys":      "1",
	"address_settings":     "1",
	"addresses":            "1",
	"blocks":               "1",
	"devices":              "1",
	"directory":            "1", // only at an office that holds one (directory.go)
	"domain_key_waits":     "1",
	"domain_keys":          "1",
	"domain_standing":      "1",
	"issued_names":         "1",
	"kt_binding":           "1",
	"kt_expire":            "1",
	"kt_former_devices":    "1",
	"kt_heads":             "1",
	"kt_inbox":             "1",
	"kt_load":              "1",
	"kt_meta":              "1",
	"kt_nodes":             "1",
	"kt_nodes_prev":        "1",
	"kt_queue":             "1",
	"kt_seed":              "1",
	"kt_stuck":             "1",
	"kt_updates":           "1",
	"kt_versions":          "1",
	"kt_witness_chains":    "1",
	"kt_witness_evidence":  "1",
	"kt_witness_restarts":  "1",
	"kt_witnessed":         "1",
	"prekey_state":         "1",
	"push_handles":         "1",
	"push_tickets":         "1",
	"record_history":       "1",
	"reg_address_accounts": "1",
	"reg_appattest_keys":   "1",
	"reg_claim_adds":       "1",
	"reg_domains":          "1",
	"reg_grants":           "1",
	"reg_hosted_addresses": "1",
	"reg_moves":            "1",
	"reg_name_grants":      "1",
	"reg_name_refusals":    "1",
	"reg_places_freed":     "1",
	"reg_rebinds":          "1",
	"reg_skeletons":        "1",
	"schema_migrations":    "1",
	"sender_standing":      "1",
}

// Backup writes a consistent copy of the database at path, which a running
// post office may be using, to the new file out, without what a backup
// must not hold (backupTables). What it leaves out is never written, not
// even for a moment.
func Backup(ctx context.Context, path, out string) (err error) {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("store: %s: %w", out, fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), filepath.Base(out)+".partial-*") // mode 0600
	if err != nil {
		return err
	}
	defer func() {
		tmp.Close()
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	if err := copyDatabase(ctx, path, tmp.Name()); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), out); err != nil {
		return err
	}
	return syncDir(filepath.Dir(out))
}

// databaseURI names a database file for SQLite, whatever its path holds.
func databaseURI(path, query string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return (&url.URL{Scheme: "file", Path: abs, RawQuery: query}).String(), nil
}

// copyDatabase copies the rows of backupTables from the database at from
// into the empty file to. One transaction reads them all, so they are from
// one moment.
func copyDatabase(ctx context.Context, from, to string) error {
	dst, err := databaseURI(to, "")
	if err != nil {
		return err
	}
	src, err := databaseURI(from, "mode=ro")
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", dst)
	if err != nil {
		return err
	}
	defer db.Close()
	c, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	// The copy is complete or removed: it needs no journal of its own.
	for _, q := range []string{`PRAGMA busy_timeout = 10000`, `PRAGMA auto_vacuum = INCREMENTAL`, `PRAGMA journal_mode = OFF`, `PRAGMA synchronous = OFF`, `PRAGMA foreign_keys = OFF`} {
		if _, err := c.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	if _, err := c.ExecContext(ctx, `ATTACH ? AS live`, src); err != nil {
		return err
	}
	if _, err := c.ExecContext(ctx, `BEGIN`); err != nil {
		return err
	}
	objects, err := schemaOf(ctx, c)
	if err != nil {
		return err
	}
	sequences := false
	for _, o := range objects {
		if o.kind != "table" {
			continue
		}
		if o.name == "sqlite_sequence" {
			sequences = true // SQLite makes it with the first table that needs it
			continue
		}
		where, ok := backupTables[o.name]
		if !ok {
			return fmt.Errorf("the table %s is unknown to this version: use the program the post office runs", o.name)
		}
		if _, err := c.ExecContext(ctx, o.sql); err != nil {
			return fmt.Errorf("table %s: %w", o.name, err)
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO main.`+o.name+` SELECT * FROM live.`+o.name+` WHERE `+where); err != nil {
			return fmt.Errorf("table %s: %w", o.name, err)
		}
	}
	if sequences {
		for _, q := range []string{`DELETE FROM main.sqlite_sequence`, `INSERT INTO main.sqlite_sequence SELECT * FROM live.sqlite_sequence`} {
			if _, err := c.ExecContext(ctx, q); err != nil {
				return err
			}
		}
	}
	// Indexes and triggers last: they are faster to build, and the
	// triggers must not see the copied rows as new ones.
	for _, o := range objects {
		if o.kind == "table" || o.sql == "" {
			continue
		}
		if _, err := c.ExecContext(ctx, o.sql); err != nil {
			return fmt.Errorf("%s %s: %w", o.kind, o.name, err)
		}
	}
	if _, err := c.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	if _, err := c.ExecContext(ctx, `DETACH live`); err != nil {
		return err
	}
	var check string
	if err := c.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&check); err != nil {
		return err
	}
	if check != "ok" {
		return fmt.Errorf("the copy is damaged: %s", check)
	}
	return nil
}

type schemaObject struct{ kind, name, sql string }

// schemaOf reads what the live database is made of, oldest first.
func schemaOf(ctx context.Context, c *sql.Conn) ([]schemaObject, error) {
	rows, err := c.QueryContext(ctx, `SELECT type, name, COALESCE(sql, '') FROM live.sqlite_master ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []schemaObject
	for rows.Next() {
		var o schemaObject
		if err := rows.Scan(&o.kind, &o.name, &o.sql); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
