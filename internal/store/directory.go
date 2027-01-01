package store

import (
	"context"
	"database/sql"
	"errors"
)

// The directory of post offices (PROTOCOL.md, section 15.6): the newest one
// this office accepted, with its confirmations, in the one row of a table.
// The table is no migration: a version of the post office from before it
// refuses a database with a migration it does not know, and a table it does
// not read must not keep an operator from going back to it. So it is made
// by an office that holds a directory, when it starts.

// OpenDirectory returns what PutDirectory kept last, nil if nothing.
func (s *Store) OpenDirectory(ctx context.Context) ([]byte, error) {
	if _, err := s.execW(ctx, `CREATE TABLE IF NOT EXISTS directory (id INTEGER PRIMARY KEY CHECK (id = 1), answer BLOB NOT NULL)`); err != nil {
		return nil, err
	}
	var answer []byte
	err := s.rdb.QueryRowContext(ctx, `SELECT answer FROM directory WHERE id = 1`).Scan(&answer)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return answer, err
}

// PutDirectory keeps a directory, with its confirmations, in place of the
// one before.
func (s *Store) PutDirectory(ctx context.Context, answer []byte) error {
	_, err := s.execW(ctx, `INSERT INTO directory(id, answer) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET answer = excluded.answer`, answer)
	return err
}
