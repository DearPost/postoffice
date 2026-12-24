package office

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// issuedFile names the file in the data directory that lists every name
// this office gave out, as the two hashes the database keeps of it: of the
// address and of its look-alike skeleton. It only grows, by issuedSize
// bytes a name. It lives outside the database, so that an office restored
// from a backup does not give a name out again whose person came after the
// backup was made: whoever got it would get that person's letters.
const (
	issuedFile = "issued-names"
	issuedSize = 64
)

// noteIssued adds a name to the list, durably. The database has it already,
// so an error only weakens a later restore: it is logged, and the person
// keeps the address.
func (o *Office) noteIssued(nameHash, skeleton []byte) {
	o.issuedMu.Lock()
	defer o.issuedMu.Unlock()
	if err := appendIssued(o.cfg.DataDir, append(append(make([]byte, 0, issuedSize), nameHash...), skeleton...)); err != nil {
		o.log.Error("a name was given out and could not be added to the list a restore needs", "file", issuedFile, "err", err)
	}
}

func appendIssued(dir string, name []byte) error {
	if len(name) != issuedSize {
		return fmt.Errorf("%d bytes", len(name))
	}
	path := filepath.Join(dir, issuedFile)
	_, err := os.Lstat(path)
	created := errors.Is(err, os.ErrNotExist)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	// A crash may have left a part of the last name: it is written over.
	if _, err := f.WriteAt(name, st.Size()-st.Size()%issuedSize); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if !created {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// RestoreIssuedNames adds the names of the list to a database that was
// restored from a backup, a snapshot or a copy, before it serves, and
// returns how many it lacked.
func (o *Office) RestoreIssuedNames(ctx context.Context) (int64, error) {
	data, err := os.ReadFile(filepath.Join(o.cfg.DataDir, issuedFile))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	names := make([][2][]byte, 0, len(data)/issuedSize)
	for ; len(data) >= issuedSize; data = data[issuedSize:] {
		names = append(names, [2][]byte{data[:32], data[32:issuedSize]})
	}
	return o.store.AddIssuedNames(ctx, names)
}
