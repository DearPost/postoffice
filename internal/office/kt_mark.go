package office

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// ktMarkFile names the file in the data directory that records the latest
// head this office signed and handed out: its generation, epoch, time and
// chain. It lives outside the database, so that a database restored from a
// backup, or one that lost its last commits, cannot make the office sign
// heads that contradict ones it handed out (section 16.12). Witnesses
// catch that too; the mark catches it on an office without them.
const ktMarkFile = "kt-head"

// readKTMark returns the mark in dir, or nil if there is none.
func readKTMark(dir string) (*dearpost.Checkpoint, error) {
	data, err := os.ReadFile(filepath.Join(dir, ktMarkFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m dearpost.Checkpoint
	if err := dearpost.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", ktMarkFile, err)
	}
	return &m, nil
}

// writeKTMark replaces the mark in dir durably (writeDurably).
func writeKTMark(dir string, m dearpost.Checkpoint) error {
	return writeDurably(dir, ktMarkFile, dearpost.MustMarshal(m))
}

// writeDurably replaces the file name in dir with data, readable by the
// owner only, so that a crash leaves either the old file or the new one,
// whole: the new file is synced before it takes the old one's name, and
// the directory after it.
func writeDurably(dir, name string, data []byte) error {
	path := filepath.Join(dir, name)
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// markOf is the mark of a signed head.
func markOf(h dearpost.TreeHead) dearpost.Checkpoint {
	return dearpost.Checkpoint{Log: h.Log, Gen: h.Gen, Epoch: h.Epoch, Time: h.Time, Chain: h.Chain()}
}

// mark records h as the latest head this office handed out. It is written
// after the head is stored and before anyone sees it.
func (e *ktEngine) mark(h dearpost.TreeHead) error {
	if err := writeKTMark(e.o.cfg.DataDir, markOf(h)); err != nil {
		return fmt.Errorf("kt: recording the signed head: %w", err)
	}
	return nil
}

// checkMark compares the log with the mark when the office starts, and
// returns why the office must not publish, if it must not: the database
// lacks a head the mark names, or has another one at its epoch. Only a new
// generation lets such a log publish again. A missing mark is written
// from the database.
func (e *ktEngine) checkMark(ctx context.Context, mk *dearpost.Checkpoint) (string, error) {
	m, latest, err := e.latestHead(ctx)
	if err != nil {
		return "", err
	}
	switch {
	case mk == nil:
	case mk.Log != e.log:
		return fmt.Sprintf("%s names the log %s", ktMarkFile, mk.Log), nil
	case mk.Gen > e.gen:
		return fmt.Sprintf("%s names generation %d, the database has generation %d", ktMarkFile, mk.Gen, e.gen), nil
	case mk.Gen < e.gen:
		if uint64(e.genStart) < mk.Time {
			return fmt.Sprintf("generation %d starts before the last head of generation %d", e.gen, mk.Gen), nil
		}
	default:
		var h store.KTHead
		err := e.o.store.KTRead(ctx, func(r store.KTReader) error {
			var err error
			h, err = r.Head(ctx, mk.Epoch)
			return err
		})
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Sprintf("the database lacks epoch %d, which this office signed", mk.Epoch), nil
		}
		if err != nil {
			return "", err
		}
		if !bytes.Equal(h.Chain, mk.Chain) {
			return fmt.Sprintf("the database has another head of epoch %d than the one this office signed", mk.Epoch), nil
		}
		if m.Published < mk.Epoch {
			return "", nil // stored but not published when the office stopped: closeEpoch publishes it
		}
	}
	return "", e.mark(latest.Head)
}
