package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
)

// The one-time prekey stock of a device (PROTOCOL.md, sections 6.3 and
// 9.10). One-time prekeys leave only by hand-out, lowest id first
// (ClaimPrekey), by a stock replace, or with their device. Every prekey id
// a device sends must be at least its next_prekey_id, so the post office
// never takes an id twice and the one-time prekeys it holds are always the
// highest the device uploaded since its last replace.

// Errors of prekey requests that do not fit the stock: the request changes
// nothing.
var (
	ErrPrekeyIDLow     = errors.New("store: prekey id below the device's next prekey id")
	ErrPrekeyStockFull = errors.New("store: one-time prekey stock over the limit")
)

// maxPrekeyID keeps ids and the watermark within SQLite's integers; the
// protocol allows ids below 2^53.
const maxPrekeyID = 1<<53 - 1

var errPrekeyIDRange = errors.New("store: prekey id out of range")

// PrekeyStatus is what a post office tells a device about its stock.
type PrekeyStatus struct {
	OneTimeLeft int
	NextID      uint64 // next_prekey_id
}

// rowQuerier is what both *sql.DB and *sql.Tx offer for one row.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func prekeyStatusTx(ctx context.Context, q rowQuerier, deviceID []byte) (PrekeyStatus, error) {
	var st PrekeyStatus
	// The watermark is never below the ids held, even for prekeys stored
	// by a path that did not keep it.
	err := q.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM prekeys WHERE device_id = ? AND kind = 'one-time'),
		MAX(COALESCE((SELECT next_id FROM prekey_state WHERE device_id = ?), 0),
		    COALESCE((SELECT MAX(prekey_id) + 1 FROM prekeys WHERE device_id = ?), 0))`,
		deviceID, deviceID, deviceID).Scan(&st.OneTimeLeft, &st.NextID)
	return st, err
}

// PrekeyStatus returns the stock status of a device. The device deletes
// the prekeys that it says are gone, in time, so they must be.
func (s *Store) PrekeyStatus(ctx context.Context, deviceID []byte) (PrekeyStatus, error) {
	st, err := prekeyStatusTx(ctx, s.rdb, deviceID)
	if err == nil {
		err = s.wal.settled()
	}
	return st, err
}

func raiseNextIDTx(ctx context.Context, tx *sql.Tx, deviceID []byte, next uint64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO prekey_state(device_id, next_id) VALUES (?, ?)
		ON CONFLICT(device_id) DO UPDATE SET next_id = MAX(next_id, excluded.next_id)`, deviceID, next)
	return err
}

// admitPrekeysTx checks prekeys against their devices' watermarks and
// stock limit and raises the watermarks. It refuses the whole request.
func admitPrekeysTx(ctx context.Context, tx *sql.Tx, keys []Prekey, maxOneTime int) error {
	var devices [][]byte
	for _, k := range keys {
		known := false
		for _, d := range devices {
			known = known || bytes.Equal(d, k.DeviceID)
		}
		if !known {
			devices = append(devices, k.DeviceID)
		}
	}
	for _, dev := range devices {
		st, err := prekeyStatusTx(ctx, tx, dev)
		if err != nil {
			return err
		}
		next, oneTime := st.NextID, 0
		for _, k := range keys {
			if !bytes.Equal(k.DeviceID, dev) {
				continue
			}
			if k.PrekeyID > maxPrekeyID {
				return errPrekeyIDRange
			}
			if k.PrekeyID < st.NextID {
				return ErrPrekeyIDLow
			}
			next = max(next, k.PrekeyID+1)
			if k.Kind == "one-time" {
				oneTime++
			}
		}
		if st.OneTimeLeft+oneTime > maxOneTime {
			return ErrPrekeyStockFull
		}
		if err := raiseNextIDTx(ctx, tx, dev, next); err != nil {
			return err
		}
	}
	return nil
}

// insertPrekeysTx stores admitted prekeys. A new last-resort prekey leaves
// the device the newest two.
func insertPrekeysTx(ctx context.Context, tx *sql.Tx, keys []Prekey) error {
	for _, k := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO prekeys(device_id, prekey_id, kind, expires, data) VALUES (?, ?, ?, ?, ?)`,
			k.DeviceID, k.PrekeyID, k.Kind, k.Expires, k.Data); err != nil {
			return err
		}
		if k.Kind == "last-resort" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM prekeys WHERE device_id = ? AND kind = 'last-resort' AND prekey_id NOT IN
				(SELECT prekey_id FROM prekeys WHERE device_id = ? AND kind = 'last-resort' ORDER BY prekey_id DESC LIMIT 2)`, k.DeviceID, k.DeviceID); err != nil {
				return err
			}
		}
	}
	return nil
}

// UploadPrekeys adds prekeys of one device, all or none, and returns its
// stock status read in the same transaction. With no prekeys it only
// returns the status.
func (s *Store) UploadPrekeys(ctx context.Context, deviceID []byte, keys []Prekey, maxOneTime int) (PrekeyStatus, error) {
	if len(keys) == 0 {
		return s.PrekeyStatus(ctx, deviceID)
	}
	var st PrekeyStatus
	err := s.sharedTx(ctx, func(w *wtx) error {
		tx := w.tx
		for _, k := range keys {
			if !bytes.Equal(k.DeviceID, deviceID) {
				return errors.New("store: prekey of another device")
			}
		}
		if err := admitPrekeysTx(ctx, tx, keys, maxOneTime); err != nil {
			return err
		}
		if err := insertPrekeysTx(ctx, tx, keys); err != nil {
			return err
		}
		var err error
		st, err = prekeyStatusTx(ctx, tx, deviceID)
		return err
	})
	return st, err
}

// DeleteOneTimePrekeys deletes the one-time prekeys of every device, for a
// database restored from a backup, a snapshot or a copy: those handed out
// after the copy was made would otherwise go out a second time.
func (s *Store) DeleteOneTimePrekeys(ctx context.Context) (int64, error) {
	res, err := s.execW(ctx, `DELETE FROM prekeys WHERE kind = 'one-time'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RepeatedReplace reports whether bodyHash is the hash of the last stock
// replace applied for the device, and then its current status.
func (s *Store) RepeatedReplace(ctx context.Context, deviceID, bodyHash []byte) (PrekeyStatus, bool, error) {
	tx, err := s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PrekeyStatus{}, false, err
	}
	defer tx.Rollback()
	if repeat, err := lastReplaceIs(ctx, tx, deviceID, bodyHash); err != nil || !repeat {
		return PrekeyStatus{}, false, err
	}
	st, err := prekeyStatusTx(ctx, tx, deviceID)
	if err == nil {
		err = s.wal.settled()
	}
	return st, err == nil, err
}

func lastReplaceIs(ctx context.Context, tx *sql.Tx, deviceID, bodyHash []byte) (bool, error) {
	var h []byte
	err := tx.QueryRowContext(ctx, `SELECT replace_hash FROM prekey_state WHERE device_id = ?`, deviceID).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && len(h) > 0 && bytes.Equal(h, bodyHash), err
}

// ReplacePrekeys replaces the whole one-time stock of a device with the
// one-time prekeys in keys, and adds its last-resort prekey, in one
// transaction: every one-time prekey held before is gone, or nothing
// changed. A replace whose bodyHash is that of the last one applied changes
// nothing and reports repeat. It returns the status after the change.
func (s *Store) ReplacePrekeys(ctx context.Context, deviceID, bodyHash []byte, keys []Prekey, maxOneTime int) (st PrekeyStatus, repeat bool, err error) {
	err = s.sharedTx(ctx, func(w *wtx) error {
		tx := w.tx
		if repeat, err = lastReplaceIs(ctx, tx, deviceID, bodyHash); err != nil {
			return err
		}
		if !repeat {
			before, err := prekeyStatusTx(ctx, tx, deviceID)
			if err != nil {
				return err
			}
			next, oneTime := before.NextID, 0
			for _, k := range keys {
				switch {
				case !bytes.Equal(k.DeviceID, deviceID):
					return errors.New("store: prekey of another device")
				case k.PrekeyID > maxPrekeyID:
					return errPrekeyIDRange
				case k.PrekeyID < before.NextID:
					return ErrPrekeyIDLow
				}
				next = max(next, k.PrekeyID+1)
				if k.Kind == "one-time" {
					oneTime++
				}
			}
			if oneTime == 0 || oneTime > maxOneTime {
				return ErrPrekeyStockFull
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM prekeys WHERE device_id = ? AND kind = 'one-time'`, deviceID); err != nil {
				return err
			}
			if err := insertPrekeysTx(ctx, tx, keys); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO prekey_state(device_id, next_id, replace_hash) VALUES (?, ?, ?)
				ON CONFLICT(device_id) DO UPDATE SET next_id = MAX(next_id, excluded.next_id), replace_hash = excluded.replace_hash`,
				deviceID, next, bodyHash); err != nil {
				return err
			}
		}
		st, err = prekeyStatusTx(ctx, tx, deviceID)
		return err
	})
	return st, repeat, err
}
