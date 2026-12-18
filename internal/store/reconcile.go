package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// openCache opens the area file and makes the metadata agree with it:
//
//   - A new area, or one that is not the area the metadata describes (the
//     file was deleted or replaced, or the database came back from a
//     backup, which never contains the cache), gets a new identity. Items
//     whose bodies were in the old area are marked lost, so their senders
//     get returns and send again.
//   - The file is grown to the configured size, or, if the operator shrank
//     it, kept until its tail is empty (see Maintain).
//   - Reservations of bodies that were being written when the process
//     stopped are deleted; resumable uploads stay, with what Sync recorded.
//   - Items whose extents overlap or lie outside the file are marked lost.
//   - The free index is rebuilt as the complement of the remaining extents
//     and the usage counters are recounted, so a crash at any point leaks
//     nothing. The charges of the fair shares, the space held back from
//     the cache-wide limits and the repeat tags are kept as they are
//     (charges.go, repeats.go): a restart frees no share early and forgets
//     no envelope.
//   - Rows that migrations left for the key to name (the charges of items
//     stored before charges existed, uploads finished before they were
//     named by keyed hashes) are converted once (keys.go).
//   - Rows written around the store are repaired first (repairForeign), and
//     the delivery order continues after the largest number in use, even
//     if the clock went back.
func (s *Store) openCache(ctx context.Context) error {
	target := s.opt.AreaBytes / blockSize * blockSize
	if target < MinAreaBytes {
		return fmt.Errorf("store: the envelope cache must be at least %d bytes, got %d", MinAreaBytes, s.opt.AreaBytes)
	}
	if err := s.loadHashKey(ctx); err != nil {
		return err
	}
	a := s.area
	return s.wtx(ctx, func(w *wtx) error {
		if err := w.repairForeign(); err != nil {
			return err
		}
		var metaID []byte
		err := w.tx.QueryRowContext(ctx, `SELECT value FROM cache_meta WHERE key = 'area_id'`).Scan(&metaID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		hid, hok, err := a.readHeader()
		if err != nil {
			return err
		}
		if !hok || metaID == nil || !bytes.Equal(hid[:], metaID) {
			if err := w.loseArea(); err != nil {
				return err
			}
			if err := a.truncate(0); err != nil {
				return err
			}
			if err := a.reserve(target); err != nil {
				return err
			}
			if err := a.writeHeader(); err != nil {
				return err
			}
			if _, err := w.tx.ExecContext(ctx, `INSERT OR REPLACE INTO cache_meta(key, value) VALUES ('area_id', ?)`, a.id[:]); err != nil {
				return err
			}
			s.size, s.target = target, target
			if err := w.reconcile(); err != nil {
				return err
			}
		} else {
			a.id = hid
			size, err := a.fileSize()
			if err != nil {
				return err
			}
			// Judge the extents against the file as it is, before growing
			// it: a body beyond a cut-off end is gone.
			s.size = size / blockSize * blockSize
			s.target = target
			if err := w.reconcile(); err != nil {
				return err
			}
			if err := a.reserve(max(s.size, target)); err != nil {
				return err
			}
			s.size = max(s.size, target)
		}
		s.target = target
		if err := w.rebuildFree(); err != nil {
			return err
		}
		if err := w.recount(); err != nil {
			return err
		}
		if err := w.chargeStored(); err != nil {
			return err
		}
		if err := w.convertFinishedUploads(); err != nil {
			return err
		}
		var lastRef int64
		if err := w.tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(ref), 0) FROM items`).Scan(&lastRef); err != nil {
			return err
		}
		s.refs.Store(lastRef)
		var persisted int64
		err = w.tx.QueryRowContext(ctx, `SELECT value FROM cache_meta WHERE key = 'persist_seq'`).Scan(&persisted)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		s.persisted.Store(persisted)
		last, err := w.maxSeq()
		if err != nil {
			return err
		}
		s.lastSeq = max(s.lastSeq, last)
		return w.shrinkFile()
	})
}

// maxSeq is the largest delivery order number in use.
func (w *wtx) maxSeq() (int64, error) {
	var n int64
	err := w.tx.QueryRowContext(w.ctx, `SELECT MAX(COALESCE((SELECT MAX(seq) FROM items), 0), COALESCE((SELECT MAX(seq) FROM item_pending), 0))`).Scan(&n)
	return n, err
}

// repairForeign makes rows that were written into items and item_pending
// around the store (before the guard of migration 0502 refused that) look
// like the store wrote them: it gives them a ref, a charge and a place in
// the delivery order, and deletes pending rows of no item. Without this
// such rows would never be delivered and would stop the sweep.
func (w *wtx) repairForeign() error {
	base, err := w.maxSeq()
	if err != nil {
		return err
	}
	base = max(base, time.Now().UnixNano())
	var n int64
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE items SET ref = (SELECT COALESCE(MAX(ref), 0) FROM items) + rowid WHERE ref IS NULL`, nil},
		{`UPDATE items SET charge = length(data) + ? WHERE charge <= 0 AND body_key IS NULL`, []any{inlineOverhead}},
		{`UPDATE items SET seq = ? + rowid WHERE state = 1 AND seq <= 0`, []any{base}},
		{`UPDATE item_pending SET seq = COALESCE((SELECT i.seq FROM items i WHERE i.kind = item_pending.kind AND i.address = item_pending.address AND i.id = item_pending.id), 0) WHERE seq <= 0`, nil},
		{`DELETE FROM item_pending WHERE NOT EXISTS (SELECT 1 FROM items i WHERE i.kind = item_pending.kind AND i.address = item_pending.address AND i.id = item_pending.id)`, nil},
	} {
		res, err := w.tx.ExecContext(w.ctx, q.sql, q.args...)
		if err != nil {
			return err
		}
		k, _ := res.RowsAffected()
		n += k
	}
	w.s.repaired.Add(n)
	return nil
}

// loseArea marks every item whose body was in the area lost and drops
// the resumable uploads, whose senders start them again.
func (w *wtx) loseArea() error {
	for _, q := range []string{
		`DELETE FROM cache_extents`,
		`DELETE FROM items WHERE state IN (0, 3)`,
		`DELETE FROM item_pending WHERE EXISTS (SELECT 1 FROM items i WHERE i.kind = item_pending.kind AND i.address = item_pending.address AND i.id = item_pending.id AND i.body_key IS NOT NULL)`,
		`UPDATE items SET state = 2 WHERE body_key IS NOT NULL`,
	} {
		if _, err := w.tx.ExecContext(w.ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// reconcile deletes unfinished reservations and marks items lost whose
// extents are inconsistent with the area.
func (w *wtx) reconcile() error {
	ctx := w.ctx
	for _, q := range []string{
		`DELETE FROM cache_extents WHERE ref IN (SELECT ref FROM items WHERE state = 0)`,
		`DELETE FROM items WHERE state = 0`,
		`DELETE FROM cache_extents WHERE ref NOT IN (SELECT ref FROM items WHERE state IN (1, 3))`,
	} {
		if _, err := w.tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	bad := map[int64]bool{}
	rows, err := w.tx.QueryContext(ctx, `SELECT off, len, ref FROM cache_extents ORDER BY off`)
	if err != nil {
		return err
	}
	prevEnd, prevRef := int64(areaHeader), int64(0)
	for rows.Next() {
		var e extent
		var ref int64
		if err := rows.Scan(&e.off, &e.len, &ref); err != nil {
			rows.Close()
			return err
		}
		switch {
		case e.off < areaHeader || e.len <= 0 || e.off%blockSize != 0 || e.len%blockSize != 0 || e.end() > w.s.size:
			bad[ref] = true
		case e.off < prevEnd:
			bad[ref], bad[prevRef] = true, true
		}
		if e.end() > prevEnd {
			prevEnd, prevRef = e.end(), ref
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	// Every area-backed item must have extents for its whole sealed body.
	rows, err = w.tx.QueryContext(ctx, `SELECT i.ref, i.size, i.seal, COALESCE(SUM(e.len), 0) FROM items i
		LEFT JOIN cache_extents e ON e.ref = i.ref
		WHERE i.state IN (1, 3) AND i.body_key IS NOT NULL GROUP BY i.ref`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var ref, size, have int64
		var seal int
		if err := rows.Scan(&ref, &size, &seal, &have); err != nil {
			rows.Close()
			return err
		}
		if (seal != sealV1 && seal != sealV2) || have < sealedLenV(seal, size) {
			bad[ref] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for ref := range bad {
		var m itemMeta
		err := scanMeta(w.row(w.s.ws.itemByRef, ref), &m)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if m.state == stateUploading {
			// The sender starts it again. The free index and the usage
			// counters are rebuilt after this.
			if _, err := w.exec(w.s.ws.extentsDelete, ref); err != nil {
				return err
			}
			if _, err := w.exec(w.s.ws.itemDelete, ref); err != nil {
				return err
			}
			continue
		}
		if err := w.markLost(m); err != nil {
			return err
		}
	}
	// Nobody reads yet: what markLost freed is simply not in use.
	w.freed = nil
	return nil
}

// rebuildFree makes the free index the complement of the extents in use,
// within the area target.
func (w *wtx) rebuildFree() error {
	ctx := w.ctx
	if _, err := w.tx.ExecContext(ctx, `DELETE FROM cache_free`); err != nil {
		return err
	}
	limit := w.s.target
	rows, err := w.tx.QueryContext(ctx, `SELECT off, len FROM cache_extents ORDER BY off`)
	if err != nil {
		return err
	}
	var gaps []extent
	at := int64(areaHeader)
	for rows.Next() {
		var e extent
		if err := rows.Scan(&e.off, &e.len); err != nil {
			rows.Close()
			return err
		}
		if e.off > at && at < limit {
			gaps = append(gaps, extent{at, min(e.off, limit) - at})
		}
		at = max(at, e.end())
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if at < limit {
		gaps = append(gaps, extent{at, limit - at})
	}
	for _, g := range gaps {
		if _, err := w.exec(w.s.ws.freeInsert, g.off, g.len); err != nil {
			return err
		}
	}
	return nil
}

// recount rebuilds the usage counters from the items: what is stored, and
// the reservations of uploads not accepted yet (see occupancyKeys and
// reservationKeys); the totals of the repeat tags per class from the
// counts per party (repeats.go); and the live parties per class. The charges and the held space are not
// counters of what is stored; they stay as they are.
func (w *wtx) recount() error {
	for _, q := range []string{
		`DELETE FROM cache_usage`,
		`INSERT INTO cache_usage(key, bytes, items) SELECT '*', SUM(charge), COUNT(*) FROM items WHERE body_key IS NOT NULL HAVING COUNT(*) > 0`,
		`INSERT INTO cache_usage(key, bytes, items) SELECT 's:' || sender, SUM(charge), COUNT(*) FROM items WHERE body_key IS NOT NULL AND state IN (0, 3) AND sender <> '' AND remote = 0 GROUP BY sender`,
		`INSERT INTO cache_usage(key, bytes, items) SELECT 'd:' || sender_domain, SUM(charge), COUNT(*) FROM items WHERE body_key IS NOT NULL AND state IN (0, 3) AND sender_domain <> '' GROUP BY sender_domain`,
		`INSERT INTO cache_usage(key, bytes, items) SELECT 'r', SUM(charge), COUNT(*) FROM items WHERE body_key IS NOT NULL AND remote = 1 HAVING COUNT(*) > 0`,
		`INSERT INTO cache_usage(key, bytes, items) SELECT 'i', SUM(charge), COUNT(*) FROM items WHERE body_key IS NULL AND kind <> 'envelope' HAVING COUNT(*) > 0`,
		`INSERT INTO cache_usage(key, bytes, items) SELECT 'l', SUM(charge), COUNT(*) FROM items WHERE body_key IS NULL AND kind = 'envelope' HAVING COUNT(*) > 0`,
		`INSERT INTO cache_usage(key, bytes, items) SELECT 't:' || char(class), 0, SUM(tags) FROM cache_repeat_parties GROUP BY class HAVING SUM(tags) > 0`,
		`INSERT INTO cache_usage(key, bytes, items) SELECT 'a:' || CAST(substr(party, 1, 1) AS TEXT), 0, COUNT(*) FROM cache_live GROUP BY substr(party, 1, 1)`,
	} {
		if _, err := w.tx.ExecContext(w.ctx, q); err != nil {
			return err
		}
	}
	// The reservations of senders of other post offices count in their
	// buckets, which only the key names.
	rows, err := w.tx.QueryContext(w.ctx, `SELECT sender, sender_domain, SUM(charge), COUNT(*) FROM items
		WHERE body_key IS NOT NULL AND state IN (0, 3) AND sender <> '' AND remote = 1 GROUP BY sender, sender_domain`)
	if err != nil {
		return err
	}
	type usage struct{ bytes, items int64 }
	buckets := map[string]usage{}
	for rows.Next() {
		var sender, domain string
		var u usage
		if err := rows.Scan(&sender, &domain, &u.bytes, &u.items); err != nil {
			rows.Close()
			return err
		}
		_, k := w.s.shareOf(sender, domain, true)
		b := buckets[k]
		buckets[k] = usage{b.bytes + u.bytes, b.items + u.items}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for k, u := range buckets {
		if _, err := w.tx.ExecContext(w.ctx, `INSERT INTO cache_usage(key, bytes, items) VALUES (?, ?, ?)`, k, u.bytes, u.items); err != nil {
			return err
		}
	}
	return nil
}

func isConstraint(err error) bool {
	return err != nil && strings.Contains(err.Error(), "constraint failed")
}
