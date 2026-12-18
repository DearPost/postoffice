package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// The allocator hands out whole blocks of the area. Its free-space index is
// the cache_free table: one row per maximal free run, indexed by offset for
// coalescing and by (len, off) for best fit. Allocation and freeing run
// inside the writer transaction that changes the items they belong to, so
// the index and the item metadata always commit together.
//
// Strategy: best fit from the tail of the smallest run that holds the whole
// body (the run's offset, its primary key, stays put); otherwise gather the
// largest runs until the body fits. Every item leaves the cache within 7
// days, so fragmentation cannot build up beyond one week of traffic, and a
// body may span as many runs as it has blocks, so a fragmented area still
// takes an envelope while enough blocks are free.

var errNoSpace = errors.New("store: not enough free blocks")

// allocate takes need bytes, a multiple of blockSize, from the free index.
func (w *wtx) allocate(need int64) ([]extent, error) {
	if need <= 0 || need%blockSize != 0 {
		return nil, fmt.Errorf("store: bad allocation size %d", need)
	}
	var off, l int64
	err := w.row(w.s.ws.freeBestFit, need).Scan(&off, &l)
	if err == nil {
		e, err := w.takeTail(off, l, need)
		if err != nil {
			return nil, err
		}
		return []extent{e}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// No single run is large enough: gather the largest ones. None of them
	// holds need on its own, so at most need/blockSize runs are read.
	rows, err := w.query(w.s.ws.freeLargest, need/blockSize)
	if err != nil {
		return nil, err
	}
	var picks []extent
	var sum int64
	for rows.Next() {
		var e extent
		if err := rows.Scan(&e.off, &e.len); err != nil {
			rows.Close()
			return nil, err
		}
		picks = append(picks, e)
		if sum += e.len; sum >= need {
			break
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if sum < need {
		return nil, errNoSpace
	}
	out := make([]extent, 0, len(picks))
	left := need
	for _, p := range picks {
		if p.len <= left {
			if _, err := w.exec(w.s.ws.freeDelete, p.off); err != nil {
				return nil, err
			}
			out = append(out, p)
			left -= p.len
			continue
		}
		e, err := w.takeTail(p.off, p.len, left)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		left = 0
	}
	return out, nil
}

// takeTail cuts need bytes from the end of the free run at off.
func (w *wtx) takeTail(off, l, need int64) (extent, error) {
	if l == need {
		_, err := w.exec(w.s.ws.freeDelete, off)
		return extent{off, l}, err
	}
	_, err := w.exec(w.s.ws.freeSetLen, l-need, off)
	return extent{off + l - need, need}, err
}

// errDoubleFree means a range was freed that the index already lists as
// free. It is a bug; refusing keeps the index from going wrong.
var errDoubleFree = errors.New("store: range is already free")

// free returns a range to the index, merging it with free neighbours. The
// part beyond the area target (after the operator shrank the cache) is not
// returned: it will be cut off the file.
func (w *wtx) free(e extent) error {
	if e.off < areaHeader {
		return fmt.Errorf("store: free of header range %d+%d", e.off, e.len)
	}
	if e.end() > w.s.target {
		e.len = w.s.target - e.off
	}
	if e.len <= 0 {
		return nil
	}
	// The last free run that starts before the end of e must end at or
	// before e.off; anything else overlaps e.
	var poff, plen int64
	err := w.row(w.s.ws.freePrev, e.end()).Scan(&poff, &plen)
	hasPrev := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if hasPrev && (poff >= e.off || poff+plen > e.off) {
		return errDoubleFree
	}
	var nlen int64
	err = w.row(w.s.ws.freeAt, e.end()).Scan(&nlen)
	hasNext := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if hasNext {
		if _, err := w.exec(w.s.ws.freeDelete, e.end()); err != nil {
			return err
		}
		e.len += nlen
	}
	if hasPrev && poff+plen == e.off {
		_, err := w.exec(w.s.ws.freeSetLen, plen+e.len, poff)
		return err
	}
	_, err = w.exec(w.s.ws.freeInsert, e.off, e.len)
	if isConstraint(err) {
		return errDoubleFree
	}
	return err
}
