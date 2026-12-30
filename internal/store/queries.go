package store

import (
	"context"
	"database/sql"
	"fmt"
)

// Hot queries are prepared once per pool. Every query here is checked with
// EXPLAIN QUERY PLAN in the tests: none may scan a whole table.
//
// The database keeps no statistics (no ANALYZE, no PRAGMA optimize), so a
// plan depends on the schema alone and is the one the tests saw. With them
// it would follow the sample: taken in a quiet hour, when few letters wait,
// they make SQLite scan items and the free index from then on.

type writerStmts struct {
	usageGet, usageAdd, usageSub, usageDrop                   *sql.Stmt
	freeBestFit, freeLargest, freePrev, freeAt                *sql.Stmt
	freeInsert, freeDelete, freeSetLen                        *sql.Stmt
	extentInsert, extentsOf, extentsDelete                    *sql.Stmt
	itemByKey, itemByRef, itemInsert, itemDelete              *sql.Stmt
	itemAcked, itemMarkLost, itemDeleteKey, devicesOfAddress  *sql.Stmt
	homeOf                                                    *sql.Stmt
	pendingAddrOf                                             *sql.Stmt
	outboxInsert, outboxDelete, outboxExpire                  *sql.Stmt
	outboxDomainQueue, outboxNextOfDomain, uploadsDoneExpire  *sql.Stmt
	uploadDoneInsert                                          *sql.Stmt
	pendingInsert, pendingDelete, pendingAny, pendingDropItem *sql.Stmt
	pendingSkip                                               *sql.Stmt
	noticeMark, noticeTakeOver, noticeQueue, noticePassed     *sql.Stmt
	noticeSettled, pendingSeqOf                               *sql.Stmt
	pendingOfDevice, pendingDeviceDelete                      *sql.Stmt
	expiredBatch, lostBatch, writingRefs, uploadsExpired      *sql.Stmt
	chargeAdd, chargeSum, chargeWalk, chargeExpire            *sql.Stmt
	heldAdd, heldSum, heldExpire                              *sql.Stmt
	repeatGet, repeatInsert, repeatSetUntil, repeatExpire     *sql.Stmt
	repeatPartyAdd, repeatPartyDrop, repeatPartyGet           *sql.Stmt
	repeatClassAdd, repeatLargest, repeatEvictParty           *sql.Stmt
	extentLastBefore, extentFrom                              *sql.Stmt
	liveGet, liveExtend, liveInsert, liveExpire               *sql.Stmt
	persistSeqSet, pinInsert                                  *sql.Stmt
}

type readerStmts struct {
	pendingPage, itemBody, extentsOf, usageGet *sql.Stmt
	itemOfDevice, itemState                    *sql.Stmt
	outboxDomainsDue, outboxDueOfDomain        *sql.Stmt
	itemByKeyR                                 *sql.Stmt
	freeLargest                                *sql.Stmt
	record, deviceAddress, isBlocked           *sql.Stmt
	noticesDue                                 *sql.Stmt
	personOf, homeOf, leftPointer              *sql.Stmt
	oneTimeCount, oldEmailOf                   *sql.Stmt
	chargeSum, heldSum                         *sql.Stmt
	repeatGet, uploadDone                      *sql.Stmt
	chargeWalk, liveGet, persistSeq            *sql.Stmt
	freeFit, freeRuns, uploadOf                *sql.Stmt
}

type stmtDef struct {
	name string
	p    **sql.Stmt
	sql  string
}

// itemCols are the columns that describe an item without its body.
const itemCols = `ref, kind, id, address, sender, sender_domain, size, charge, expires, acked_any, state, body_key IS NULL, remote, seal, written`

func (w *writerStmts) defs() []stmtDef {
	return []stmtDef{
		{"usageGet", &w.usageGet, `SELECT bytes, items FROM cache_usage WHERE key = ?`},
		{"usageAdd", &w.usageAdd, `INSERT INTO cache_usage(key, bytes, items) VALUES (?, ?, 1)
			ON CONFLICT(key) DO UPDATE SET bytes = bytes + excluded.bytes, items = items + 1`},
		{"usageSub", &w.usageSub, `UPDATE cache_usage SET bytes = bytes - ?, items = items - 1 WHERE key = ?`},
		{"usageDrop", &w.usageDrop, `DELETE FROM cache_usage WHERE key = ? AND items <= 0`},

		{"freeBestFit", &w.freeBestFit, `SELECT off, len FROM cache_free WHERE len >= ? ORDER BY len, off LIMIT 1`},
		{"freeLargest", &w.freeLargest, `SELECT off, len FROM cache_free ORDER BY len DESC, off DESC LIMIT ?`},
		{"freePrev", &w.freePrev, `SELECT off, len FROM cache_free WHERE off < ? ORDER BY off DESC LIMIT 1`},
		{"freeAt", &w.freeAt, `SELECT len FROM cache_free WHERE off = ?`},
		{"freeInsert", &w.freeInsert, `INSERT INTO cache_free(off, len) VALUES (?, ?)`},
		{"freeDelete", &w.freeDelete, `DELETE FROM cache_free WHERE off = ?`},
		{"freeSetLen", &w.freeSetLen, `UPDATE cache_free SET len = ? WHERE off = ?`},

		{"extentInsert", &w.extentInsert, `INSERT INTO cache_extents(off, len, ref, idx) VALUES (?, ?, ?, ?)`},
		{"extentsOf", &w.extentsOf, `SELECT off, len FROM cache_extents WHERE ref = ? ORDER BY idx`},
		{"extentsDelete", &w.extentsDelete, `DELETE FROM cache_extents WHERE ref = ?`},
		{"extentLastBefore", &w.extentLastBefore, `SELECT off, len FROM cache_extents WHERE off < ? ORDER BY off DESC LIMIT 1`},
		{"extentFrom", &w.extentFrom, `SELECT off FROM cache_extents WHERE off >= ? LIMIT 1`},

		{"itemByKey", &w.itemByKey, `SELECT ` + itemCols + ` FROM items WHERE kind = ? AND address = ? AND id = ?`},
		{"itemByRef", &w.itemByRef, `SELECT ` + itemCols + ` FROM items WHERE ref = ?`},
		{"itemInsert", &w.itemInsert, `INSERT INTO items(kind, id, address, sender, sender_domain, size, charge, expires, data, body_key, ref, seq, state, seal, remote, written, notice)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`},
		{"itemDelete", &w.itemDelete, `DELETE FROM items WHERE ref = ?`},
		{"itemAcked", &w.itemAcked, `UPDATE items SET acked_any = 1, notice = CASE kind WHEN 'envelope' THEN 0 ELSE notice END WHERE kind = ? AND address = ? AND id = ?`},
		{"itemMarkLost", &w.itemMarkLost, `UPDATE items SET state = 2, notice = 0 WHERE ref = ?`},
		{"itemDeleteKey", &w.itemDeleteKey, `DELETE FROM items WHERE kind = ? AND address = ? AND id = ?`},
		{"devicesOfAddress", &w.devicesOfAddress, `SELECT d.device_id FROM addresses a LEFT JOIN devices d ON d.address = a.address WHERE a.address = ?`},
		{"homeOf", &w.homeOf, homeSQL},
		{"outboxInsert", &w.outboxInsert, `INSERT INTO outbox_returns(envelope_id, sender, domain, reason, next_try, expires) VALUES (?, ?, ?, ?, ?, ?)`},
		{"outboxDelete", &w.outboxDelete, `DELETE FROM outbox_returns WHERE ref = ?`},
		{"outboxExpire", &w.outboxExpire, `DELETE FROM outbox_returns WHERE rowid IN (SELECT rowid FROM outbox_returns WHERE expires <= ? ORDER BY expires LIMIT ?)`},
		{"outboxDomainQueue", &w.outboxDomainQueue, `INSERT INTO outbox_domains(domain, next_try) VALUES (?, ?)
			ON CONFLICT(domain) DO UPDATE SET next_try = CASE WHEN failures > 0 THEN next_try ELSE MIN(next_try, excluded.next_try) END`},
		{"outboxNextOfDomain", &w.outboxNextOfDomain, `SELECT MIN(next_try) FROM outbox_returns WHERE domain = ?`},
		{"uploadsDoneExpire", &w.uploadsDoneExpire, `DELETE FROM uploads_finished WHERE tag IN
			(SELECT tag FROM uploads_finished WHERE expires <= ? ORDER BY expires LIMIT ?)`},
		{"uploadDoneInsert", &w.uploadDoneInsert, `INSERT INTO uploads_finished(tag, expires) VALUES (?, ?)
			ON CONFLICT(tag) DO UPDATE SET expires = MAX(expires, excluded.expires)`},

		{"pendingInsert", &w.pendingInsert, `INSERT OR IGNORE INTO item_pending(kind, address, id, device_id, seq) VALUES (?, ?, ?, ?, ?)`},
		// Named, because SQLite would walk every letter that waits here by
		// its kind alone (TestQueriesUseIndexes).
		{"pendingAddrOf", &w.pendingAddrOf, `SELECT address FROM item_pending INDEXED BY item_pending_device_key WHERE device_id = ? AND kind = ? AND id = ?`},
		{"pendingDelete", &w.pendingDelete, `DELETE FROM item_pending WHERE kind = ? AND address = ? AND id = ? AND device_id = ?`},
		{"pendingAny", &w.pendingAny, `SELECT 1 FROM item_pending WHERE kind = ? AND address = ? AND id = ? LIMIT 1`},
		{"pendingDropItem", &w.pendingDropItem, `DELETE FROM item_pending WHERE kind = ? AND address = ? AND id = ?`},
		{"pendingOfDevice", &w.pendingOfDevice, `SELECT kind, address, id FROM item_pending WHERE device_id = ?`},
		{"pendingDeviceDelete", &w.pendingDeviceDelete, `DELETE FROM item_pending WHERE device_id = ?`},

		// Notices (notices.go). An address has at most one announced
		// envelope and a few announced warnings.
		{"noticeMark", &w.noticeMark, `UPDATE items SET notice = CASE WHEN state = 1 AND NOT ? AND expires > ? AND (kind != 'envelope' OR acked_any = 0) THEN -1 ELSE 0 END
			WHERE kind = ? AND address = ? AND id = ? AND notice = ? RETURNING notice`},
		{"noticeTakeOver", &w.noticeTakeOver, `UPDATE items SET notice = 0 WHERE address = ? AND notice < 0 AND +kind = 'envelope' AND id != ?`},
		{"noticeQueue", &w.noticeQueue, `INSERT INTO push_outbox(device_id, due, gen, notice)
			SELECT p.device_id, 0, 1, ? FROM item_pending p JOIN push_handles h ON h.device_id = p.device_id WHERE p.kind = ? AND p.address = ? AND p.id = ?
			ON CONFLICT(device_id) DO UPDATE SET gen = gen + 1, notice = notice | excluded.notice, since = 0`},
		{"pendingSkip", &w.pendingSkip, `SELECT seq FROM item_pending WHERE device_id = ? AND seq >= ? ORDER BY seq LIMIT 1 OFFSET ?`},
		{"noticePassed", &w.noticePassed, `UPDATE items SET notice = 0 WHERE notice != 0 AND (kind, address, id) IN
			(SELECT kind, address, id FROM item_pending WHERE device_id = ? AND seq >= ? AND seq < ? AND kind = 'envelope')`},
		{"noticeSettled", &w.noticeSettled, `UPDATE items SET notice = 0 WHERE kind = ? AND address = ? AND notice != 0`},
		{"pendingSeqOf", &w.pendingSeqOf, `SELECT seq FROM item_pending WHERE device_id = ? AND kind = ? AND id = ?`},

		{"expiredBatch", &w.expiredBatch, `SELECT ` + itemCols + ` FROM items WHERE expires <= ? AND state = 1 ORDER BY expires LIMIT ?`},
		{"writingRefs", &w.writingRefs, `SELECT ref FROM items WHERE state <> 1 AND state = 0`},
		{"lostBatch", &w.lostBatch, `SELECT ` + itemCols + ` FROM items WHERE state <> 1 AND state = 2 LIMIT ?`},
		{"uploadsExpired", &w.uploadsExpired, `SELECT ` + itemCols + ` FROM items WHERE state = 3 AND expires <= ? ORDER BY expires LIMIT ?`},

		// A party has at most one bucket per hour of the longest expiry
		// (7 days): a sum or a walk reads at most about 170 rows.
		{"chargeAdd", &w.chargeAdd, `INSERT INTO cache_charges(party, until, bytes, items) VALUES (?, ?, ?, ?)
			ON CONFLICT(party, until) DO UPDATE SET bytes = bytes + excluded.bytes, items = items + excluded.items`},
		{"chargeSum", &w.chargeSum, `SELECT COALESCE(SUM(bytes), 0), COALESCE(SUM(items), 0) FROM cache_charges WHERE party = ? AND until > ?`},
		{"chargeWalk", &w.chargeWalk, `SELECT until, bytes FROM cache_charges WHERE party = ? AND until > ? ORDER BY until`},
		{"chargeExpire", &w.chargeExpire, `DELETE FROM cache_charges WHERE (party, until) IN
			(SELECT party, until FROM cache_charges WHERE until <= ? ORDER BY until LIMIT ?)`},
		{"heldAdd", &w.heldAdd, `INSERT INTO cache_held(scope, until, bytes) VALUES (?, ?, ?)
			ON CONFLICT(scope, until) DO UPDATE SET bytes = bytes + excluded.bytes`},
		{"heldSum", &w.heldSum, `SELECT COALESCE(SUM(bytes), 0) FROM cache_held WHERE scope = ? AND until > ?`},
		{"heldExpire", &w.heldExpire, `DELETE FROM cache_held WHERE until <= ?`},

		{"repeatGet", &w.repeatGet, `SELECT until FROM cache_repeats WHERE tag = ?`},
		{"repeatInsert", &w.repeatInsert, `INSERT INTO cache_repeats(tag, party, until) VALUES (?, ?, ?)`},
		{"repeatSetUntil", &w.repeatSetUntil, `UPDATE cache_repeats SET until = ? WHERE tag = ?`},
		{"repeatPartyAdd", &w.repeatPartyAdd, `INSERT INTO cache_repeat_parties(party, class, tags) VALUES (?, ?, ?)
			ON CONFLICT(party) DO UPDATE SET tags = tags + excluded.tags`},
		{"repeatPartyDrop", &w.repeatPartyDrop, `DELETE FROM cache_repeat_parties WHERE party = ? AND tags <= 0`},
		{"repeatPartyGet", &w.repeatPartyGet, `SELECT tags FROM cache_repeat_parties WHERE party = ?`},
		{"repeatClassAdd", &w.repeatClassAdd, `INSERT INTO cache_usage(key, bytes, items) VALUES (?, 0, ?)
			ON CONFLICT(key) DO UPDATE SET items = items + excluded.items`},
		{"repeatLargest", &w.repeatLargest, `SELECT party, tags FROM cache_repeat_parties WHERE class = ? ORDER BY tags DESC LIMIT 2`},
		{"repeatEvictParty", &w.repeatEvictParty, `DELETE FROM cache_repeats WHERE tag IN
			(SELECT tag FROM cache_repeats WHERE party = ? ORDER BY until LIMIT ?)`},
		{"repeatExpire", &w.repeatExpire, `DELETE FROM cache_repeats WHERE tag IN
			(SELECT tag FROM cache_repeats WHERE until <= ? ORDER BY until LIMIT ?) RETURNING party`},

		{"liveGet", &w.liveGet, `SELECT until FROM cache_live WHERE party = ?`},
		{"liveExtend", &w.liveExtend, `UPDATE cache_live SET until = MAX(until, ?) WHERE party = ?`},
		{"liveInsert", &w.liveInsert, `INSERT INTO cache_live(party, until) VALUES (?, ?)`},
		{"liveExpire", &w.liveExpire, `DELETE FROM cache_live WHERE party IN
			(SELECT party FROM cache_live WHERE until <= ? ORDER BY until LIMIT ?) RETURNING party`},
		{"pinInsert", &w.pinInsert, `INSERT OR IGNORE INTO domain_keys(domain, fingerprint, first_seen) VALUES (?, ?, ?)`},
		{"persistSeqSet", &w.persistSeqSet, `INSERT INTO cache_meta(key, value) VALUES ('persist_seq', ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`},
	}
}

func (r *readerStmts) defs() []stmtDef {
	return []stmtDef{
		{"pendingPage", &r.pendingPage, `SELECT p.seq, i.ref, i.kind, i.id, i.address, i.sender, i.size, i.expires, i.meta
			FROM item_pending p JOIN items i ON i.kind = p.kind AND i.address = p.address AND i.id = p.id
			WHERE p.device_id = ? AND p.seq > ? ORDER BY p.seq LIMIT ?`},
		{"itemBody", &r.itemBody, `SELECT state, body_key, data, size, kind, id, seal FROM items WHERE ref = ?`},
		// CROSS JOIN: from the device's row to the item, never the other way.
		{"itemOfDevice", &r.itemOfDevice, `SELECT i.ref, i.state, i.body_key, i.data, i.size, i.seal
			FROM item_pending p INDEXED BY item_pending_device_key CROSS JOIN items i ON i.kind = p.kind AND i.address = p.address AND i.id = p.id
			WHERE p.device_id = ? AND p.kind = ? AND p.id = ?`},
		{"itemState", &r.itemState, `SELECT state FROM items WHERE ref = ?`},
		{"itemByKeyR", &r.itemByKeyR, `SELECT ` + itemCols + ` FROM items WHERE kind = ? AND address = ? AND id = ?`},
		{"outboxDomainsDue", &r.outboxDomainsDue, `SELECT domain FROM outbox_domains WHERE next_try <= ? ORDER BY next_try LIMIT ?`},
		{"outboxDueOfDomain", &r.outboxDueOfDomain, `SELECT ref, envelope_id, sender, domain, reason, attempts FROM outbox_returns
			WHERE domain = ? AND next_try <= ? ORDER BY next_try LIMIT ?`},
		{"extentsOf", &r.extentsOf, `SELECT off, len FROM cache_extents WHERE ref = ? ORDER BY idx`},
		{"usageGetR", &r.usageGet, `SELECT bytes, items FROM cache_usage WHERE key = ?`},
		{"freeLargestR", &r.freeLargest, `SELECT len FROM cache_free ORDER BY len DESC LIMIT 1`},
		{"record", &r.record, `SELECT record, version, person, left_at FROM addresses WHERE address = ?`},
		{"personOf", &r.personOf, `SELECT person FROM addresses WHERE address = ? AND person != ''`},
		{"homeOfR", &r.homeOf, homeSQL},
		{"leftPointer", &r.leftPointer, `SELECT pointer, show FROM address_left WHERE address = ?`},
		{"deviceAddress", &r.deviceAddress, `SELECT address FROM devices WHERE device_id = ?`},
		{"isBlocked", &r.isBlocked, `SELECT 1 FROM blocks WHERE address = ? AND sender_hash = ?`},
		{"noticesDue", &r.noticesDue, `SELECT kind, address, id, sender, notice FROM items WHERE notice > 0 AND notice <= ? ORDER BY notice LIMIT ?`},
		{"oldEmailOf", &r.oldEmailOf, `SELECT COALESCE(SUM(size), 0) FROM items WHERE kind = 'envelope' AND address = ? AND sender = '' AND state = 1`},
		{"oneTimeCount", &r.oneTimeCount, `SELECT COUNT(*) FROM prekeys WHERE device_id = ? AND kind = 'one-time'`},
		{"chargeSumR", &r.chargeSum, `SELECT COALESCE(SUM(bytes), 0), COALESCE(SUM(items), 0) FROM cache_charges WHERE party = ? AND until > ?`},
		{"heldSumR", &r.heldSum, `SELECT COALESCE(SUM(bytes), 0) FROM cache_held WHERE scope = ? AND until > ?`},
		{"repeatGetR", &r.repeatGet, `SELECT 1 FROM cache_repeats WHERE tag = ? AND until > ?`},
		{"uploadDoneR", &r.uploadDone, `SELECT expires FROM uploads_finished WHERE tag = ? AND expires > ?`},
		{"chargeWalkR", &r.chargeWalk, `SELECT until, bytes FROM cache_charges WHERE party = ? AND until > ? ORDER BY until`},
		{"liveGetR", &r.liveGet, `SELECT until FROM cache_live WHERE party = ?`},
		{"persistSeqR", &r.persistSeq, `SELECT value FROM cache_meta WHERE key = 'persist_seq'`},
		// The allocator in memory walks these until it has its blocks:
		// every run it passes over holds a reservation in memory, so it
		// reads at most one row more than there are reservations, or
		// than the blocks it needs (reserve.go).
		{"freeFitR", &r.freeFit, `SELECT off, len FROM cache_free WHERE len >= ? ORDER BY len, off`},
		{"freeRunsR", &r.freeRuns, `SELECT off, len FROM cache_free ORDER BY len DESC, off DESC LIMIT ?`},
		{"uploadOfR", &r.uploadOf, `SELECT kind, address, id, state, sender, sender_domain, remote, size, written, expires, body_key, data FROM items WHERE ref = ?`},
	}
}

func prepareAll(ctx context.Context, db *sql.DB, defs []stmtDef) error {
	for _, d := range defs {
		st, err := db.PrepareContext(ctx, d.sql)
		if err != nil {
			return fmt.Errorf("store: prepare %s: %w", d.name, err)
		}
		*d.p = st
	}
	return nil
}

func closeAll(defs []stmtDef) {
	for _, d := range defs {
		if *d.p != nil {
			(*d.p).Close()
		}
	}
}
