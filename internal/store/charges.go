package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Admission without a pickup signal (PROTOCOL.md, sections 8.3 and 13.4).
//
// Nothing a sender learns from an admission answer (its status, its
// Retry-After, its timing) may depend on whether or when an item was picked
// up, dropped because its recipient blocks the sender, or erased.
//
// Fair shares (one sender, one sending domain, the return notices of one
// other post office) are rolling charges. An accepted item charges its
// parties from acceptance until its own expiry, whatever becomes of it.
// The charges are summed per party and per full hour in which they end
// (cache_charges), and a party is named by a keyed hash (keys.go): a row
// names neither an envelope nor a recipient, nor in clear a party.
//
// A sender of this post office is a party of its own. The senders of
// another post office are charged in remoteBuckets buckets of its
// registrable domain, a sender always in the same one, each with the
// share of one sender: a post office that names a new sender for every
// envelope adds no rows. The cost of the buckets: senders that share a
// bucket share a sender's share, so a sender of another post office that
// fills its bucket crowds the senders of its own post office in it, which
// that post office's domain share bounds anyway.
//
// The parties of other post offices (their buckets, their domains, their
// return notices) are charged under their own names only while they are
// live (cache_live): a party becomes live at a charge while its class has
// room (liveBound) and stays live until its last charge ends. A party
// that finds its class full is charged in one of overflowGroups groups of
// its class, chosen by a keyed hash of its name, until a place frees. So
// the rows are bounded by the size of the cache and the addresses and
// domains of this post office, however many post offices send: per full
// hour at most one row per address and one per domain of this post
// office, liveBound + overflowGroups per class of other post offices, and
// one for the total; and charges end within 169 full hours. A party in an
// overflow group shares one share with the others in it; the bounds of
// the classes are far above what the post offices that write to this one
// in a week need, so only a flood of new domains puts parties there.
//
// An upload that is not accepted yet counts for its sender share and its
// domain as a reservation (the "s:" or "b:" and the "d:" usage counters)
// until it is accepted, when its charges take over, or dropped.
//
// The cache-wide limits (the whole cache, what all other post offices hold
// together, the reservation for return notices) count what is stored, so
// the disk never has to hold a week of traffic. The space an accepted item
// leaves (picked up, expired, lost, dropped for a block, or dropped at
// once under the name of one stored) still counts for them until the next
// full hour of server time (cache_held), and every refusal by such a limit
// names that hour. Between two full hours these limits change only with
// what arrives; at each, they learn the total that left in the hour
// before.

// creditPeriod is the time between two credits of the cache-wide limits,
// and the size of the charge buckets.
const creditPeriod = 3600 // seconds

// partyAll is charged with every accepted envelope, for the metrics.
var partyAll = []byte{'*'}

// chargeEnd is when the charge of an item that expires at expires ends:
// the first full hour at or after its expiry.
func chargeEnd(expires int64) int64 {
	return -floorDiv(-expires, creditPeriod) * creditPeriod
}

// nextCredit is the first full hour after now: the space an accepted item
// leaves now is credited to the cache-wide limits then.
func nextCredit(now int64) int64 {
	return (floorDiv(now, creditPeriod) + 1) * creditPeriod
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

// ----- usage counters -----

// occupancyKeys name the counters of what an item takes now: the area in
// total ("*") and, from senders on other post offices, their total ("r").
// Inline items count apart ("i"), so they never take area space and the
// area limits never refuse them. These are the cache-wide limits, and the
// scopes of cache_held. Envelopes kept inline from before the area existed
// count apart again ("l"): no limit counts them, so they never take the
// reservation of return notices.
func occupancyKeys(kind string, inline, remote bool) []string {
	switch {
	case inline && kind == KindEnvelope:
		return []string{legacyKey}
	case inline:
		return []string{"i"}
	case remote:
		return []string{"*", "r"}
	default:
		return []string{"*"}
	}
}

// legacyKey counts the envelopes kept inline from before the area.
const legacyKey = "l"

// reservationKeys name the counters of an upload not accepted yet: its
// sender share (the sender, or its bucket for a sender of another post
// office; see shareOf) and its sending domain ("d:"). They name the
// party itself, live or not: they count only uploads in flight.
func (s *Store) reservationKeys(sender, domain string, remote bool) []string {
	var keys []string
	if sender != "" {
		_, k := s.shareOf(sender, domain, remote)
		keys = append(keys, k)
	}
	if domain != "" {
		keys = append(keys, "d:"+domain)
	}
	return keys
}

// quotaDB reads what the shares and the cache-wide limits are checked
// against: the writer transaction (wtx), or a snapshot of the read pool
// with the reservations in memory added (rsnap, reserve.go).
type quotaDB interface {
	// usageOf returns a usage counter.
	usageOf(key string) (bytes, items int64, err error)
	// chargeSum sums the charges of a party that end after now.
	chargeSum(party []byte, now int64) (bytes, items int64, err error)
	// chargeWalk lists them, by the hour they end in.
	chargeWalk(party []byte, now int64) (*sql.Rows, error)
	// heldSum sums what left a scope and is counted until after now.
	heldSum(scope string, now int64) (int64, error)
	// liveUntil returns until when a party is live, and whether it is.
	liveUntil(party []byte) (int64, bool, error)
}

// usage returns the bytes of a counter.
func (w *wtx) usage(key string) (int64, error) {
	b, _, err := w.usageOf(key)
	return b, err
}

func (w *wtx) usageOf(key string) (bytes, items int64, err error) {
	return scanUsage(w.row(w.s.ws.usageGet, key))
}

func (w *wtx) chargeSum(party []byte, now int64) (bytes, items int64, err error) {
	err = w.row(w.s.ws.chargeSum, party, now).Scan(&bytes, &items)
	return bytes, items, err
}

func (w *wtx) chargeWalk(party []byte, now int64) (*sql.Rows, error) {
	return w.query(w.s.ws.chargeWalk, party, now)
}

func (w *wtx) heldSum(scope string, now int64) (n int64, err error) {
	err = w.row(w.s.ws.heldSum, scope, now).Scan(&n)
	return n, err
}

func (w *wtx) liveUntil(party []byte) (int64, bool, error) {
	return scanLive(w.row(w.s.ws.liveGet, party))
}

func scanUsage(r *sql.Row) (bytes, items int64, err error) {
	err = r.Scan(&bytes, &items)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	return bytes, items, err
}

func scanLive(r *sql.Row) (int64, bool, error) {
	var until int64
	err := r.Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return until, err == nil, err
}

func (w *wtx) addUsage(keys []string, n int64) error {
	for _, k := range keys {
		if _, err := w.exec(w.s.ws.usageAdd, k, n); err != nil {
			return err
		}
	}
	return nil
}

func (w *wtx) subUsage(keys []string, n int64) error {
	for _, k := range keys {
		if _, err := w.exec(w.s.ws.usageSub, n, k); err != nil {
			return err
		}
		if _, err := w.exec(w.s.ws.usageDrop, k); err != nil {
			return err
		}
	}
	return nil
}

// ----- charges -----

// accept turns the reservation of an upload into the charges of its sender
// and its sending domain, which last until the item's expiry whatever
// becomes of the item.
func (w *wtx) accept(m itemMeta, expires int64) error {
	if err := w.subUsage(w.s.reservationKeys(m.sender, m.domain, m.remote), m.charge); err != nil {
		return err
	}
	return w.chargeEnvelope(m.sender, m.domain, m.remote, m.charge, expires)
}

// chargeEnvelope charges an accepted envelope to its sender share (the
// sender, or its bucket for a sender of another post office), its sending
// domain and the total of all, until its expiry.
func (w *wtx) chargeEnvelope(sender, domain string, remote bool, charge, expires int64) error {
	until := chargeEnd(expires)
	parties := [][]byte{partyAll}
	if sender != "" {
		p, err := w.senderCharge(sender, domain, remote, until)
		if err != nil {
			return err
		}
		parties = append(parties, p)
	}
	if domain != "" {
		p, err := w.partyCharge(partyDomain, domain, remote, until)
		if err != nil {
			return err
		}
		parties = append(parties, p)
	}
	for _, p := range parties {
		if _, err := w.exec(w.s.ws.chargeAdd, p, until, charge, 1); err != nil {
			return err
		}
	}
	return nil
}

// senderParty returns the party the sender share of an envelope is
// charged to, and the key of its reservations, for a check.
func (s *Store) senderParty(db quotaDB, sender, domain string, remote bool) ([]byte, string, error) {
	name, resKey := s.shareOf(sender, domain, remote)
	p, err := s.chargedParty(db, shareClass(remote), name, remote)
	return p, resKey, err
}

// senderCharge is senderParty for a charge that ends at until: the party
// becomes live if it is not and its class has room.
func (w *wtx) senderCharge(sender, domain string, remote bool, until int64) ([]byte, error) {
	name, _ := w.s.shareOf(sender, domain, remote)
	return w.partyCharge(shareClass(remote), name, remote, until)
}

func shareClass(remote bool) byte {
	if remote {
		return partyBucket
	}
	return partySender
}

// Charged returns what the cache charges now to the sender share an
// envelope of sender counts against and, if domain is not empty, to the
// share of that sending domain (Quota.SenderDomain). remote tells whether
// the sender belongs to another post office (Quota.Remote).
func (s *Store) Charged(ctx context.Context, sender, domain string, remote bool) (bySender, byDomain int64, err error) {
	now := s.now().Unix()
	err = s.snapshot(ctx, func(q *rsnap) error {
		name, _ := s.shareOf(sender, domain, remote)
		p, err := s.chargedParty(q, shareClass(remote), name, remote)
		if err != nil {
			return err
		}
		if bySender, _, err = q.chargeSum(p, now); err != nil || domain == "" {
			return err
		}
		if p, err = s.chargedParty(q, partyDomain, domain, remote); err != nil {
			return err
		}
		byDomain, _, err = q.chargeSum(p, now)
		return err
	})
	return bySender, byDomain, err
}

// chargedParty returns the party a name of class is charged to, for a
// check: the name itself for this post office's own, and for another post
// office's the name while it is live or its class has room, else its
// overflow group (liveName).
func (s *Store) chargedParty(db quotaDB, class byte, name string, remote bool) ([]byte, error) {
	if remote {
		var err error
		if name, _, err = s.liveName(db, class, name); err != nil {
			return nil, err
		}
	}
	return s.party(class, name), nil
}

// partyCharge is chargedParty for a charge that ends at until: a party of
// another post office stays live at least until then, and one with room
// becomes live.
func (w *wtx) partyCharge(class byte, name string, remote bool, until int64) ([]byte, error) {
	if !remote {
		return w.s.party(class, name), nil
	}
	got, live, err := w.s.liveName(w, class, name)
	if err != nil {
		return nil, err
	}
	p := w.s.party(class, got)
	switch {
	case got != name:
		// Its class is full: the overflow group.
	case live:
		if _, err := w.exec(w.s.ws.liveExtend, until, p); err != nil {
			return nil, err
		}
	default:
		if _, err := w.exec(w.s.ws.liveInsert, p, until); err != nil {
			return nil, err
		}
		if _, err := w.exec(w.s.ws.usageAdd, liveKey(class), 0); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// ----- live parties of other post offices -----

// liveBound is how many parties of a class of other post offices may be
// live at once: per 4 KiB block of the cache, 1/256 bucket and 1/4096
// domain or post office for its return notices, at least 1024 and 256.
// A party takes up to 169 charge rows of about 88 bytes, so the charges
// of other post offices take at most about 1/60 of the cache in the
// database, and about 26 MiB for the smallest cache.
func (s *Store) liveBound(class byte) int64 {
	if s.liveCap > 0 {
		return s.liveCap
	}
	blocks := s.capacity() / blockSize
	if class == partyBucket {
		return max(1024, blocks/256)
	}
	return max(256, blocks/4096)
}

// liveKey names the counter of the live parties of a class.
func liveKey(class byte) string { return "a:" + string(class) }

// liveName returns the name a party of another post office is charged
// under: its own while it is live (live is true) or while its class has
// room for it, else its overflow group.
func (s *Store) liveName(db quotaDB, class byte, name string) (string, bool, error) {
	_, live, err := db.liveUntil(s.party(class, name))
	if err != nil || live {
		return name, live, err
	}
	_, n, err := db.usageOf(liveKey(class))
	if err != nil {
		return "", false, err
	}
	if n >= s.liveBound(class) {
		return s.overflowOf(class, name), false, nil
	}
	return name, false, nil
}

// leave takes an accepted item out of the counters of what is stored. The
// cache-wide limits go on counting it until the next full hour.
func (w *wtx) leave(m itemMeta) error {
	keys := occupancyKeys(m.kind, m.inline, m.remote)
	if err := w.subUsage(keys, m.charge); err != nil {
		return err
	}
	if keys[0] == legacyKey {
		return nil // no limit counts it
	}
	return w.hold(keys, m.charge)
}

// hold counts n bytes that left the cache for the cache-wide limits keys
// until the next full hour.
func (w *wtx) hold(keys []string, n int64) error {
	until := nextCredit(w.s.now().Unix())
	for _, k := range keys {
		if _, err := w.exec(w.s.ws.heldAdd, k, until, n); err != nil {
			return err
		}
	}
	return nil
}

// checkShare applies a fair share to an item of charge bytes: the party's
// charges that have not ended, plus its reservations.
func checkShare(db quotaDB, scope string, party []byte, resKey string, share, charge int64, now time.Time) error {
	charged, _, err := db.chargeSum(party, now.Unix())
	if err != nil {
		return err
	}
	reserved, _, err := db.usageOf(resKey)
	if err != nil {
		return err
	}
	need := charged + reserved + charge - share
	if need <= 0 {
		return nil
	}
	return shareFull(db, scope, party, need, now)
}

// shareFull is the refusal by a share. The wait is until enough of the
// party's charges end, which only the times the party's items were
// accepted decide. When its charges alone cannot make the room (its
// uploads in flight hold the rest), the wait is the longest that a
// cache-wide limit gives.
func shareFull(db quotaDB, scope string, party []byte, need int64, now time.Time) error {
	rows, err := db.chargeWalk(party, now.Unix())
	if err != nil {
		return err
	}
	wait := maxRetry
	var acc int64
	for rows.Next() {
		var until, b int64
		if err := rows.Scan(&until, &b); err != nil {
			rows.Close()
			return err
		}
		if acc += b; acc >= need {
			wait = time.Unix(until, 0).Sub(now)
			break
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	return &FullError{Scope: scope, RetryAfter: max(wait, minRetry)}
}

// checkTotal applies a cache-wide limit to an item of charge bytes: what
// is stored, plus what left since the last full hour.
func checkTotal(db quotaDB, scope, key string, limit, charge int64, now time.Time) error {
	used, _, err := db.usageOf(key)
	if err != nil {
		return err
	}
	held, err := db.heldSum(key, now.Unix())
	if err != nil {
		return err
	}
	if used+held+charge > limit {
		return untilCredit(scope, now)
	}
	return nil
}

// untilCredit is a refusal by a cache-wide limit, or by the area itself:
// each one names the next full hour, when what left meanwhile is credited.
func untilCredit(scope string, now time.Time) *FullError {
	d := time.Unix(nextCredit(now.Unix()), 0).Sub(now)
	return &FullError{Scope: scope, RetryAfter: min(max(d, minRetry), maxRetry)}
}

// chargeBatch bounds one transaction of expireCharges, and
// chargeBatches the transactions of one call.
const (
	chargeBatch   = 4096
	chargeBatches = 64
)

// expireCharges deletes the charges and the held space whose time has
// passed. They count for nothing any more; this keeps the tables small.
func (s *Store) expireCharges(ctx context.Context) error {
	now := s.now().Unix()
	if err := s.wtx(ctx, func(w *wtx) error {
		_, err := w.exec(s.ws.heldExpire, now)
		return err
	}); err != nil {
		return err
	}
	for range chargeBatches {
		var n int64
		err := s.wtx(ctx, func(w *wtx) error {
			res, err := w.exec(s.ws.chargeExpire, now, chargeBatch)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		if err != nil {
			return err
		}
		if n < chargeBatch {
			break
		}
	}
	// The parties whose last charge ended are live no more.
	for range chargeBatches {
		var n int
		err := s.wtx(ctx, func(w *wtx) error {
			var err error
			n, err = w.expireLive(now)
			return err
		})
		if err != nil || n < chargeBatch {
			return err
		}
	}
	return nil
}

// expireLive ends at most chargeBatch live parties whose last charge
// ended by now, and returns how many.
func (w *wtx) expireLive(now int64) (int, error) {
	rows, err := w.query(w.s.ws.liveExpire, now, chargeBatch)
	if err != nil {
		return 0, err
	}
	ended := map[byte]int64{}
	n := 0
	for rows.Next() {
		var p []byte
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return 0, err
		}
		ended[p[0]]++
		n++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for class, k := range ended {
		if _, err := w.tx.ExecContext(w.ctx, `UPDATE cache_usage SET items = items - ? WHERE key = ?`, k, liveKey(class)); err != nil {
			return 0, err
		}
		if _, err := w.exec(w.s.ws.usageDrop, liveKey(class)); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// chargeStored charges the items stored before the charges existed, once:
// migration 0504 leaves a mark for it, since the party keys need the key
// that SQL does not have. Each counts from now until its expiry.
func (w *wtx) chargeStored() error {
	var mark []byte
	err := w.tx.QueryRowContext(w.ctx, `SELECT value FROM cache_meta WHERE key = 'charges_from_items'`).Scan(&mark)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	type row struct {
		ref, charge, expires int64
		kind, sender, domain string
		inline, remote       bool
	}
	for after := int64(-1 << 62); ; {
		rows, err := w.tx.QueryContext(w.ctx, `SELECT ref, kind, sender, sender_domain, charge, expires, body_key IS NULL, remote FROM items
			WHERE ref > ? AND state IN (1, 2) ORDER BY ref LIMIT 1024`, after)
		if err != nil {
			return err
		}
		var page []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.ref, &r.kind, &r.sender, &r.domain, &r.charge, &r.expires, &r.inline, &r.remote); err != nil {
				rows.Close()
				return err
			}
			page = append(page, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(page) == 0 {
			break
		}
		for _, r := range page {
			after = r.ref
			if r.inline {
				// Only return notices from other post offices have a
				// share; envelopes kept inline from before the area
				// never counted toward one.
				if r.kind == KindReturn && r.domain != "" {
					if err := w.chargeNoticeOf(r.domain, r.charge, r.expires); err != nil {
						return err
					}
				}
				continue
			}
			if err := w.chargeEnvelope(r.sender, r.domain, r.remote, r.charge, r.expires); err != nil {
				return err
			}
		}
	}
	_, err = w.tx.ExecContext(w.ctx, `DELETE FROM cache_meta WHERE key = 'charges_from_items'`)
	return err
}
