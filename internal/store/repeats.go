package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"math"
)

// Repeats (PROTOCOL.md, section 8.2).
//
// A sender that lost the answer to an envelope sends the same envelope
// again. The post office remembers every envelope it accepts, and every
// one it passes on to another post office, by a tag until the envelope's
// charge ends (charges.go): a keyed hash of the sender and the SHA-256 of
// the envelope's encoding alone, never of a request around it. Every
// request names that hash before the envelope (DearPost-Body-SHA256 of a
// request whose body is the envelope, the sha256 of a resumable upload or
// of a delivery), so a repeat is known before the envelope is read, and
// before any share is checked: it is answered as accepted at once, is not
// checked against or charged to any share, and is not stored again. This
// holds whether the first copy was picked up, dropped for a block, is
// still waiting or was lost, so the answer tells the sender nothing it did
// not know, and a sender at the edge of its share never waits days for a
// letter that was in fact delivered.
//
// A row is the tag, the party it counts against and the hour it ends,
// nothing else: it names no address and no envelope, and only the sender
// can make a request that matches it, since the sender comes from the
// request's authentication. Return notices from other post offices are
// remembered the same way, by the notifying domain and a hash of the
// notice.
//
// Bounds. Each tag counts against a party, named like the parties of the
// charges: a sender of this post office (its envelopes, and those passed
// on for it), another post office by registrable domain (its envelopes),
// or another post office leaving return notices. A party keeps at most
// its allowance (Commit.Tags, InlineQuota.DomainItems): over it, its own
// oldest tags go, so one party's flood pushes out only its own tags. The
// allowance follows the party's share, so a party within its share never
// reaches it: an accepted envelope or notice is charged as long as its tag
// lasts, and an envelope charges at least one block. The parties of each
// kind (a class) together keep at most a bound from the size of the cache
// (maxTags), so the tags cannot outgrow the database however many parties
// there are; over it, the party of the class that holds the most tags
// loses its oldest. A party then keeps all its tags as long as it holds no
// more than the parties flooding its class, and the classes never take
// from each other: no other post office can push out a tag of this post
// office's senders.

// ErrRepeat says the post office remembers this envelope (Commit) or
// return notice (PutInline): this copy was dropped, and the sender is
// answered as for the first.
var ErrRepeat = errors.New("store: a repeat of an envelope accepted before")

// Bounds of the classes, per block of the cache area: the senders of this
// post office together keep one tag per two blocks, other post offices
// together one per block for their envelopes and one per four blocks for
// their return notices, each class never fewer than minRepeats. A tag with
// its index entries takes about 190 bytes of the database, so the tags take
// at most about 8% of the cache, and a few tens of MiB at least.
const (
	minRepeats = 1 << 16
	// repeatEvictStep bounds the tags one remember pushes out when a bound
	// shrank below the tags held; Maintain takes the rest.
	repeatEvictStep = 64
)

// maxTags is the bound of the tags of a class.
func (s *Store) maxTags(class byte) int64 {
	if s.repeatCap > 0 {
		return s.repeatCap
	}
	blocks := s.capacity() / blockSize
	switch class {
	case partySender:
		return max(minRepeats, blocks/2)
	case partyNotices:
		return max(minRepeats, blocks/4)
	case partyLegacy:
		// Tags kept from before tags had parties: no new ones come, and
		// the last of them ends within 169 hours.
		return math.MaxInt64
	default:
		return max(minRepeats, blocks)
	}
}

// tagParty is what a new tag counts against.
type tagParty struct {
	key   []byte // the party (keys.go); its first byte is its class
	allow int64  // the most tags it keeps; 0 or less: only its class bound
}

// senderTags names the party of an envelope's tag: its sender for a
// sender of this post office, its sending domain otherwise.
func (s *Store) senderTags(sender, domain string, remote bool, allow int64) tagParty {
	if remote {
		return tagParty{s.party(partyDomain, domain), allow}
	}
	return tagParty{s.party(partySender, sender), allow}
}

// repeatTag is the tag of an envelope: a keyed hash of its sender and the
// SHA-256 the sender declared for it.
func (s *Store) repeatTag(sender string, sum []byte) []byte {
	return s.keyed(hashRepeat, []byte(sender), sum)
}

// noticeSum names an inline item from another post office for its tag:
// the same notice for the same address gives the same hash.
func noticeSum(it Item) []byte {
	h := sha256.New()
	h.Write([]byte(it.Kind))
	h.Write([]byte{0})
	h.Write([]byte(it.Address))
	h.Write([]byte{0})
	h.Write(it.Data)
	return h.Sum(nil)
}

// errBadSum is returned for a declared hash that is not a SHA-256.
var errBadSum = errors.New("store: an envelope is named by its SHA-256")

// IsRepeat reports whether the post office remembers an envelope of the
// sender whose declared SHA-256 is sum: one it accepted or passed on and
// whose charge has not ended.
func (s *Store) IsRepeat(ctx context.Context, sender string, sum []byte) (bool, error) {
	if len(sum) != sha256.Size {
		return false, errBadSum
	}
	var one int
	err := s.rs.repeatGet.QueryRowContext(ctx, s.repeatTag(sender, sum), s.now().Unix()).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// repeated reports whether tag is remembered now.
func (w *wtx) repeated(tag []byte) (bool, error) {
	var until int64
	err := w.row(w.s.ws.repeatGet, tag).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && until > w.s.now().Unix(), err
}

// remember keeps tag for party p until the charge of an item that expires
// at expires ends. Over the party's allowance its own oldest tags go; over
// the bound of its class, the oldest of the party that holds the most.
func (w *wtx) remember(tag []byte, p tagParty, expires int64) error {
	until := chargeEnd(expires)
	var cur int64
	err := w.row(w.s.ws.repeatGet, tag).Scan(&cur)
	switch {
	case err == nil:
		// A tag whose time passed and that expiry has not taken yet. It
		// stays with the party it counts against.
		if until > cur {
			_, err = w.exec(w.s.ws.repeatSetUntil, until, tag)
		}
		return err
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if _, err := w.exec(w.s.ws.repeatInsert, tag, p.key, until); err != nil {
		return err
	}
	if err := w.countTags(p.key, 1); err != nil {
		return err
	}
	if p.allow > 0 {
		n, err := w.partyTags(p.key)
		if err != nil {
			return err
		}
		if over := n - p.allow; over > 0 {
			if _, err := w.evictParty(p.key, min(over, repeatEvictStep)); err != nil {
				return err
			}
		}
	}
	return w.evictClass(p.key[0], repeatEvictStep)
}

// classKey is the usage counter that counts the tags of a class.
func classKey(class byte) string { return "t:" + string(rune(class)) }

// tagClasses are the classes of the tags.
var tagClasses = []byte{partySender, partyDomain, partyNotices, partyLegacy}

// countTags adds n tags to a party and its class.
func (w *wtx) countTags(party []byte, n int64) error {
	if n == 0 {
		return nil
	}
	if _, err := w.exec(w.s.ws.repeatPartyAdd, party, int64(party[0]), n); err != nil {
		return err
	}
	if _, err := w.exec(w.s.ws.repeatPartyDrop, party); err != nil {
		return err
	}
	key := classKey(party[0])
	if _, err := w.exec(w.s.ws.repeatClassAdd, key, n); err != nil {
		return err
	}
	_, err := w.exec(w.s.ws.usageDrop, key)
	return err
}

// partyTags is the number of tags of a party.
func (w *wtx) partyTags(party []byte) (int64, error) {
	var n int64
	err := w.row(w.s.ws.repeatPartyGet, party).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

// evictParty pushes out at most n of the oldest tags of a party.
func (w *wtx) evictParty(party []byte, n int64) (int64, error) {
	res, err := w.exec(w.s.ws.repeatEvictParty, party, n)
	if err != nil {
		return 0, err
	}
	k, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	w.s.repeatsEvicted.Add(k)
	return k, w.countTags(party, -k)
}

// evictClass pushes out at most limit of the tags of a class over its
// bound: the oldest of the party that holds the most, never taking it
// below the next largest while that is enough.
func (w *wtx) evictClass(class byte, limit int64) error {
	_, n, err := w.usageOf(classKey(class))
	if err != nil {
		return err
	}
	over := min(n-w.s.maxTags(class), limit)
	for over > 0 {
		rows, err := w.query(w.s.ws.repeatLargest, int64(class))
		if err != nil {
			return err
		}
		var parties [][]byte
		var counts []int64
		for rows.Next() {
			var p []byte
			var c int64
			if err := rows.Scan(&p, &c); err != nil {
				rows.Close()
				return err
			}
			parties, counts = append(parties, p), append(counts, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(parties) == 0 {
			return nil
		}
		step := over
		if len(counts) > 1 {
			step = min(over, max(1, counts[0]-counts[1]))
		}
		k, err := w.evictParty(parties[0], step)
		if err != nil {
			return err
		}
		if k == 0 {
			return errors.New("store: repeat tag counts out of step")
		}
		over -= k
	}
	return nil
}

// expireRepeats deletes the tags whose time has passed, and the tags over
// the bounds of their classes, in bounded transactions.
func (s *Store) expireRepeats(ctx context.Context) error {
	now := s.now().Unix()
	for range chargeBatches {
		var n int64
		err := s.wtx(ctx, func(w *wtx) error {
			rows, err := w.query(s.ws.repeatExpire, now, chargeBatch)
			if err != nil {
				return err
			}
			gone := map[string]int64{}
			for rows.Next() {
				var p []byte
				if err := rows.Scan(&p); err != nil {
					rows.Close()
					return err
				}
				gone[string(p)]++
				n++
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for p, k := range gone {
				if err := w.countTags([]byte(p), -k); err != nil {
					return err
				}
			}
			if n < chargeBatch {
				for _, c := range tagClasses {
					if err := w.evictClass(c, chargeBatch); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil || n < chargeBatch {
			return err
		}
	}
	return nil
}
