package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// iOS delivers no background push to an app the person swiped away. So two
// things are told in a way the system shows by itself (PROTOCOL.md, section
// 11.8): that a letter waited for a day and no device of the address
// fetched it, and a warning that a device did not fetch within
// WarningNoticeAfter. Only what the person still has days to stop is such a
// warning: a rebind, an added device that waits, a claim to their domain and
// the deletion of their address, not what has happened. The columns are described in migrate_notices.go.
const (
	// LettersNoticeAfter is how long an envelope waits before the devices
	// it waits for get a notice. After a day every delivery hour of any
	// schedule has passed, so the notice is ahead of none.
	LettersNoticeAfter = 24 * time.Hour
	// WarningNoticeAfter is how long a device has to fetch a warning after
	// the ordinary signal. It is longer than the window in which the push
	// gateway sends a device no second one (20 minutes).
	WarningNoticeAfter = 25 * time.Minute

	noticeLetters  = 1
	noticeSecurity = 2
)

// lettersDue is items.notice of an item that becomes ready now.
func (s *Store) lettersDue(kind string) int64 {
	if kind != KindEnvelope {
		return 0
	}
	return ceilUnix(s.now().Add(LettersNoticeAfter))
}

func warningDue(it Item, now time.Time) int64 {
	if !it.Warns {
		return 0
	}
	return ceilUnix(now.Add(WarningNoticeAfter))
}

// DueNotice is an item whose notice is due.
type DueNotice struct {
	Kind, Address string
	ID            []byte
	Sender        string // of a letter; empty for old email and warnings
	Blocked       bool   // set by the caller: the person blocked the sender
	due           int64
}

// DueNotices returns up to limit items whose notice is due, the longest due
// first.
func (s *Store) DueNotices(ctx context.Context, now time.Time, limit int) ([]DueNotice, error) {
	rows, err := s.rs.noticesDue.QueryContext(ctx, now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DueNotice
	for rows.Next() {
		var d DueNotice
		if err := rows.Scan(&d.Kind, &d.Address, &d.ID, &d.Sender, &d.due); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RaiseNotices marks each item as announced and, in the same transaction,
// queues a notice for every device it still waits for. After it, a crash
// loses no notice and gives none twice. None of these items is due any
// more. No notice is given for:
//
//   - an envelope that a device of the address has, that is gone, or whose
//     sender the person blocked;
//   - an envelope while another one, unfetched as well, is announced: the
//     person was told once in this absence. The new one takes the mark
//     over, so it holds until the last letter of the absence is fetched
//     or goes back.
func (s *Store) RaiseNotices(ctx context.Context, due []DueNotice, now time.Time) error {
	if len(due) == 0 {
		return nil
	}
	return s.wtx(ctx, func(w *wtx) error {
		for _, d := range due {
			var mark int64
			err := w.row(s.ws.noticeMark, d.Blocked, now.Unix(), d.Kind, d.Address, d.ID, d.due).Scan(&mark)
			if errors.Is(err, sql.ErrNoRows) {
				continue // fetched, or moved to the person's new address, since it was read
			}
			if err != nil {
				return err
			}
			if mark == 0 {
				continue
			}
			which := noticeSecurity
			if d.Kind == KindEnvelope {
				which = noticeLetters
				res, err := w.exec(s.ws.noticeTakeOver, d.Address, d.ID)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n > 0 {
					continue
				}
			}
			if _, err := w.exec(s.ws.noticeQueue, which, d.Kind, d.Address, d.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// ackedPast takes the notice from envelopes that a device passed over: it
// acknowledges a newer one, so it was here and left them, such as one it
// cannot open. A notice about them would be false on a phone in daily use.
// It runs before the acknowledgements, once per device however many it
// sends, and looks at each letter that waits for the device once: letters
// are stored in the order of seq, and a notice taken away never comes back,
// so what was passed over before needs no second look. Of a long backlog it
// takes maxPassedOver at a time, and the next acknowledgement goes on.
func (w *wtx) ackedPast(acks []AckRef) error {
	newest := map[string]int64{}
	for _, a := range acks {
		if a.Kind != KindEnvelope {
			continue
		}
		var seq int64
		err := w.row(w.s.ws.pendingSeqOf, a.Device, a.Kind, a.ID).Scan(&seq)
		if errors.Is(err, sql.ErrNoRows) {
			continue // it does not wait for the device
		}
		if err != nil {
			return err
		}
		if seq > newest[string(a.Device)] {
			newest[string(a.Device)] = seq
		}
	}
	for d, seq := range newest {
		from := w.s.passed[d]
		if seq <= from {
			continue
		}
		var last int64
		if err := w.row(w.s.ws.pendingSkip, []byte(d), from, maxPassedOver).Scan(&last); err == nil {
			seq = min(seq, last)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if _, err := w.exec(w.s.ws.noticePassed, []byte(d), from, seq); err != nil {
			return err
		}
		w.afterCommit(func() {
			if len(w.s.passed) >= maxPassed {
				clear(w.s.passed)
			}
			w.s.passed[d] = max(seq, w.s.passed[d])
		})
	}
	return nil
}

// maxPassedOver bounds the letters one acknowledgement passes over in a
// transaction: a few milliseconds.
const maxPassedOver = 500

// maxPassed bounds the devices whose last acknowledged letter is kept in
// memory (Store.passed), about 1 MB. Forgetting them costs one more look at
// what waits for each.
const maxPassed = 8192

// warnedInTime takes the notice from the warnings of a kind for an address:
// what they warn of is settled, so no late alarm follows.
func (w *wtx) warnedInTime(kind, address string) error {
	_, err := w.exec(w.s.ws.noticeSettled, kind, address)
	return err
}

// dropItem deletes an item, if it is stored, whoever waits for it.
func (w *wtx) dropItem(kind, address string, id []byte) error {
	var m itemMeta
	err := scanMeta(w.row(w.s.ws.itemByKey, kind, address, id), &m)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return w.drop(m)
}

// noticeName is the notice a signal asks the push gateway for. A signal
// shows one; the warning goes first.
func noticeName(notices int) (name string, rest int) {
	switch {
	case notices&noticeSecurity != 0:
		return dearpost.NoticeSecurity, notices &^ noticeSecurity
	case notices&noticeLetters != 0:
		return dearpost.NoticeLetters, 0
	}
	return "", 0
}
