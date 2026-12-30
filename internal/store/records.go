package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// The room of a person's records. Every version of an address record is
// kept for 30 days after the next one replaced it, so that the owner's
// devices can check who changed it (PROTOCOL.md, section 16.8). Without a
// bound one person could fill the disk with versions, and their history
// could grow past what an app takes in one answer.

// RecordChange says what a new version of a record does, which decides the
// room it finds in the log and among the versions kept.
type RecordChange int

const (
	// RecordChanged is any change by an active device of the person.
	RecordChanged RecordChange = iota
	// RecordSelfAdd is a device that adds itself. It proves only that it
	// has the identity key, as a thief of it can.
	RecordSelfAdd
	// RecordSecured is an active device that revokes a device or confirms
	// a waiting one and adds none, or a rebind and its cancel. The other
	// changes leave it a place in the log (KTAdmission), and room among the
	// versions kept for all of them that the record allows (securing).
	RecordSecured
)

// ErrRecordRoom means the versions of a person's records that are kept have
// no room for another change now. It comes as a LimitError.
var ErrRecordRoom = errors.New("store: the earlier versions of the person's records take all their room")

// securing is the most versions that may follow a record and only secure
// it: one that confirms each waiting device and one that revokes each
// device. No version makes a confirmed device wait again (section 6.4).
func securing(rec dearpost.AddressRecord, now time.Time) int64 {
	var n int64
	for _, d := range rec.Devices {
		if rec.IsRevoked(d.DeviceID) {
			continue
		}
		n++
		if d.ActiveFrom > uint64(now.Unix()) {
			n++
		}
	}
	return n
}

// roomForRecord checks, once a version of the record of address is stored,
// that the versions kept of all addresses of its person leave reserve
// bytes of room. It counts replaced versions only: what an address has now
// is one record.
func roomForRecord(ctx context.Context, tx *sql.Tx, address string, reserve, room int64, keep time.Duration, now time.Time) error {
	person, err := personTx(ctx, tx, address)
	if err != nil {
		return err
	}
	all, err := addressesOf(ctx, tx, person)
	if err != nil {
		return err
	}
	// Everything kept, the current records too, is within the room for
	// almost everybody. LENGTH reads no record, while "superseded" stands
	// behind it in the row, and reading that walks through all its pages.
	total := reserve
	for _, a := range all {
		var n int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(LENGTH(record)), 0) FROM record_history WHERE address = ?`, a.Address).Scan(&n); err != nil {
			return err
		}
		total += n
	}
	if total <= room {
		return nil
	}
	type replaced struct{ at, size int64 }
	var kept []replaced
	over := reserve - room
	for _, a := range all {
		rows, err := tx.QueryContext(ctx, `SELECT superseded, LENGTH(record) FROM record_history WHERE address = ? AND superseded > ?`, a.Address, now.Add(-keep).Unix())
		if err != nil {
			return err
		}
		for rows.Next() {
			var r replaced
			if err := rows.Scan(&r.at, &r.size); err != nil {
				rows.Close()
				return err
			}
			kept = append(kept, r)
			over += r.size
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if over <= 0 {
		return nil
	}
	slices.SortFunc(kept, func(a, b replaced) int { return cmp.Compare(a.at, b.at) })
	for _, r := range kept {
		if over -= r.size; over <= 0 {
			// The log moves the mark of a version to the time its next one
			// was published, at most kt.AssignAhead epochs later.
			at := time.Unix(r.at, 0).Add(keep + kt.AssignAhead*kt.EpochLength)
			return &LimitError{Err: ErrRecordRoom, Until: at}
		}
	}
	return &LimitError{Err: ErrRecordRoom} // not with dearpost's maxima of a record
}
