package office

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// A person is who holds the identity key; the address only says where
// letters go (PROTOCOL.md, section 6.8). A person who changed the address
// has several here: one in use and those they left. The store ties them
// together under the first one (store.AddressRow.Person), and this office
// uses that name for everything it counts for a person, on disk and in
// memory, so that a change sheds nothing and no counter has to be moved:
//
//	named by the person (deviceAuth.person, personOf)
//	  the sender of items, uploads, repeats and charges in the store;
//	  standing, the hashes that count a report or a reply once, blocks,
//	  the account, the domains they host and their claims;
//	  in memory: sending rate, first letters, lookups, claims and shares
//	  of prekeys, missing addresses, reports, requests and uploads in
//	  flight, hourly old email
//	named by the address
//	  what goes out: the sender of a delivery, the lookups and claims at
//	  other post offices, acceptances and report tags. An acceptance or a
//	  report tag that names any address of the person is taken (accepted,
//	  namesOf), and the streams follow the change (hub.move).
//
// The first address is the address itself for everyone who never changed,
// so nothing here costs them a query but one on an index of the people
// who did.

// personOf returns the name everything about the person of a local address
// is kept under: the first address they had here.
func (o *Office) personOf(ctx context.Context, address string) (string, error) {
	return o.store.PersonOf(ctx, address)
}

// person is personOf for an address that may be on another domain, for
// counting: an address of another post office is its own person, and on an
// error the address stands for itself.
func (o *Office) person(ctx context.Context, address string) string {
	if _, domain := dearpost.SplitAddress(address); !o.isLocal(domain) {
		return address
	}
	p, err := o.personOf(ctx, address)
	if err != nil {
		o.log.Warn("person of an address", "err", err)
		return address
	}
	return p
}

// samePerson reports whether two addresses belong to one person here.
func (o *Office) samePerson(ctx context.Context, a, b string) bool {
	if a == b {
		return true
	}
	_, da := dearpost.SplitAddress(a)
	_, db := dearpost.SplitAddress(b)
	if !o.isLocal(da) || !o.isLocal(db) {
		return false
	}
	pa, erra := o.personOf(ctx, a)
	pb, errb := o.personOf(ctx, b)
	return erra == nil && errb == nil && pa == pb
}

// namesOf returns every address of the person of address, that one first:
// what was said about one of them (a block, an acceptance, a report tag)
// holds for all.
func (o *Office) namesOf(ctx context.Context, address string) ([]string, error) {
	names := []string{address}
	person, err := o.personOf(ctx, address)
	if err != nil {
		return nil, err
	}
	rows, err := o.store.AddressesOf(ctx, person)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.Address != address {
			names = append(names, r.Address)
		}
	}
	return names, nil
}

// senderHashes returns the hashes a block of the sender may stand under:
// of every address of a person here, of the address alone for a sender at
// another post office.
func (o *Office) senderHashes(ctx context.Context, sender string) ([][]byte, error) {
	names := []string{sender}
	if _, domain := dearpost.SplitAddress(sender); o.isLocal(domain) {
		var err error
		if names, err = o.namesOf(ctx, sender); err != nil {
			return nil, err
		}
	}
	hashes := make([][]byte, len(names))
	for i, n := range names {
		hashes[i] = dearpost.AddressHash(n)
	}
	return hashes, nil
}

// ----- records -----

// localRecord returns the record of an address served here. Others:
//
//   - errAddressMoved with the last record: the person left the address and
//     shows where they went (PROTOCOL.md, section 6.8);
//   - errAddressClosed: the address was closed when its hosted domain
//     passed to another owner (section 5.3), or the person left it and
//     does not show it, or deleted it (section 6.9);
//   - store.ErrNotFound: the address was never issued here.
func (o *Office) localRecord(ctx context.Context, address string) (dearpost.AddressRecord, error) {
	closed, err := o.addressClosed(ctx, address)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	if !closed.IsZero() {
		return dearpost.AddressRecord{}, errAddressClosed
	}
	row, rec, err := o.storedAddress(ctx, address)
	if errors.Is(err, store.ErrNotFound) {
		if deleted, derr := o.store.Deleted(ctx, address); derr != nil {
			return rec, derr
		} else if deleted {
			return rec, errAddressClosed
		}
		return rec, err
	}
	if err != nil || !row.Left() {
		return rec, err
	}
	_, show, err := o.store.LeftPointer(ctx, address)
	switch {
	case errors.Is(err, store.ErrNotFound): // taken back just now
		return o.storedRecord(ctx, address)
	case err != nil:
		return rec, err
	case show:
		return rec, errAddressMoved
	}
	return dearpost.AddressRecord{}, errAddressClosed
}

// homeRecord is localRecord that follows an address its person left and
// shows to the address they have here now. It returns errAddressClosed if
// they have none: they went to another post office.
func (o *Office) homeRecord(ctx context.Context, address string) (dearpost.AddressRecord, error) {
	rec, err := o.localRecord(ctx, address)
	if !errors.Is(err, errAddressMoved) {
		return rec, err
	}
	cur, err := o.store.CurrentAddress(ctx, address)
	if errors.Is(err, store.ErrNotFound) {
		return dearpost.AddressRecord{}, errAddressClosed
	}
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	rec, err = o.localRecord(ctx, cur)
	if errors.Is(err, errAddressMoved) {
		// Changed again just now; the next request finds it.
		return dearpost.AddressRecord{}, errAddressClosed
	}
	return rec, err
}

// mailboxRecord returns the record whose devices take what is meant for the
// person of an address rather than for the address, such as the return of
// a letter they wrote from it: that of the address they have now, whether
// or not they show it, or, if they moved to another post office, that of
// the last one here, whose devices take what still comes until they are
// forgotten.
func (o *Office) mailboxRecord(ctx context.Context, address string) (dearpost.AddressRecord, error) {
	person, err := o.personOf(ctx, address)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	rows, err := o.store.AddressesOf(ctx, person)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	if len(rows) == 0 {
		return dearpost.AddressRecord{}, store.ErrNotFound
	}
	if closed, err := o.addressClosed(ctx, rows[0].Address); err != nil {
		return dearpost.AddressRecord{}, err
	} else if !closed.IsZero() {
		return dearpost.AddressRecord{}, errAddressClosed
	}
	return o.storedRecord(ctx, rows[0].Address)
}

// postmaster is the address the person of the configured postmaster has
// now, shown or not: where role mail goes is between them and the operator.
func (o *Office) postmaster(ctx context.Context) string {
	if rec, err := o.mailboxRecord(ctx, o.om.cfg.Postmaster); err == nil {
		return rec.Address
	}
	return o.om.cfg.Postmaster
}

// serviceAddress is the address that answers for the service addresses
// of the office's own domains (section 5.4): the configured one, or, if
// its person changed it since and shows that, the one they have now. One
// they left without showing it stays as configured, and is closed: the
// operator names another.
func (o *Office) serviceAddress(ctx context.Context) string {
	address := o.cfg.ServiceAddress
	if _, domain := dearpost.SplitAddress(address); address == "" || !o.isLocal(domain) {
		return address
	}
	if _, err := o.localRecord(ctx, address); !errors.Is(err, errAddressMoved) {
		return address
	}
	if rec, err := o.homeRecord(ctx, address); err == nil {
		return rec.Address
	}
	return address
}

// oldMailbox returns the record of the mailbox that takes old email for an
// address (section 12.5): its own, or, if its person left it and shows
// where they went, that of the address they have here now. A front server
// may have taken a message before they left the address, and still hold it:
// received is when, if known. What was sent in time arrives, whether or not
// the person shows the change.
func (o *Office) oldMailbox(ctx context.Context, address string, received time.Time) (dearpost.AddressRecord, error) {
	rec, err := o.homeRecord(ctx, address)
	if !errors.Is(err, errAddressClosed) || received.IsZero() {
		return rec, err
	}
	row, aerr := o.store.Address(ctx, address)
	if aerr == nil && row.Left() && received.Unix() < row.LeftAt {
		return o.mailboxRecord(ctx, address)
	}
	return rec, err
}

// noMailbox reports whether err says that nobody takes letters at an
// address: it was never issued, or it is closed or left.
func noMailbox(err error) bool {
	return errors.Is(err, store.ErrNotFound) || errors.Is(err, errAddressClosed) || errors.Is(err, errAddressMoved)
}

// wasIssued reports whether err is about an address that exists or did:
// telling a sender so is no miss (section 13.5).
func wasIssued(err error) bool {
	return errors.Is(err, errAddressClosed) || errors.Is(err, errAddressMoved)
}

// addressClosed returns when an address on a hosted domain was closed, or
// the zero time.
func (o *Office) addressClosed(ctx context.Context, address string) (time.Time, error) {
	if _, domain := dearpost.SplitAddress(address); o.isOwnDomain(domain) {
		return time.Time{}, nil
	}
	return o.store.AddressClosed(ctx, address)
}

// storedRecord returns the stored record of an address, served or not; for
// an address its person left, the last one.
func (o *Office) storedRecord(ctx context.Context, address string) (dearpost.AddressRecord, error) {
	_, rec, err := o.storedAddress(ctx, address)
	return rec, err
}

func (o *Office) storedAddress(ctx context.Context, address string) (store.AddressRow, dearpost.AddressRecord, error) {
	row, err := o.store.Address(ctx, address)
	if err != nil {
		return row, dearpost.AddressRecord{}, err
	}
	var rec dearpost.AddressRecord
	err = dearpost.Unmarshal(row.Record, &rec)
	return row, rec, err
}

// ----- answers for addresses nobody takes letters at -----

// writeClosed answers for a closed address: 410 address-closed, never "no
// such address", so senders do not fall back to ordinary email, with the
// move pointer its owner left, if any (PROTOCOL.md, sections 5.3 and 6.8).
// The answer for an address that its person left without showing it, or
// deleted, is the same as for one closed without a pointer. own says that
// the person asks: the answer then carries the last record of an address
// closed with its domain, with its proof, as a change to another address
// and the cancel of a rebind start from it (sections 6.7 and 6.8). since is
// the kt_since of a lookup.
func (o *Office) writeClosed(w http.ResponseWriter, ctx context.Context, address string, since uint64, own bool) {
	e := dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressClosed, Message: "the address is closed"}
	raw, err := o.store.MovePointer(ctx, address, o.cfg.Now().Add(-dearpost.MovePointerKept))
	if err != nil {
		o.log.Warn("move pointer", "err", err)
	}
	var m dearpost.MovePointer
	if raw != nil && dearpost.Unmarshal(raw, &m) == nil {
		e.Move = &m
	}
	if own {
		closed, err := o.addressClosed(ctx, address)
		if err == nil && !closed.IsZero() {
			e.Message += "; change to another one, or delete it"
			e.Record, e.KTProof, err = o.kt.proof(ctx, address, since)
		}
		if err != nil {
			o.internal(w, err)
			return
		}
	}
	writeCBOR(w, http.StatusGone, e)
}

// writeGone answers for an address for which localRecord returned
// errAddressClosed or errAddressMoved. since is the kt_since of a lookup.
func (o *Office) writeGone(w http.ResponseWriter, ctx context.Context, address string, since uint64, err error) {
	if errors.Is(err, errAddressMoved) {
		o.writeMoved(w, ctx, address, since)
		return
	}
	o.writeClosed(w, ctx, address, since, false)
}

// writeMoved answers 410 address-moved for an address its person left: its
// last record with the proof of it and the pointer to where they went
// (PROTOCOL.md, section 6.8).
func (o *Office) writeMoved(w http.ResponseWriter, ctx context.Context, address string, since uint64) {
	raw, _, err := o.store.LeftPointer(ctx, address)
	if errors.Is(err, store.ErrNotFound) {
		// Taken back or deleted this moment; the next request finds it.
		retryAfter(w, time.Second)
		writeErr(w, http.StatusServiceUnavailable, dearpost.ErrCodeOfficeDown, "the address changed just now")
		return
	}
	var m dearpost.MovePointer
	if err == nil {
		err = dearpost.Unmarshal(raw, &m)
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	rec, p, err := o.kt.proof(ctx, address, since)
	if err != nil {
		o.internal(w, err)
		return
	}
	if rec == nil {
		o.writeClosed(w, ctx, address, since, false) // deleted this moment
		return
	}
	writeCBOR(w, http.StatusGone, dearpost.ErrorResponse{
		Error: dearpost.ErrCodeAddressMoved, Message: "the person has another address", Record: rec, KTProof: p, Move: &m,
	})
}

// answeredGone answers for an address of ours that nobody takes letters at
// any more (writeGone), and reports whether it did. An address that was
// never issued is left to the caller. own says that the request comes from
// the person (their device or their identity key), who learns where an
// address they left leads also when they do not show it.
func (o *Office) answeredGone(w http.ResponseWriter, ctx context.Context, address string, since uint64, own bool) bool {
	_, err := o.localRecord(ctx, address)
	switch {
	case err == nil, errors.Is(err, store.ErrNotFound):
		return false
	case errors.Is(err, errAddressMoved):
		o.writeMoved(w, ctx, address, since)
	case errors.Is(err, errAddressClosed):
		if own {
			if closed, cerr := o.addressClosed(ctx, address); cerr == nil && closed.IsZero() {
				if _, _, perr := o.store.LeftPointer(ctx, address); perr == nil {
					o.writeMoved(w, ctx, address, since)
					return true
				}
			}
		}
		o.writeClosed(w, ctx, address, since, own)
	default:
		o.internal(w, err)
	}
	return true
}
