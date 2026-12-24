package office

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Deleting an address (PROTOCOL.md, section 6.9): a device asks, every
// other device hears about it at once, any of them can cancel, and after
// Config.DeletionDelay the sweep deletes everything but the hashes without
// which the name could go to someone else (store.DeletePerson).

// handleDelete takes the request to delete the address. Asked again, it
// answers the times of the deletion that waits.
func (o *Office) handleDelete(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readOwner(w, r, true)
	if !ok {
		return
	}
	ctx, now := r.Context(), o.cfg.Now()
	var d dearpost.AddressDeletion
	if !decode(w, body, &d) {
		return
	}
	if a.record.RebindPending(now) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "a rebind of this address is on hold; cancel it or wait until it ends")
		return
	}
	if a.record.Rebind != nil {
		// The hold is over: retire the old identity's devices first.
		if err := o.finishRebindOf(ctx, a.address); err != nil {
			o.internal(w, err)
			return
		}
	}
	if err := d.Verify(a.address, a.record.IdentityKey, now); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	anchor(r)
	at := now.Add(o.cfg.DeletionDelay)
	notice, err := newNotice(dearpost.AddressNotice{DeletesAt: uint64(at.Unix())}, now)
	if err != nil {
		o.internal(w, err)
		return
	}
	del, err := o.store.AskDeletion(ctx, a.person, at, o.freeing(a.person), notice, a.address, otherDevices(a.record, a.deviceID), now)
	switch {
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "a rebind of this address is on hold; cancel it or wait until it ends")
		return
	case err != nil:
		o.internal(w, err)
		return
	}
	o.hub.wakeAddress(a.address)
	o.pokePush() // the store queued their wake-ups with the notice
	writeCBOR(w, http.StatusAccepted, dearpost.DeletionResponse{At: uint64(del.At.Unix()), PlaceAt: unixOrZero(del.PlaceAt)})
}

// handleDeleteCancel keeps the address after all.
func (o *Office) handleDeleteCancel(w http.ResponseWriter, r *http.Request) {
	a, _, ok := o.readOwner(w, r, true)
	if !ok {
		return
	}
	ctx, now := r.Context(), o.cfg.Now()
	notice, err := newNotice(dearpost.AddressNotice{Kept: true}, now)
	if err != nil {
		o.internal(w, err)
		return
	}
	anchor(r)
	waited, err := o.store.CancelDeletion(ctx, a.person, notice, a.address, otherDevices(a.record, a.deviceID))
	if err != nil {
		o.internal(w, err)
		return
	}
	if waited {
		o.hub.wakeAddress(a.address)
		o.pokePush()
	}
	w.WriteHeader(http.StatusNoContent)
}

// deletePeople deletes the addresses whose time has come.
func (o *Office) deletePeople(ctx context.Context) {
	now := o.cfg.Now()
	due, err := o.store.DueDeletions(ctx, now, 100)
	if err != nil {
		o.log.Warn("due deletions", "err", err)
		return
	}
	for _, person := range due {
		d, err := o.store.DeletePerson(ctx, person, o.freeing(person), now)
		if err != nil {
			o.log.Warn("delete an address", "err", err)
			continue
		}
		for _, a := range d.Addresses {
			o.hub.dropAddress(a)
		}
		for _, domain := range d.Domains {
			o.syncHosted(ctx, domain)
		}
		if len(d.Addresses) > 0 {
			o.returnsQueued() // letters that waited go back
			o.log.Info("an address was deleted as its owner asked")
		}
	}
}

// minDeletionDelay is the least time the owner's devices have to cancel a
// deletion (section 6.9).
const minDeletionDelay = dearpost.DeletionDelay

// checkChangeConfig fills in the defaults of changing and deleting an
// address.
func checkChangeConfig(cfg *Config) error {
	if cfg.MaxAddressChanges == 0 {
		cfg.MaxAddressChanges = defaultAddressChanges
	}
	if cfg.MaxOwnDomainChanges == 0 {
		cfg.MaxOwnDomainChanges = defaultOwnDomainChanges
	}
	if cfg.MaxOwnDomainChanges < 0 && cfg.MaxAddressChanges >= 0 {
		return errors.New("office: changes on a person's own domains need a limit while the other changes have one")
	}
	if cfg.DeletionDelay == 0 {
		cfg.DeletionDelay = minDeletionDelay
	}
	if cfg.DeletionDelay < minDeletionDelay || cfg.DeletionDelay > 365*24*time.Hour {
		return errors.New("office: an address is deleted between 7 and 365 days after its owner asked")
	}
	return nil
}
