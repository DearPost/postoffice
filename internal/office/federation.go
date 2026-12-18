package office

import (
	"errors"
	"net/http"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Federation endpoints (PROTOCOL.md, section 10). Every request is signed by
// the calling office's domain key.

func (o *Office) localPathAddress(w http.ResponseWriter, r *http.Request) (string, bool) {
	address, ok := pathAddress(w, r)
	if !ok {
		return "", false
	}
	if _, domain := dearpost.SplitAddress(address); !o.isLocal(domain) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
		return "", false
	}
	return address, true
}

func (o *Office) handleFedLookup(w http.ResponseWriter, r *http.Request) {
	if _, ok := o.requireOffice(w, r); !ok {
		return
	}
	address, ok := o.localPathAddress(w, r)
	if !ok {
		return
	}
	rec, err := o.localRecord(r.Context(), address)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoSuchAddress, "")
		return
	}
	if errors.Is(err, errAddressClosed) {
		o.writeClosed(w, r.Context(), address)
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, dearpost.LookupResponse{Record: rec})
}

func (o *Office) handleFedClaim(w http.ResponseWriter, r *http.Request) {
	if _, ok := o.requireOffice(w, r); !ok {
		return
	}
	address, ok := o.localPathAddress(w, r)
	if !ok {
		return
	}
	anchor(r)
	b, err := o.claimLocalPrekeys(r.Context(), address)
	o.writeBundle(w, r, address, b, err)
}

func (o *Office) handleFedReturn(w http.ResponseWriter, r *http.Request) {
	domain, body, ok := o.readOffice(w, r, maxSmallBody)
	if !ok {
		return
	}
	var fr dearpost.FederatedReturn
	if !decode(w, body, &fr) {
		return
	}
	to, err := dearpost.NormalizeAddress(fr.To)
	if err != nil || len(fr.Return.EnvelopeID) != dearpost.EnvelopeIDSize {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "")
		return
	}
	if _, domain := dearpost.SplitAddress(to); !o.isLocal(domain) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
		return
	}
	switch fr.Return.Reason {
	case dearpost.ReturnExpired, dearpost.ReturnRejected, dearpost.ReturnLost, dearpost.ReturnClosed:
	default:
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "unknown reason")
		return
	}
	anchor(r)
	err = o.deliverReturn(r.Context(), to, fr.Return, domain)
	var full *store.FullError
	if errors.As(err, &full) {
		o.writeFull(w, full.RetryAfter)
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	writeEmpty(w, http.StatusAccepted)
}
