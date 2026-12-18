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
	if _, ok := o.requireOffice(w, r, nil); !ok {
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
	if _, ok := o.requireOffice(w, r, nil); !ok {
		return
	}
	address, ok := o.localPathAddress(w, r)
	if !ok {
		return
	}
	b, err := o.claimLocalPrekeys(r.Context(), address)
	o.writeBundle(w, r, address, b, err)
}

func (o *Office) handleFedDeliver(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, dearpost.MaxEnvelopeSize+maxSmallBody)
	if !ok {
		return
	}
	domain, ok := o.requireOffice(w, r, body)
	if !ok {
		return
	}
	var d dearpost.Delivery
	if !decode(w, body, &d) {
		return
	}
	from, err := dearpost.NormalizeAddress(d.From)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid sender")
		return
	}
	if _, fromDomain := dearpost.SplitAddress(from); fromDomain != domain {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "sender is not on the signing domain")
		return
	}
	if err := d.Envelope.CheckShape(); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	if _, toDomain := dearpost.SplitAddress(d.Envelope.To); !o.isLocal(toDomain) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
		return
	}
	o.writeDeliveryResult(w, r, d.Envelope.To, o.deliverLocal(r.Context(), d.Envelope, from))
}

func (o *Office) handleFedReturn(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r, maxSmallBody)
	if !ok {
		return
	}
	if _, ok := o.requireOffice(w, r, body); !ok {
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
	case dearpost.ReturnExpired, dearpost.ReturnRejected, dearpost.ReturnClosed:
	default:
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "unknown reason")
		return
	}
	if err := o.deliverReturn(r.Context(), to, fr.Return); err != nil {
		o.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
