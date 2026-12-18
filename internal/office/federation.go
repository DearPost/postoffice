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
	since, ok := uintParam(w, r, "kt_since")
	if !ok {
		return
	}
	o.writeLocalLookup(w, r, address, since)
}

func (o *Office) handleFedClaim(w http.ResponseWriter, r *http.Request) {
	if _, ok := o.requireOffice(w, r); !ok {
		return
	}
	address, ok := o.localPathAddress(w, r)
	if !ok {
		return
	}
	since, ok := uintParam(w, r, "kt_since")
	if !ok {
		return
	}
	o.writeLocalClaim(w, r, address, since)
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
