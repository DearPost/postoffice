package office

import (
	"context"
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

// fedWriter reads the body of a federated lookup or claim: the writer it
// names, who must be on the signing domain (sections 10.3 and 13.5), the
// acceptances that go with it, and for a claim whether it is for role
// mail (section 12.10). In v0.1 the body is required.
func (o *Office) fedWriter(w http.ResponseWriter, body []byte, domain string, claim bool) (dearpost.ClaimRequest, bool) {
	var req dearpost.ClaimRequest // a LookupRequest has the same shape, without OldEmail
	if len(body) == 0 {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "the request must name the writer in its body")
		return req, false
	}
	if !decode(w, body, &req) {
		return req, false
	}
	from, err := dearpost.NormalizeAddress(req.From)
	if err != nil || from != req.From {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid writer")
		return req, false
	}
	if req.CheckShape() != nil || req.OldEmail && (!claim || len(req.Acceptances) > 0) {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "bad acceptances")
		return req, false
	}
	if _, fromDomain := dearpost.SplitAddress(from); fromDomain != domain {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "writer is not on the signing domain")
		return req, false
	}
	return req, true
}

func (o *Office) handleFedLookup(w http.ResponseWriter, r *http.Request) {
	address, since, ok := o.fedAddressRequest(w, r, false)
	if !ok {
		return
	}
	o.writeLocalLookup(w, r, address, since, false)
}

func (o *Office) handleFedClaim(w http.ResponseWriter, r *http.Request) {
	o.fedAddressRequest(w, r, true)
}

// fedAddressRequest reads a federated lookup or claim of one of our
// addresses: the writer named in its body, under the limits on lookups of
// addresses that do not exist per writer (section 13.5), and the
// kt_since of the key transparency proof (section 16). A claim is answered
// here; a lookup is answered by the caller.
func (o *Office) fedAddressRequest(w http.ResponseWriter, r *http.Request, claim bool) (string, uint64, bool) {
	domain, body, ok := o.readOffice(w, r, maxSmallBody)
	if !ok {
		return "", 0, false
	}
	address, ok := o.localPathAddress(w, r)
	if !ok {
		return "", 0, false
	}
	since, ok := uintParam(w, r, "kt_since")
	if !ok {
		return "", 0, false
	}
	req, ok := o.fedWriter(w, body, domain, claim)
	if !ok {
		return "", 0, false
	}
	from, acc := req.From, req.Acceptances
	if req.OldEmail {
		// Role mail for the service address that the requesting
		// domain's own descriptor names: whether it exists is no
		// secret, and only last-resort prekeys go out (section 12.10).
		if o.takesRoleMail(w, r.Context(), domain, from, address) {
			o.writeLocalClaim(w, r, address, since, claimant{writer: from, domain: domain, roleMail: true})
		}
		return "", 0, false
	}
	history := o.accepted(r.Context(), acc, address, from, o.cfg.Now())
	miss, ok := o.takeFedMiss(w, domain, from, history)
	if !ok || !o.settleFedMiss(w, r.Context(), miss, address) {
		return "", 0, false
	}
	if claim {
		o.writeLocalClaim(w, r, address, since, claimant{writer: from, domain: domain, history: history})
	}
	return address, since, true
}

// settleFedMiss settles the miss taken for a request about an address of
// ours: an address that exists, closed, left or deleted or not, is found;
// one that does not stays a miss. It answers and returns false only on an error.
func (o *Office) settleFedMiss(w http.ResponseWriter, ctx context.Context, miss *fedMiss, address string) bool {
	_, err := o.localRecord(ctx, address)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil && !wasIssued(err):
		miss.giveBack()
		o.internal(w, err)
		return false
	default:
		miss.found(address)
	}
	return true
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
