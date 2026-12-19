package office

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"

	"github.com/DearPost/protocol/go/dearpost"

	"github.com/DearPost/postoffice/internal/store"
)

// One-time prekey stock of a device (PROTOCOL.md, sections 6.3 and 9.10).

// checkPrekeyBatch refuses repeated or too large ids and more one-time
// prekeys than the stock limit in one request (400).
func checkPrekeyBatch(prekeys []dearpost.Prekey) error {
	if err := dearpost.CheckPrekeyIDs(prekeys); err != nil {
		return err
	}
	n := 0
	for _, p := range prekeys {
		if p.Kind == dearpost.PrekeyOneTime {
			n++
		}
	}
	if n > maxOneTimePrekeys {
		return fmt.Errorf("more than %d one-time prekeys", maxOneTimePrekeys)
	}
	return nil
}

func prekeysStatus(st store.PrekeyStatus) dearpost.PrekeysStatus {
	return dearpost.PrekeysStatus{OneTimeLeft: st.OneTimeLeft, NextPrekeyID: st.NextID}
}

// prekeyError answers a prekey request the store refused.
func (o *Office) prekeyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrPrekeyIDLow):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "a prekey id is below next_prekey_id")
	case errors.Is(err, store.ErrPrekeyStockFull):
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "the one-time prekey stock would exceed the limit")
	default:
		o.internal(w, err)
	}
}

// ForgetOneTimePrekeys deletes every one-time prekey. An office whose
// database was restored from a backup, a snapshot or a copy calls it before
// it serves: otherwise it would hand out again the prekeys it handed out
// after the copy was made (PROTOCOL.md, section 6.3). Devices see the
// unexpected status and replace their stocks.
func (o *Office) ForgetOneTimePrekeys(ctx context.Context) (int64, error) {
	return o.store.DeleteOneTimePrekeys(ctx)
}

// handleReplacePrekeys replaces the whole one-time stock of the signing
// device. The same body again is answered with the current status and
// changes nothing; that is checked before the limit and before the
// signatures of the prekeys, so retries are cheap.
func (o *Office) handleReplacePrekeys(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	ctx := r.Context()
	sum := sha256.Sum256(body)
	st, repeat, err := o.store.RepeatedReplace(ctx, a.deviceID, sum[:])
	if err != nil {
		o.internal(w, err)
		return
	}
	if repeat {
		writeCBOR(w, http.StatusOK, prekeysStatus(st))
		return
	}
	if ok, wait := o.replaceLimit.allow(string(a.deviceID), o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return
	}
	var req dearpost.PrekeyReplace
	if !decode(w, body, &req) {
		return
	}
	if err := req.Check(a.address, a.deviceID, maxOneTimePrekeys); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	keys, err := o.checkPrekeys(req.Prekeys, a.cert)
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	anchor(r) // checking the prekeys took as long as their number
	st, _, err = o.store.ReplacePrekeys(ctx, a.deviceID, sum[:], keys, maxOneTimePrekeys)
	if err != nil {
		o.prekeyError(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, prekeysStatus(st))
}
