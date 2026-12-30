package office

import (
	"bytes"
	"context"
	"errors"
	"net/http"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Address settings (PROTOCOL.md, sections 9.9 and 12.2).

func (o *Office) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	a := o.requireDevice(w, r, nil)
	if a == nil {
		return
	}
	resp := dearpost.SettingsResponse{OldEmailHere: o.oldEmailHere(a.address)}
	st, err := o.store.AddressSettings(r.Context(), a.address)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		o.internal(w, err)
		return
	default:
		var s dearpost.AddressSettings
		if err := dearpost.Unmarshal(st.Data, &s); err != nil {
			o.internal(w, err)
			return
		}
		resp.Settings = &s
	}
	if err := o.changeSettings(r.Context(), a, &resp); err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, resp)
}

func (o *Office) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	var s dearpost.AddressSettings
	if !decode(w, body, &s) {
		return
	}
	switch {
	case s.Address != a.address:
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "settings of another address")
		return
	case !bytes.Equal(s.DeviceID, a.deviceID):
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "settings must be signed by the requesting device")
		return
	}
	rec, err := o.recordOf(r.Context(), a)
	if err != nil {
		o.authFailed(w, err)
		return
	}
	if err := s.Verify(rec); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	data := dearpost.MustMarshal(s)
	cur, err := o.store.AddressSettings(r.Context(), a.address)
	if err == nil && cur.Version == s.Version && bytes.Equal(cur.Data, data) {
		w.WriteHeader(http.StatusNoContent) // the same settings again
		return
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		o.internal(w, err)
		return
	}
	err = o.store.PutAddressSettings(r.Context(), a.address, store.Settings{Version: s.Version, OldEmail: s.OldEmail, Language: s.Language, Data: data})
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, dearpost.ErrCodeConflict, "version must grow by exactly 1")
		return
	}
	if err != nil {
		o.internal(w, err)
		return
	}
	o.hub.wakeAddress(a.address) // other devices learn about the change
	w.WriteHeader(http.StatusNoContent)
}

// addressSettings returns the settings in force for an address.
func (o *Office) addressSettings(ctx context.Context, address string) (oldEmail bool, language string, err error) {
	st, err := o.store.AddressSettings(ctx, address)
	if errors.Is(err, store.ErrNotFound) {
		return true, dearpost.DefaultLanguage, nil
	}
	if err != nil {
		return false, "", err
	}
	return st.OldEmail, st.Language, nil
}
