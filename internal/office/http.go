package office

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

const maxSmallBody = 1 << 20

// Handler returns the HTTP handler of the office.
func (o *Office) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/dearpost", o.handleDescriptor)

	mux.HandleFunc("POST /v0/register/challenge", o.handleChallenge)
	mux.HandleFunc("POST /v0/register", o.handleRegister)
	mux.HandleFunc("POST /v0/rebind", o.handleRebind)
	mux.HandleFunc("POST /v0/rebind/commit", o.handleRebindCommit)
	mux.HandleFunc("POST /v0/rebind/cancel", o.handleRebindCancel)
	mux.HandleFunc("POST /v0/domains", o.handleAddDomain)
	mux.HandleFunc("GET /v0/domains", o.handleListDomains)
	mux.HandleFunc("GET /v0/domains/{domain}", o.handleDomainStatus)
	mux.HandleFunc("POST /v0/domains/{domain}/verify", o.handleVerifyDomain)
	mux.HandleFunc("POST /v0/domains/{domain}/grants", o.handleGrant)
	mux.HandleFunc("POST /v0/domains/{domain}/remove", o.handleRemoveDomain)
	mux.HandleFunc("GET /v0/address/{address}", o.handleLookup)
	mux.HandleFunc("POST /v0/address/{address}/prekeys", o.handleClaim)
	mux.HandleFunc("POST /v0/envelopes", o.handleSend)
	mux.HandleFunc("GET /v0/inbox", o.handleInbox)
	mux.HandleFunc("POST /v0/inbox/ack", o.handleAck)
	mux.HandleFunc("GET /v0/stream", o.handleStream)
	mux.HandleFunc("PUT /v0/address-record", o.handleUpdateRecord)
	mux.HandleFunc("POST /v0/prekeys", o.handleUploadPrekeys)
	mux.HandleFunc("POST /v0/blocks", o.handleBlock)
	mux.HandleFunc("POST /v0/blocks/remove", o.handleUnblock)
	mux.HandleFunc("GET /v0/push/gateways", o.handlePushGateways)
	mux.HandleFunc("POST /v0/push", o.handlePushRegister)
	mux.HandleFunc("POST /v0/push/remove", o.handlePushRemove)
	mux.HandleFunc("POST /v0/move", o.handleMove)

	mux.HandleFunc("GET /v0/federation/address/{address}", o.handleFedLookup)
	mux.HandleFunc("POST /v0/federation/address/{address}/prekeys", o.handleFedClaim)
	mux.HandleFunc("POST /v0/federation/envelopes", o.handleFedDeliver)
	mux.HandleFunc("POST /v0/federation/returns", o.handleFedReturn)

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	return o.securityHeaders(mux)
}

func (o *Office) securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The office's clock: apps on an office with open registration take
		// the time for a new device from it (PROTOCOL.md, section 9.1).
		w.Header().Set("Date", o.cfg.Now().UTC().Format(http.TimeFormat))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		h.ServeHTTP(w, r)
	})
}

// ----- helpers -----

func writeCBOR(w http.ResponseWriter, status int, v any) {
	data, err := dearpost.Marshal(v)
	if err != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", dearpost.ContentType)
	w.WriteHeader(status)
	w.Write(data)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeCBOR(w, status, dearpost.ErrorResponse{Error: code, Message: msg})
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	secs := int(d.Seconds()) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
}

func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, dearpost.ErrCodeBadRequest, "body too large")
		return nil, false
	case err != nil:
		writeErr(w, http.StatusRequestTimeout, dearpost.ErrCodeBadRequest, "the body did not arrive")
		return nil, false
	}
	return data, true
}

func decode(w http.ResponseWriter, data []byte, v any) bool {
	if err := dearpost.Unmarshal(data, v); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return false
	}
	return true
}

func (o *Office) internal(w http.ResponseWriter, err error) {
	o.log.Error("internal", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal", "")
}

// ----- authentication -----

type deviceAuth struct {
	address  string
	deviceID []byte
	cert     dearpost.DeviceCertificate
	record   dearpost.AddressRecord
	// onHold is set for a device of the new identity of a rebind whose
	// hold has not ended (PROTOCOL.md, section 6.7).
	onHold bool
	// closed is when the address was closed (PROTOCOL.md, section 5.3);
	// authDevice then also returns errAddressClosed.
	closed time.Time
}

var errUnauthorized = errors.New("unauthorized")

// authDevice verifies a request signed by a device key (PROTOCOL.md 9.2).
// pending, if not nil, is a new record that may contain the signing device
// before it is stored (a device adding itself).
func (o *Office) authDevice(r *http.Request, body []byte, pending *dearpost.AddressRecord) (*deviceAuth, error) {
	now := o.cfg.Now()
	p, err := dearpost.ParseRequestAuth(r, body, dearpost.HeaderDevice, now)
	if err != nil {
		return nil, errUnauthorized
	}
	id, err := dearpost.FromB64(p.Signer)
	if err != nil || len(id) != dearpost.DeviceIDSize {
		return nil, errUnauthorized
	}
	var cert dearpost.DeviceCertificate
	var rec dearpost.AddressRecord
	onHold := false
	addr, err := o.store.DeviceAddress(r.Context(), id)
	switch {
	case err == nil:
		rec, err = o.storedRecord(r.Context(), addr)
		if errors.Is(err, store.ErrNotFound) {
			return nil, errUnauthorized
		}
		if err != nil {
			return nil, err
		}
		// During a rebind hold the old identity's devices still act for the
		// address; the new identity's devices wait.
		c, ok := rec.DeviceAt(id, now)
		if !ok {
			return nil, errUnauthorized
		}
		cert, onHold = c, rec.OnHold(id, now)
	case errors.Is(err, store.ErrNotFound) && pending != nil:
		c, ok := pending.Device(id)
		if !ok || pending.IsRevoked(id) {
			return nil, errUnauthorized
		}
		cert, addr = c, pending.Address
		if rec, err = o.storedRecord(r.Context(), addr); err != nil {
			return nil, errUnauthorized
		}
	case errors.Is(err, store.ErrNotFound):
		return nil, errUnauthorized
	default:
		return nil, err
	}
	if err := p.Verify(cert.DeviceKey); err != nil {
		return nil, errUnauthorized
	}
	if !o.nonces.use(p.Signer, p.Nonce, now, 2*dearpost.MaxClockSkew) {
		return nil, errUnauthorized
	}
	a := &deviceAuth{address: addr, deviceID: id, cert: cert, record: rec, onHold: onHold}
	// Only a device that proved itself learns that its address is closed.
	if a.closed, err = o.addressClosed(r.Context(), addr); err != nil {
		return nil, err
	}
	if !a.closed.IsZero() {
		return a, errAddressClosed
	}
	return a, nil
}

// writeAuthError answers a failed device authentication.
func (o *Office) writeAuthError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errUnauthorized):
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
	case errors.Is(err, errAddressClosed):
		writeErr(w, http.StatusGone, dearpost.ErrCodeAddressClosed, "the address is closed; only a move pointer may be left")
	default:
		o.internal(w, err)
	}
}

func (o *Office) requireDevice(w http.ResponseWriter, r *http.Request, body []byte) *deviceAuth {
	a, err := o.authDevice(r, body, nil)
	if err != nil {
		o.writeAuthError(w, err)
		return nil
	}
	if a.onHold && !allowedOnHold(r, a) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this device becomes active when the rebind hold ends")
		return nil
	}
	return a
}

// allowedOnHold lists what a device on hold may do: prepare prekeys and
// push, read its own record, and keep its (empty) inbox open.
func allowedOnHold(r *http.Request, a *deviceAuth) bool {
	switch r.Method + " " + r.URL.Path {
	case "POST /v0/prekeys", "POST /v0/push", "GET /v0/inbox", "POST /v0/inbox/ack", "GET /v0/stream":
		return true
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v0/address/") {
		addr, err := dearpost.NormalizeAddress(r.PathValue("address"))
		return err == nil && addr == a.address
	}
	return false
}

// authOffice verifies a request signed by another post office (10.1) and
// returns the domain it speaks for.
func (o *Office) authOffice(ctx context.Context, r *http.Request, body []byte) (string, error) {
	now := o.cfg.Now()
	p, err := dearpost.ParseRequestAuth(r, body, dearpost.HeaderOffice, now)
	if err != nil {
		return "", errUnauthorized
	}
	domain := strings.ToLower(p.Signer)
	if _, err := dearpost.NormalizeAddress("xxx@" + domain); err != nil {
		return "", errUnauthorized
	}
	d, err := o.resolver.Descriptor(ctx, domain)
	if err != nil {
		return "", errUnauthorized
	}
	if err := p.Verify(d.DomainKey); err != nil {
		// The key may have changed since we cached the descriptor.
		o.resolver.Forget(domain)
		if d, err = o.resolver.Descriptor(ctx, domain); err != nil || p.Verify(d.DomainKey) != nil {
			return "", errUnauthorized
		}
	}
	ok, err := o.store.PinDomainKey(ctx, domain, d.DomainKey.Fingerprint(), now)
	if err != nil {
		return "", err
	}
	if !ok {
		o.log.Warn("domain key changed; refusing until the operator confirms", "domain", domain)
		return "", errUnauthorized
	}
	if !o.nonces.use("office:"+domain, p.Nonce, now, 2*dearpost.MaxClockSkew) {
		return "", errUnauthorized
	}
	return domain, nil
}

func (o *Office) requireOffice(w http.ResponseWriter, r *http.Request, body []byte) (string, bool) {
	domain, err := o.authOffice(r.Context(), r, body)
	if errors.Is(err, errUnauthorized) {
		writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
		return "", false
	}
	if err != nil {
		o.internal(w, err)
		return "", false
	}
	if ok, wait := o.fedLimit.allow(domain, o.cfg.Now()); !ok {
		retryAfter(w, wait)
		writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, "")
		return "", false
	}
	return domain, true
}

func pathAddress(w http.ResponseWriter, r *http.Request) (string, bool) {
	a, err := dearpost.NormalizeAddress(r.PathValue("address"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, "invalid address")
		return "", false
	}
	return a, true
}

// ----- discovery -----

func (o *Office) handleDescriptor(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(r.URL.Query().Get("domain"))
	if domain == "" {
		domain = strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(domain); err == nil {
			domain = h
		}
	}
	if !o.isLocal(domain) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
		return
	}
	d, err := o.Descriptor(domain)
	if err != nil {
		o.internal(w, err)
		return
	}
	writeCBOR(w, http.StatusOK, d)
}
