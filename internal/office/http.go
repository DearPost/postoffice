package office

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/panics"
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
	mux.HandleFunc("POST /v0/domains/{domain}/hand-over", o.handleHandOver)
	mux.HandleFunc("POST /v0/domains/{domain}/remove", o.handleRemoveDomain)
	mux.HandleFunc("POST "+dearpost.PathAddressChange, o.handleChange)
	mux.HandleFunc("POST "+dearpost.PathAddressDelete, o.handleDelete)
	mux.HandleFunc("POST "+dearpost.PathDeletionCancel, o.handleDeleteCancel)
	mux.HandleFunc("GET /v0/address/{address}", o.handleLookup)
	mux.HandleFunc("POST /v0/address/{address}", o.handleLookup)
	mux.HandleFunc("POST /v0/address/{address}/prekeys", o.handleClaim)
	mux.HandleFunc("POST /v0/envelopes", o.handleSend)
	mux.HandleFunc("POST /v0/uploads", o.handleUploadCreate)
	mux.HandleFunc("GET /v0/uploads/{upload}", o.handleUploadStatus)
	mux.HandleFunc("PUT /v0/uploads/{upload}/{offset}", o.handleUploadPut)
	mux.HandleFunc("DELETE /v0/uploads/{upload}", o.handleUploadDelete)
	mux.HandleFunc("GET /v0/inbox", o.handleInbox)
	mux.HandleFunc("GET /v0/items/{kind}/{id}", o.handleItem)
	mux.HandleFunc("POST /v0/inbox/ack", o.handleAck)
	mux.HandleFunc("GET /v0/stream", o.handleStream)
	mux.HandleFunc("PUT /v0/address-record", o.handleUpdateRecord)
	mux.HandleFunc("POST /v0/prekeys", o.handleUploadPrekeys)
	mux.HandleFunc("POST /v0/prekeys/replace", o.handleReplacePrekeys)
	mux.HandleFunc("POST /v0/blocks", o.handleBlock)
	mux.HandleFunc("POST /v0/blocks/remove", o.handleUnblock)
	mux.HandleFunc("GET /v0/push/gateways", o.handlePushGateways)
	mux.HandleFunc("POST /v0/push", o.handlePushRegister)
	mux.HandleFunc("POST /v0/push/remove", o.handlePushRemove)
	mux.HandleFunc("POST /v0/move", o.handleMove)
	mux.HandleFunc("GET /v0/settings", o.handleGetSettings)
	mux.HandleFunc("PUT /v0/settings", o.handlePutSettings)
	mux.HandleFunc("POST /v0/reports", o.handleReport)
	mux.HandleFunc("GET "+directoryPath, o.handleDirectory)

	mux.HandleFunc("POST /v0/federation/address/{address}", o.handleFedLookup)
	mux.HandleFunc("POST /v0/federation/address/{address}/prekeys", o.handleFedClaim)
	mux.HandleFunc("POST /v0/federation/envelopes", o.handleFedDeliver)
	mux.HandleFunc("POST /v0/federation/returns", o.handleFedReturn)
	mux.HandleFunc("POST /v0/federation/reports", o.handleFedReport)
	o.ktRoutes(mux)

	mux.HandleFunc("GET /healthz", o.handleHealth)
	mux.HandleFunc("GET /readyz", o.handleReady)
	return o.logPanics(o.officeTime(o.guardConn(o.stepAnswers(o.securityHeaders(o.withRequestMem(o.countRequests(mux))), mux))), mux)
}

// logPanics logs a handler's panic with its route, kind and stack, never
// the client's address, the path, which may name an address, or the value
// of the panic, which may quote anything, and aborts the answer. The HTTP
// server's own error log, which would name the client ("http: panic serving
// 203.0.113.5:4711"), drops everything.
func (o *Office) logPanics(h http.Handler, mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			v := recover()
			if v == nil || v == http.ErrAbortHandler {
				if v != nil {
					panic(v)
				}
				return
			}
			_, route := mux.Handler(r)
			o.log.Error("request handler panicked", "method", r.Method, "route", route, "panic", panics.Kind(v), "stack", string(debug.Stack()))
			panic(http.ErrAbortHandler) // the server closes the connection and logs nothing
		}()
		h.ServeHTTP(w, r)
	})
}

// officeTime stamps every answer, refusals included, with the office's
// clock, the one it checks signed requests and signs heads with, when the
// answer is written: in Date and, as a Unix time, in DearPost-Time
// (PROTOCOL.md, section 9.2). Apps on an office with open registration
// take the time for a new device from it (section 9.1), clients correct
// their request times and the stamps of device sync with it (SYNC.md,
// section 5.1) and compare it with theirs to tell a wrong device clock
// (section 16.8).
func (o *Office) officeTime(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(&timeWriter{ResponseWriter: w, now: o.cfg.Now}, r)
	})
}

type timeWriter struct {
	http.ResponseWriter
	now     func() time.Time
	stamped bool
}

func (t *timeWriter) stamp() {
	if t.stamped {
		return
	}
	t.stamped = true
	now := t.now()
	h := t.ResponseWriter.Header()
	h.Set("Date", now.UTC().Format(http.TimeFormat))
	h.Set(dearpost.HeaderTime, strconv.FormatInt(now.Unix(), 10))
}

func (t *timeWriter) WriteHeader(code int) {
	// Not an informational answer such as 103 Early Hints; the answer
	// that opens a device stream is one.
	if code >= 200 || code == http.StatusSwitchingProtocols {
		t.stamp()
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *timeWriter) Write(p []byte) (int, error) {
	t.stamp()
	return t.ResponseWriter.Write(p)
}

func (t *timeWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// guardConn bounds the requests in flight, and keeps a client from holding
// its connection with a body it announced but does not send: when a
// handler answers without reading the whole body, the connection closes
// after the answer instead of waiting for the rest.
//
// A request signed with the hash of its body (every request of a DearPost
// client or post office) is authenticated from its headers here, and then
// counted against its device and address, or against the domain of the
// post office that sent it. Only requests that cannot be authenticated
// before their body is read count against their network, so a client
// sharing an address with an attacker (a carrier's NAT) is not crowded
// out by it (PROTOCOL.md, section 9.2).
func (o *Office) guardConn(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(context.WithValue(r.Context(), arrivedKey{}, time.Now()))
		if r.URL.Path != "/v0/stream" { // streams: at most two per device (hub.go)
			caps, ha, msg := o.requestCaps(r)
			// The step counts from here: checking the headers may fetch
			// the descriptor of the sender's post office, which that post
			// office serves when it likes (step.go).
			r = withBodyClock(r)
			if !takeAll(1, caps...) {
				o.metrics.refusedNetwork.Add(1)
				if r.ProtoMajor == 1 {
					w.Header().Set("Connection", "close")
				}
				retryAfter(w, busyRetry)
				writeErr(w, http.StatusTooManyRequests, dearpost.ErrCodeRateLimited, msg)
				closeUnread(w, r, nil)
				return
			}
			defer giveAll(1, caps...)
			if ha != nil {
				r = r.WithContext(context.WithValue(r.Context(), headAuthKey{}, ha))
			}
		}
		if r.ProtoMajor != 1 {
			// HTTP/2 and later reset a stream whose body is not read;
			// the connection is not held.
			h.ServeHTTP(w, r)
			return
		}
		body := &trackedBody{ReadCloser: r.Body, want: r.ContentLength}
		r.Body = body
		h.ServeHTTP(&guardWriter{ResponseWriter: w, body: body}, r)
		closeUnread(w, r, body)
	})
}

// Requests in flight at once from one device and from all devices of one
// address. A device runs a stream (not counted), an inbox page, a few
// downloads, acknowledgements and a few uploads.
const (
	deviceRequests  = 32
	addressRequests = 64
)

// requestCaps returns the caps a request counts against, the
// authentication of its headers if they could be checked, and what to say
// when a cap is full.
func (o *Office) requestCaps(r *http.Request) ([]capKey, *headAuth, string) {
	narrow, wide := networkKeys(o.clientAddr(r), false)
	n := int64(o.cfg.NetworkRequests)
	if kind := headAuthKind(r); kind != "" {
		check := o.checkCaps(r, kind)
		if !takeAll(1, check...) {
			return check, nil, busyNetwork
		}
		ha := o.authHead(r, kind)
		giveAll(1, check...)
		switch {
		case ha != nil && ha.device != nil:
			id := string(ha.device.deviceID)
			return []capKey{{&o.requests, "d:" + id, deviceRequests}, {&o.requests, "a:" + ha.device.person, addressRequests}},
				ha, "too many requests from your device at once"
		case ha != nil:
			return domCaps(&o.requests, "o:", domOf(ha.domain), 1, 4*n),
				ha, "too many requests from your post office at once"
		}
	}
	return []capKey{{&o.requests, narrow, n}, {&o.requests, "w:" + wide, 4 * n}}, nil, busyNetwork
}

const busyNetwork = "too many requests from your network at once"

// checkCaps are the caps that checking a request's headers counts against,
// for the moments it takes. They are of their own kind, so neither
// unauthenticated bodies nor the other kind (other post offices' keys may
// need fetching) can keep it from running.
func (o *Office) checkCaps(r *http.Request, kind string) []capKey {
	narrow, wide := networkKeys(o.clientAddr(r), false)
	n := int64(o.cfg.NetworkRequests)
	return []capKey{{&o.requests, kind + narrow, n}, {&o.requests, kind + "w:" + wide, 4 * n}}
}

// headAuth is a request authenticated from its headers by guardConn: a
// device of this office, or another post office.
type headAuth struct {
	p      *dearpost.ParsedRequestAuth
	device *deviceAuth
	domain string
}

type headAuthKey struct{}

type arrivedKey struct{}

// arrivedAt returns when guardConn got the headers of a request, before it
// checked them; now if it did not see the request.
func arrivedAt(r *http.Request) time.Time {
	if t, ok := r.Context().Value(arrivedKey{}).(time.Time); ok {
		return t
	}
	return time.Now()
}

// headAuthOf returns what guardConn authenticated, or nil.
func headAuthOf(r *http.Request) *headAuth {
	ha, _ := r.Context().Value(headAuthKey{}).(*headAuth)
	return ha
}

// headAuthKind tells whether a request names the hash of its body, so its
// signature can be checked before the body is read: "hd:" for a device,
// "ho:" for a post office, "" otherwise.
func headAuthKind(r *http.Request) string {
	if r.Header.Get(dearpost.HeaderBodySHA256) == "" {
		return ""
	}
	switch {
	case r.Header.Get(dearpost.HeaderDevice) != "":
		return "hd:"
	case r.Header.Get(dearpost.HeaderOffice) != "":
		return "ho:"
	}
	return ""
}

// authHead checks the signature of a request from its headers and uses up
// its nonce. On failure it returns nil and uses nothing: the handler
// checks the request again and answers it.
func (o *Office) authHead(r *http.Request, kind string) *headAuth {
	if kind == "hd:" {
		p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderDevice, o.cfg.Now())
		if err != nil || !p.BodyHashed() {
			return nil
		}
		a, err := o.verifyDevice(r.Context(), p, nil)
		if err != nil {
			return nil
		}
		return &headAuth{p: p, device: a}
	}
	p, err := dearpost.ParseRequestHeaders(r, dearpost.HeaderOffice, o.cfg.Now())
	if err != nil || !p.BodyHashed() {
		return nil
	}
	if d, err := officeDomain(p); err != nil || o.isLocal(d) {
		return nil
	}
	if strings.HasPrefix(r.URL.Path, "/v0/federation/kt/cosign/") {
		// A network past its budget of cosign requests gets no signature
		// check; the handler refuses it (section 16.9). It also counts
		// the failures, so the token is only held here.
		client := o.clientAddr(r)
		if ok, _ := o.kt.cosignFailures.allow(client, o.cfg.Now()); !ok {
			return nil
		}
		defer o.kt.cosignFailures.refund(client)
	}
	domain, err := o.verifyOffice(r.Context(), p, o.strangerOf(r))
	if err != nil {
		return nil
	}
	return &headAuth{p: p, domain: domain}
}

// lingerTime is how long the rest of an unread body is read and dropped
// after the answer, so the client sees the answer before the connection
// closes under it (a client still sending gets a reset otherwise, and may
// lose the answer). A variable for tests.
var lingerTime = 2 * time.Second

// closeUnread bounds the time the server spends on a body the handler did
// not read (net/http would otherwise read up to 256 KiB of it after the
// answer, with no deadline): the answer goes out at once, the rest of the
// body is dropped for at most lingerTime, and the connection closes.
func closeUnread(w http.ResponseWriter, r *http.Request, body *trackedBody) {
	if r.ContentLength == 0 || (body != nil && body.done()) {
		return
	}
	rc := http.NewResponseController(w)
	if r.Header.Get("Expect") == "100-continue" || body == nil {
		// A client that waits for 100 Continue sends nothing more;
		// reading would ask it to.
		rc.SetReadDeadline(time.Now())
		return
	}
	rc.Flush()
	rc.SetReadDeadline(time.Now().Add(lingerTime))
	var buf [8 << 10]byte
	for {
		if _, err := body.Read(buf[:]); err != nil {
			break
		}
	}
	rc.SetReadDeadline(time.Now())
}

// trackedBody reports whether a request body was read to its end.
type trackedBody struct {
	io.ReadCloser
	want   int64 // Content-Length, -1 if unknown
	n      int64
	sawEOF bool
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	if err == io.EOF {
		b.sawEOF = true
	}
	return n, err
}

func (b *trackedBody) done() bool {
	return b.sawEOF || b.want == 0 || (b.want > 0 && b.n >= b.want)
}

// guardWriter asks for the connection to close after the answer when the
// answer starts before the request body was read to its end.
type guardWriter struct {
	http.ResponseWriter
	body  *trackedBody
	wrote bool
}

func (g *guardWriter) WriteHeader(code int) {
	if !g.wrote {
		g.wrote = true
		if !g.body.done() && code != http.StatusSwitchingProtocols {
			g.Header().Set("Connection", "close")
		}
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *guardWriter) Write(p []byte) (int, error) {
	if !g.wrote {
		g.WriteHeader(http.StatusOK)
	}
	return g.ResponseWriter.Write(p)
}

func (g *guardWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

func (o *Office) securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	writeRaw(w, status, data)
}

// writeRaw writes an answer already encoded, exactly as it is.
func writeRaw(w http.ResponseWriter, status int, data []byte) {
	w.Header().Set("Content-Type", dearpost.ContentType)
	// With its length declared, an answer is whole once flushed, also
	// while the office still drops the rest of a body it did not read
	// (closeUnread).
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	writeFlow(w, data)
}

// writeFlow writes the body of an answer under the floor for devices, so a
// reader that stopped does not hold what the request holds. Another post
// office gets the lower floor of the two as well: its answers are small.
func writeFlow(w http.ResponseWriter, data []byte) {
	fw := newFlowWriter(w, minDeviceRate)
	defer fw.done()
	fw.Write(data)
}

// writeEmpty answers status without a body. Its Content-Length of 0 makes
// the answer whole at once, also when it goes out before the request's
// body is read (a repeat, an upload done): the client sees its end
// without waiting for the office to drop the rest of the body.
func writeEmpty(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeCBOR(w, status, dearpost.ErrorResponse{Error: code, Message: msg})
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	secs := int(d.Seconds()) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
}

func decode(w http.ResponseWriter, data []byte, v any) bool {
	if err := dearpost.Unmarshal(data, v); err != nil {
		if s, ok := w.(*statusWriter); ok && errors.Is(err, dearpost.ErrDecodeLimit) {
			s.overDecodeLimit = true
		}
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
	address string
	// person is the name everything counted for or held for the person is
	// kept under (person.go): the address, unless it changed.
	person   string
	deviceID []byte
	// cert is the certificate without its signature and identity key.
	cert dearpost.DeviceCertificate
	// read is the record of the address as it was read to find the device;
	// nil for a device found in memory. recordOf gives it either way.
	read *dearpost.AddressRecord
	// stored is what the store keeps in memory of a device it read.
	stored *store.KnownDevice
	// onHold is set for a device of the new identity of a rebind whose
	// hold has not ended (PROTOCOL.md, section 6.7).
	onHold bool
	// waiting is set for a device whose active_from has not come, by the
	// office's clock with MaxClockSkew for the device's (section 6.5).
	waiting bool
	// closed is when the address was closed (PROTOCOL.md, section 5.3);
	// deviceAllowed refuses such a device all but what allowedClosed lists.
	closed time.Time
	// away is set for a device of a person who moved to another post
	// office (section 6.8): it takes what still waits for it, and little
	// else (allowedAway).
	away bool
}

var errUnauthorized = errors.New("unauthorized")

// authDevice verifies a request signed by a device key (PROTOCOL.md 9.2)
// whose body has been read. pending, if not nil, is a new record that may
// contain the signing device before it is stored (a device adding itself).
func (o *Office) authDevice(r *http.Request, body []byte, pending *dearpost.AddressRecord) (*deviceAuth, error) {
	p, err := dearpost.ParseRequestAuth(r, body, dearpost.HeaderDevice, o.cfg.Now())
	if err != nil {
		return nil, errUnauthorized
	}
	return o.verifyDevice(r.Context(), p, pending)
}

// signingDevice finds the device that signed a request and checks that it
// may sign, without checking the signature. During a rebind hold the old
// identity's devices still act for the address and the new identity's
// devices wait (onHold). A device of a closed address is found too:
// verifyDevice tells it apart once the signature is checked.
func (o *Office) signingDevice(ctx context.Context, p *dearpost.ParsedRequestAuth, pending *dearpost.AddressRecord) (*deviceAuth, error) {
	id, err := signerID(p)
	if err != nil {
		return nil, err
	}
	a, err := o.storedDevice(ctx, id)
	if !errors.Is(err, store.ErrNotFound) {
		return a, err
	}
	if pending == nil {
		return nil, errUnauthorized
	}
	c, ok := pending.Device(id)
	if !ok || pending.IsRevoked(id) {
		return nil, errUnauthorized
	}
	row, rec, err := o.storedAddress(ctx, pending.Address)
	if err != nil {
		return nil, errUnauthorized
	}
	return &deviceAuth{address: pending.Address, person: row.Person, deviceID: id, cert: c, read: &rec, waiting: notActive(c, o.cfg.Now()), away: row.Left()}, nil
}

// signerID is the device id a request names as its signer.
func signerID(p *dearpost.ParsedRequestAuth) ([]byte, error) {
	id, err := dearpost.FromB64(p.Signer)
	if err != nil || len(id) != dearpost.DeviceIDSize {
		return nil, errUnauthorized
	}
	return id, nil
}

// storedDevice reads a device of this office with the record of its
// address. It returns store.ErrNotFound for a device the office does not
// have, and errUnauthorized for one that may not act for its address.
func (o *Office) storedDevice(ctx context.Context, id []byte) (*deviceAuth, error) {
	addr, err := o.store.DeviceAddress(ctx, id)
	if err != nil {
		return nil, err
	}
	row, rec, err := o.storedAddress(ctx, addr)
	if err == nil && row.Left() || errors.Is(err, store.ErrNotFound) {
		// Either the person changed the address between the two reads,
		// or they moved to another post office.
		cur, derr := o.store.DeviceAddress(ctx, id)
		if errors.Is(derr, store.ErrNotFound) {
			return nil, errUnauthorized
		}
		if derr != nil {
			return nil, derr
		}
		if cur != addr {
			row, rec, err = o.storedAddress(ctx, cur)
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, errUnauthorized
	}
	if err != nil {
		return nil, err
	}
	d := store.KnownDeviceOf(row, rec, id)
	a, err := deviceAt(d, id, o.cfg.Now())
	if err != nil {
		return nil, err
	}
	a.stored, a.read = &d, &rec
	return a, nil
}

// deviceAt judges what the store says of a device at time now.
func deviceAt(d store.KnownDevice, id []byte, now time.Time) (*deviceAuth, error) {
	c, ok := d.Record.DeviceAt(id, now)
	if !ok {
		return nil, errUnauthorized
	}
	return &deviceAuth{address: d.Address, person: d.Person, deviceID: id, cert: c, onHold: d.Record.OnHold(id, now), waiting: notActive(c, now), away: d.Left}, nil
}

// recordOf returns the record of the address of a device that signed a
// request, as it is now if the device was found in memory. Like the
// signature, it counts for nothing once the device may not act for the
// address any more.
func (o *Office) recordOf(ctx context.Context, a *deviceAuth) (dearpost.AddressRecord, error) {
	if a.read != nil {
		return *a.read, nil
	}
	cur, err := o.storedDevice(ctx, a.deviceID)
	if errors.Is(err, store.ErrNotFound) || err == nil && cur.address != a.address {
		err = errUnauthorized
	}
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	a.read = cur.read
	return *a.read, nil
}

// verifyDevice checks the signature of a request against the device key
// and uses up its nonce. Only a device that proved itself learns that its
// address is closed (closed is set); deviceAllowed answers for it.
//
// A device that proved itself is found in memory the next time, while
// nothing about it or its address changes (store.KnownDevice). Anybody can
// name a device: a request that does not prove itself must not show by its
// time that the device was here lately. So its device is read all the
// same, before it is refused.
func (o *Office) verifyDevice(ctx context.Context, p *dearpost.ParsedRequestAuth, pending *dearpost.AddressRecord) (*deviceAuth, error) {
	// Before the memory, so that this refusal takes the same time whether
	// the device is in it or not.
	if err := o.signerBlocked(p.Signer, o.cfg.Now()); err != nil {
		return nil, err
	}
	mark := o.store.KnownMark()
	a := o.deviceInMemory(p)
	known := a != nil
	if !known {
		var err error
		if a, err = o.signingDevice(ctx, p, pending); err != nil {
			return nil, err
		}
	}
	proved := errUnauthorized
	if o.verifySigned(p, a.cert.DeviceKey) == nil {
		proved = o.signerProved(p.Signer, p.Nonce, o.cfg.Now())
	}
	if proved != nil {
		if known {
			if _, err := o.signingDevice(ctx, p, pending); err != nil {
				return nil, err
			}
		}
		return nil, proved
	}
	if !known && a.stored != nil {
		o.store.RememberDevice(a.deviceID, *a.stored, mark)
	}
	var err error
	if a.closed, err = o.addressClosed(ctx, a.address); err != nil {
		return nil, err
	}
	return a, nil
}

// deviceInMemory is signingDevice for a device in memory that may act now,
// or nil.
func (o *Office) deviceInMemory(p *dearpost.ParsedRequestAuth) *deviceAuth {
	id, err := signerID(p)
	if err != nil {
		return nil
	}
	d, ok := o.store.KnownDevice(id)
	if !ok {
		return nil
	}
	a, err := deviceAt(d, id, o.cfg.Now())
	if err != nil {
		return nil
	}
	if checkKnown != nil {
		checkKnown(o, id, d)
	}
	return a
}

// checkKnown, in tests, compares each device found in memory with the
// database.
var checkKnown func(o *Office, id []byte, d store.KnownDevice)

// deviceAllowed answers a device that may not make this request: one of a
// closed address (410 address-closed for all but allowedClosed), one whose
// person moved to another post office (refuseAway, also if the address was
// closed: they follow the person), and one
// that is not active yet, on hold during a rebind or waiting for
// its active_from, which may only prepare itself (allowedInactive).
func (o *Office) deviceAllowed(w http.ResponseWriter, r *http.Request, a *deviceAuth) bool {
	if a.away && !o.refuseAway(w, r, a) || !a.away && !o.refuseClosed(w, r, a) {
		return false
	}
	switch {
	case allowedInactive(r, a):
	case a.onHold:
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "this device becomes active when the rebind hold ends")
		return false
	case a.waiting:
		writeWaiting(w, a.cert)
		return false
	}
	return true
}

// notActive reports whether a device is not active yet: its active_from
// is more than MaxClockSkew ahead of the office's clock (section 6.5).
func notActive(c dearpost.DeviceCertificate, now time.Time) bool {
	return c.ActiveFrom > uint64(now.Add(dearpost.MaxClockSkew).Unix())
}

// writeWaiting refuses a request of a device that is not active yet with
// device-waiting and the device's active_from, which the app shows as the
// time its letters start to leave.
func writeWaiting(w http.ResponseWriter, c dearpost.DeviceCertificate) {
	writeCBOR(w, http.StatusForbidden, dearpost.ErrorResponse{
		Error:      dearpost.ErrCodeDeviceWaiting,
		Message:    "this device is not active yet; it acts for the address from active_from, or once another device confirms it",
		ActiveFrom: c.ActiveFrom,
	})
}

func (o *Office) requireDevice(w http.ResponseWriter, r *http.Request, body []byte) *deviceAuth {
	var a *deviceAuth
	if ha := headAuthOf(r); ha != nil && ha.device != nil {
		if ha.p.Body(body) != nil {
			writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
			return nil
		}
		a = ha.device
	} else {
		var err error
		if a, err = o.authDevice(r, body, nil); err != nil {
			o.authFailed(w, err)
			return nil
		}
	}
	if !o.deviceAllowed(w, r, a) {
		return nil
	}
	return a
}

// refuseClosed answers 410 address-closed to a device of a closed address
// that its record names, for anything but what allowedClosed lists. The
// answer carries the last record: a rebind on hold is in it, whose alert
// went with what waited for the address, so whichever request a device
// makes tells it of the rebind.
func (o *Office) refuseClosed(w http.ResponseWriter, r *http.Request, a *deviceAuth) bool {
	if a.closed.IsZero() || allowedClosed(r, a) {
		return true
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v0/inbox" {
		// The closure emptied it, so what is there came later: another
		// device asked for the deletion of the address, or took it back.
		if items, err := o.store.PendingFor(r.Context(), a.deviceID, 1); err == nil && len(items) > 0 {
			return true
		}
	}
	o.writeClosed(w, r.Context(), a.address, 0, true)
	return false
}

// allowedClosed lists what the devices of a closed address may still do
// (section 5.3): say where its person went, change to another address, for
// which they look up its last record, delete it, and acknowledge the news of
// that, for which refuseClosed opens the inbox.
func allowedClosed(r *http.Request, a *deviceAuth) bool {
	switch r.Method + " " + r.URL.Path {
	case "POST " + dearpost.PathMove, "POST " + dearpost.PathAddressChange, "POST " + dearpost.PathAddressDelete, "POST " + dearpost.PathDeletionCancel,
		"POST /v0/rebind/cancel", "POST /v0/inbox/ack":
		return true
	}
	return r.Method == http.MethodGet && r.URL.Path == "/v0/address/"+a.address
}

// refuseAway answers 410 address-moved, as to anyone who knows the
// address, to a device of a person who moved to another post office, for
// anything but what allowedAway lists.
func (o *Office) refuseAway(w http.ResponseWriter, r *http.Request, a *deviceAuth) bool {
	if a.away && !allowedAway(r) {
		o.writeMoved(w, r.Context(), a.address, 0)
		return false
	}
	return true
}

// allowedAway lists what the devices of a person who moved to another post
// office may still do here until they are forgotten (section 6.8): take
// and acknowledge what waits for them, read the key history, and say what
// becomes of the addresses left here.
func allowedAway(r *http.Request) bool {
	switch r.Method + " " + r.URL.Path {
	case "GET /v0/inbox", "POST /v0/inbox/ack", "GET /v0/stream",
		"POST " + dearpost.PathMove, "POST " + dearpost.PathAddressDelete, "POST " + dearpost.PathDeletionCancel,
		// The answer to a change that was lost (change.go).
		"POST " + dearpost.PathAddressChange:
		return true
	}
	return r.Method == http.MethodGet && (strings.HasPrefix(r.URL.Path, "/v0/items/") || strings.HasPrefix(r.URL.Path, "/v0/kt/"))
}

// allowedInactive lists what a device that is not active yet may do, on
// hold during a rebind or waiting for its active_from (PROTOCOL.md,
// section 6.5): prepare its prekeys and push, read its own record and the
// key transparency log, and keep its inbox open, which holds nothing for
// it until it is active. Whatever acts in the person's name is refused:
// envelopes and uploads, prekey claims and lookups of other addresses,
// blocks and reports, settings, domains and grants, changing, deleting or
// moving the address, and cancelling a rebind (which the identity key
// still can). Its record changes are refused in handleUpdateRecord.
func allowedInactive(r *http.Request, a *deviceAuth) bool {
	if !a.onHold && !a.waiting {
		return true
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /v0/prekeys", "POST /v0/prekeys/replace", "POST /v0/push", "POST /v0/push/remove", "GET /v0/push/gateways",
		"GET /v0/inbox", "POST /v0/inbox/ack", "GET /v0/stream":
		return true
	}
	if r.Method != http.MethodGet {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/v0/items/") || strings.HasPrefix(r.URL.Path, "/v0/kt/") {
		return true
	}
	if strings.HasPrefix(r.URL.Path, "/v0/address/") {
		addr, err := dearpost.NormalizeAddress(r.PathValue("address"))
		return err == nil && addr == a.address
	}
	return false
}

// officeDomain returns the domain a post office signs for, if it is one.
func officeDomain(p *dearpost.ParsedRequestAuth) (string, error) {
	domain := strings.ToLower(p.Signer)
	if _, err := dearpost.NormalizeAddress("xxx@" + domain); err != nil {
		return "", errUnauthorized
	}
	return domain, nil
}

// strangerOf is who asks, for the descriptors a request makes the office
// fetch before its signature is checked (strangers.go).
func (o *Office) strangerOf(r *http.Request) *stranger {
	return &stranger{l: o.strangers, from: o.clientAddr(r)}
}

// verifyOffice checks a request signed by another post office (10.1)
// against its domain key and returns the domain it speaks for. who is nil
// where the caller took care that only domains the operator named get here.
func (o *Office) verifyOffice(ctx context.Context, p *dearpost.ParsedRequestAuth, who *stranger) (string, error) {
	now := o.cfg.Now()
	domain, err := officeDomain(p)
	if err != nil {
		return "", err
	}
	// The caller counts the request against the rate of the domain once it
	// is proved. One past it is refused before the work, like one of a
	// device (signerBlocked).
	if ok, wait := o.fedLimit.peek(domain, now); !ok {
		return "", &errLater{"office-rate", wait}
	}
	if err := o.nonceRoom("office:"+domain, now); err != nil {
		return "", err
	}
	d, err := o.resolver.descriptor(ctx, domain, who)
	switch {
	case errors.Is(err, errLookupsBusy):
		return "", err
	case err != nil:
		return "", errUnauthorized
	}
	if err := p.Verify(d.DomainKey); err != nil {
		// The key may have changed since we cached the descriptor; it is
		// fetched again at most once a minute per domain.
		var fresh bool
		d, fresh, err = o.resolver.get(ctx, domain, true, who)
		switch {
		case errors.Is(err, errLookupsBusy):
			return "", err
		case err != nil || !fresh || p.Verify(d.DomainKey) != nil:
			return "", errUnauthorized
		}
	}
	who.verified()
	known, err := o.rememberedKeyCounts(ctx, domain, d, o.resolver.fetchedAt(domain, d))
	if err != nil {
		return "", err
	}
	if known == nil {
		// One row for good per domain, and whoever owns a domain can make
		// up names under it.
		if ok, wait := o.newDomainKeys.allow(registrable(domain), now); !ok {
			return "", &errNewDomains{wait}
		}
	}
	ok, err := o.store.PinDomainKey(ctx, domain, d.DomainKey.Fingerprint(), now)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errKeyWaits // the key changed while the request was checked
	}
	if !o.nonces.use("office:"+domain, p.Nonce, now) {
		return "", errUnauthorized
	}
	return domain, nil
}

// requireOffice authenticates a request from another post office that has
// no body to read.
func (o *Office) requireOffice(w http.ResponseWriter, r *http.Request) (string, bool) {
	var domain string
	if ha := headAuthOf(r); ha != nil && ha.device == nil {
		if ha.p.Body(nil) != nil {
			writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
			return "", false
		}
		domain = ha.domain
	} else {
		p, err := dearpost.ParseRequestAuth(r, nil, dearpost.HeaderOffice, o.cfg.Now())
		if err != nil {
			writeErr(w, http.StatusUnauthorized, dearpost.ErrCodeUnauthorized, "")
			return "", false
		}
		var ok bool
		if domain, ok = o.verifyOfficeOrFail(w, r, p); !ok {
			return "", false
		}
	}
	return domain, o.countOffice(w, domain)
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
