package office

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Role mail at another post office (PROTOCOL.md, section 12.10). The
// operator's service address may live at another post office. Role mail,
// ordinary email for postmaster@, abuse@ and the other role addresses of
// our old email domains, then goes there: this post office (the
// forwarder) seals it as old email, signed with its own domain key and
// naming the role address in written_to, and delivers it over federation.
// The post office of the service address (the holder) takes such mail
// only for the service address that the forwarding domain's descriptor
// names. Nothing of the message is kept on either side but the sealed
// envelope.

// replyRoleAway answers role mail that cannot reach the service address
// at its post office now. It is temporary: the sender's mail server tries
// again, and the operator learns of it from the log.
var replyRoleAway = smtpd.Reply{Code: 451, Status: "4.4.0", Text: "The operator's address cannot be reached now, try again later"}

// roleClaimTimeout bounds the claim of the service address's prekeys.
const roleClaimTimeout = 30 * time.Second

// roleMailAway reports whether role mail goes to an address at another
// post office.
func (o *Office) roleMailAway() bool {
	pm := o.om.cfg.Postmaster
	_, domain := dearpost.SplitAddress(pm)
	return pm != "" && !o.isLocal(domain)
}

// writtenTo is the role address that forwarded role mail names: the role
// name at the domain it was sent to, and postmaster at the first old email
// domain for the bare <Postmaster> (RFC 5321, section 4.1.1.3).
func (o *Office) writtenTo(p smtpd.Path) string {
	if p.Postmaster {
		domains := o.om.cfg.Domains
		if len(domains) == 0 {
			domains = o.cfg.Domains
		}
		return "postmaster@" + domains[0]
	}
	return strings.ToLower(p.Local) + "@" + strings.ToLower(p.Domain)
}

// ----- forwarder -----

// forwardRoleMail seals role mail for the service address at its post
// office and delivers it there. The envelope id and the remembered
// deliveries work as for old email delivered here (deliverOldEmail), and
// so do the hourly limit of the address and the daily volume of the
// client network, which a message the policy server admitted (admitted)
// already passed. Nothing is stored here: there is no cache room to check.
func (o *Office) forwardRoleMail(ctx context.Context, writtenTo string, from smtpd.Path, fromText, raw, digest []byte, network string, admitted bool) smtpd.Reply {
	now := o.cfg.Now()
	to := o.om.cfg.Postmaster
	mailFrom := string(dearpost.SanitizeHeaderText([]byte(from.Address())))
	id := mac(o.sec.oldEmailID, []byte(to), []byte(mailFrom), digest)[:dearpost.EnvelopeIDSize]
	seen := mac(o.sec.delivered, id)[:16]
	if done, err := o.store.OldEmailDelivered(ctx, seen, now); err != nil {
		return replyLocal
	} else if done {
		return replyDelivered
	}
	if int64(len(raw)) > o.om.cfg.MaxMessageBytes+traceBytes || len(raw) > dearpost.MaxOldEmailMessage {
		return replyTooBig
	}
	key := o.oldMailKey(ctx, to)
	limits := !admitted
	if limits {
		if _, blocked := o.om.recipients.blocked(key, now); blocked {
			return replyFlood
		}
		if network != "" && !o.om.netBytes.peekN(network, float64(len(raw)), int(o.om.cfg.NetworkBytesPerDay), now) {
			return replyNetwork
		}
	}
	// The claim waits for the other post office before a sealer or its
	// memory is taken, so that a slow one holds up no other old email.
	bundle, refused := o.claimForRoleMail(ctx, to, writtenTo)
	if refused != nil {
		return *refused
	}
	wctx, cancel := context.WithTimeout(ctx, sealMemoryWait)
	defer cancel()
	select {
	case o.om.sealers <- struct{}{}:
	case <-wctx.Done():
		return replyResources
	}
	mem := sealMemory(int64(len(raw)))
	if !o.om.sealMemory.Acquire(wctx, mem) {
		<-o.om.sealers
		return replyResources
	}
	// The sealed envelope stays within the budget until it is delivered.
	defer o.om.sealMemory.Release(mem)
	env, err := dearpost.SealOldEmail(dearpost.SealOldEmailOptions{
		Mail: dearpost.OldEmail{
			To:        to,
			WrittenTo: writtenTo,
			Received:  uint64(now.Unix()) / 60 * 60,
			MailFrom:  mailFrom,
			Message:   raw,
		},
		FromText:   fromText,
		EnvelopeID: id,
		OfficeKey:  o.key,
		Recipient:  bundle.Record,
		Prekeys:    bundle.Prekeys,
		Now:        now,
	})
	<-o.om.sealers
	if err != nil {
		o.log.Warn("seal role mail", "err", err)
		return replyLocal
	}
	if r := o.postRoleMail(ctx, writtenTo, env); r != nil {
		return *r
	}
	if limits {
		o.om.recipients.allow(key, now)
		if network != "" {
			o.om.netBytes.takeN(network, float64(len(raw)), int(o.om.cfg.NetworkBytesPerDay), now)
		}
	}
	if err := o.store.MarkOldEmailDelivered(ctx, seen, now.Add(deliveredFor)); err != nil {
		o.log.Warn("remember old email", "err", err)
	}
	o.metrics.forwarded.Add(1)
	return replyDelivered
}

// claimForRoleMail claims the last-resort prekeys of the service address
// to, for the role address writtenTo, and checks the record and its key
// transparency proof as a client does (section 16.7). The verified state
// is kept in memory for the life of the process.
func (o *Office) claimForRoleMail(ctx context.Context, to, writtenTo string) (dearpost.PrekeyBundle, *smtpd.Reply) {
	_, domain := dearpost.SplitAddress(to)
	_, signer := dearpost.SplitAddress(writtenTo)
	path := "/v0/federation/address/" + url.PathEscape(to) + "/prekeys"
	if since := o.om.kt.Since(to); since > 0 {
		path += "?kt_since=" + strconv.FormatUint(since, 10)
	}
	cctx, cancel := context.WithTimeout(ctx, roleClaimTimeout)
	defer cancel()
	a, err := o.fed.call(cctx, domain, outbound{
		method: http.MethodPost,
		path:   path,
		signer: signer,
		small:  dearpost.MustMarshal(dearpost.ClaimRequest{From: writtenTo, OldEmail: true}),
		limit:  maxLookupAnswer,
	})
	if err != nil {
		o.log.Warn("role mail: the post office of the service address does not answer", "domain", domain, "err", err)
		return dearpost.PrekeyBundle{}, &replyRoleAway
	}
	defer a.release()
	if a.status != http.StatusOK {
		var e dearpost.ErrorResponse
		_ = dearpost.Unmarshal(a.data, &e)
		o.log.Warn("role mail: the service address refused it", "status", a.status, "error", e.Error)
		return dearpost.PrekeyBundle{}, &replyRoleAway
	}
	var b dearpost.PrekeyBundle
	if err := dearpost.Unmarshal(a.data, &b); err != nil || b.Record.Verify() != nil || b.Record.Address != to {
		o.log.Warn("role mail: a bad answer for the service address", "domain", domain)
		return dearpost.PrekeyBundle{}, &replyRoleAway
	}
	res, err := o.om.kt.VerifyLookup(to, &b.Record, b.KTProof)
	if err != nil {
		o.log.Error("role mail: the key transparency proof of the service address does not verify", "err", err)
		return dearpost.PrekeyBundle{}, &replyRoleAway
	}
	if res != nil && res.Relinked {
		o.log.Warn("role mail: the service address has a new identity key")
	}
	return b, nil
}

// postRoleMail delivers sealed role mail to the post office of its
// service address (section 10.2), from the role address and with no meta.
func (o *Office) postRoleMail(ctx context.Context, writtenTo string, env dearpost.Envelope) *smtpd.Reply {
	_, domain := dearpost.SplitAddress(env.To)
	_, signer := dearpost.SplitAddress(writtenTo)
	data := dearpost.MustMarshal(env)
	envSum := sha256.Sum256(data)
	prefix := dearpost.DeliveryPrefix(writtenTo, nil, envSum[:])
	h := sha256.New()
	h.Write(prefix)
	h.Write(data)
	size := int64(len(prefix) + len(data))
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second+time.Duration(size)*time.Second/time.Duration(minOfficeRate))
	defer cancel()
	a, err := o.fed.call(cctx, domain, outbound{
		method: http.MethodPost,
		path:   "/v0/federation/envelopes",
		signer: signer,
		body:   io.MultiReader(bytes.NewReader(prefix), bytes.NewReader(data)),
		size:   size,
		sum:    h.Sum(nil),
		limit:  maxLookupAnswer,
	})
	if err != nil {
		o.log.Warn("role mail: the post office of the service address does not answer", "domain", domain, "err", err)
		return &replyRoleAway
	}
	defer a.release()
	switch a.status {
	case http.StatusAccepted:
		return nil
	case http.StatusRequestEntityTooLarge:
		return &replyTooBig
	}
	var e dearpost.ErrorResponse
	_ = dearpost.Unmarshal(a.data, &e)
	o.log.Warn("role mail: the post office of the service address did not take it", "status", a.status, "error", e.Error)
	return &replyRoleAway
}

// ----- holder -----

// takesRoleMail answers 403 and returns false unless this post office
// takes role mail that the post office of domain forwards from the role
// address from to address (section 12.10). First, before anything about
// address is looked at: domain is one the operator named (RoleMailFrom)
// and address is this office's own service address. Then from is a
// service name on domain, whose descriptor names address as its service
// address too, and address takes old email here.
func (o *Office) takesRoleMail(w http.ResponseWriter, ctx context.Context, domain, from, address string) bool {
	ok, err := o.roleMailFor(ctx, domain, from, address)
	switch {
	case err != nil:
		o.internal(w, err)
		return false
	case !ok:
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "old email comes only as role mail for this post office's service address, from the post offices its operator named")
		return false
	}
	return true
}

func (o *Office) roleMailFor(ctx context.Context, domain, from, address string) (bool, error) {
	if !slices.Contains(o.cfg.RoleMailFrom, domain) || address != o.serviceAddress(ctx) {
		return false, nil
	}
	if !dearpost.IsServiceName(from) || !o.oldEmailHere(address) {
		return false, nil
	}
	// The descriptor that the request's signature was checked with.
	d, err := o.resolver.Descriptor(ctx, domain)
	if err != nil {
		return false, err
	}
	if to, ok := d.ServiceAddressOf(from); !ok || to != address {
		return false, nil
	}
	on, _, err := o.addressSettings(ctx, address)
	return on, err
}

// deliverRoleMail stores role mail that another post office forwards to
// the service address of its domain (section 12.10), after the checks of
// takesRoleMail. It is stored as old email: no acceptance, no report tag
// and no first-letter budget, deleted after the old email TTL and never
// returned, charged to the sending domain like its letters, and counted
// in the hourly limit of old email for the address (section 12.6).
func (o *Office) deliverRoleMail(w http.ResponseWriter, r *http.Request, u *store.Upload, info dearpost.EnvelopeInfo, keys sealedTo, snd envelopeSender, sum []byte) {
	ctx := r.Context()
	if !o.takesRoleMail(w, ctx, snd.domain, snd.address, info.To) {
		u.Discard(ctx)
		return
	}
	if err := u.MakeDurable(ctx); err != nil {
		u.Discard(ctx)
		o.writeDeliveryResult(w, err)
		return
	}
	anchor(r)
	rec, err := o.localRecord(ctx, info.To)
	if err != nil {
		u.Discard(ctx)
		switch {
		case errors.Is(err, store.ErrNotFound):
			o.writeDeliveryResult(w, errNoAddress)
		case wasIssued(err):
			o.writeGone(w, ctx, info.To, 0, err)
		default:
			o.writeDeliveryResult(w, err)
		}
		return
	}
	now := o.cfg.Now()
	key := o.oldMailKey(ctx, rec.Address)
	if wait, blocked := o.om.recipients.blocked(key, now); blocked {
		u.Discard(ctx)
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "too much old email for this address now")
		return
	}
	devices := activeDeviceIDs(rec, now)
	switch {
	case len(devices) == 0:
		u.Discard(ctx)
		o.writeDeliveryResult(w, errNoDevices)
		return
	case !keys.any(devices):
		u.Discard(ctx)
		o.writeDeliveryResult(w, errStaleRecord)
		return
	}
	err = u.Commit(ctx, store.Commit{
		Kind:     store.KindEnvelope,
		ID:       info.EnvelopeID,
		Address:  rec.Address,
		Expires:  now.Add(o.om.cfg.TTL).Unix(),
		Devices:  devices,
		Sum:      sum,
		Tags:     o.tagsOf(snd.address),
		NoReturn: true,
	})
	switch {
	case errors.Is(err, store.ErrRepeat):
		o.metrics.repeats.Add(1)
		err = nil
	case err != nil:
		o.refusedBy(err)
	default:
		o.om.recipients.allow(key, now)
		o.metrics.cached.Add(1)
		go o.notify(context.WithoutCancel(ctx), rec.Address, devices)
	}
	o.writeDeliveryResult(w, err)
}
