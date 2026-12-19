package office

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// Old email (PROTOCOL.md, section 12): ordinary email to a DearPost address
// is accepted only for compatibility. It arrives over LMTP from a front
// mail server or over the built-in SMTP receiver, is sealed to the
// recipient's devices at once, and is never written to disk in plain text.
// The post office never sends old email.

// OldMailConfig configures old email.
type OldMailConfig struct {
	// Domains whose old email reaches this post office; nil means none.
	// Mixed domains, whose MX points to another provider, are left out:
	// there old email stays with that provider.
	Domains []string
	// OwnSenders are domains of Domains that also send ordinary email from
	// mailboxes of a front mail server. For the others, an ordinary email
	// claiming to come from them is forged and refused.
	OwnSenders []string
	// FrontMailboxes are addresses on Domains whose ordinary mailbox stays
	// on the front mail server also when they are DearPost addresses:
	// letters come here, ordinary email stays there (section 12.1). The
	// office leaves all ordinary email for them to the front server.
	FrontMailboxes []string
	// Postmaster is the DearPost address that receives mail for the role
	// addresses of RFC 2142 (postmaster, abuse, ...) when this post office
	// takes them. Behind a front mail server they usually stay there.
	Postmaster string
	// InviteBase is the prefix of invitation links in refusals.
	InviteBase string
	// Bulk are the signs of mass mail; nil means DefaultBulkRules.
	Bulk *BulkRules
	// MaxMessageBytes is the largest old email accepted; at most
	// dearpost.MaxOldEmailMessage, 25 MiB by default.
	MaxMessageBytes int64
	// Memory bounds the memory of messages being received; it is shared
	// with the SMTP and LMTP receivers and must hold one message of
	// MaxMessageBytes with its trace fields. Default 128 MiB.
	Memory *smtpd.Budget
	// SealMemory bounds the memory of messages being sealed, apart from
	// receiving, so that messages being received can never starve the
	// sealing of the ones already here. It must hold the sealing of one
	// message of MaxMessageBytes. Default 128 MiB.
	SealMemory *smtpd.Budget
	// PerRecipientHour bounds old email to one address per hour.
	PerRecipientHour int
	// AddressBytes bounds the cached old email of one address; by default
	// the larger of two messages and 1% of the cache.
	AddressBytes int64
	// NetworkBytesPerDay bounds the old email one client network sends in
	// a day; by default the larger of two messages and an eighth of the
	// cache share of old email.
	NetworkBytesPerDay int64
	// TTL is how long unpicked old email stays in the cache (section
	// 12.6); 3 days by default.
	TTL time.Duration
	// Sealers bounds messages sealed at the same time.
	Sealers int
	// LMTPNextHop is the Postfix transport of DearPost addresses, returned
	// by the socketmap "transport" map, e.g. "lmtp:inet:127.0.0.1:2424".
	LMTPNextHop string
	// AuthServID is the authserv-id of the Authentication-Results field
	// (RFC 8601) the front mail server adds, usually its host name. A
	// message the front server could not hand over for 3 days is refused
	// with a delivery notice to its sender only if that field shows the
	// sender is genuine (section 12.7); without AuthServID, or if the front
	// server does not add the field, such messages end with a notice to
	// the recipient only.
	AuthServID string
}

// Defaults of old email (section 12.6).
const (
	defaultOldEmailTTL    = 3 * 24 * time.Hour
	defaultOldMailMessage = 25 << 20
	defaultOldMailMemory  = 128 << 20
	// traceBytes is the most the receivers add to a message, and what a
	// message may grow by on its way through the front mail server.
	traceBytes = 64 << 10
	// queuedTooLong is how long a front mail server may have held a
	// message before a temporary failure ends it instead (section 12.7):
	// the front server would otherwise retry until its own queue lifetime
	// (Postfix maximal_queue_lifetime, which must be longer) and then
	// write a notice of its own, perhaps to a forged sender.
	queuedTooLong = 72 * time.Hour
	// holdTTL bounds room reserved at the end of a message at a front
	// mail server until the front server hands it over by LMTP.
	holdTTL = 10 * time.Minute
	// admittedFor is how long the recipients the policy server admitted
	// are remembered: as long as the front server may retry.
	admittedFor = queuedTooLong + 24*time.Hour
	// maxHolds bounds the reservations of room in memory.
	maxHolds = 100000
	// noticesPerDay bounds the notices of undelivered old email per
	// address.
	noticesPerDay = 20
	// deliveredFor is how long a delivered message is remembered, so that a
	// message retried by its sending server is not delivered twice.
	deliveredFor = 24 * time.Hour
	// sealMemoryFactor is the memory sealing takes beyond the received
	// message: the signed bytes, the encoded object, the ciphertext and the
	// stored envelope.
	sealMemoryFactor = 4
	sealMemoryWait   = 30 * time.Second
	// envelopeOverhead is what sealing adds to a message: the signatures
	// of the office (about 3.4 KB), a sealed key per device (about 1.2 KB)
	// and the encoding, with room to spare.
	envelopeOverhead = 16 << 10
)

// Role addresses of RFC 2142 and RFC 5321, section 4.5.1.
var roleNames = []string{"postmaster", "abuse", "hostmaster", "webmaster", "security", "noc"}

// oldMail is the runtime state of old email.
type oldMail struct {
	cfg        OldMailConfig
	bulk       *BulkRules
	memory     *smtpd.Budget  // received messages
	sealMemory *smtpd.Budget  // messages being sealed
	holds      *roomHolds     // cache room reserved for messages queued at a front server
	admitted   *admissions    // messages queued at a front server, admitted by the policy server
	harvest    *limiter       // per client network: recipients that do not exist
	recipients *limiter       // per address: old email received
	notices    *rollingCounts // per address: notices of undelivered old email in any 24 hours
	netBytes   *leakyCounts   // per client network: bytes of old email received
	instances  *instanceSet   // Postfix message instances with DearPost recipients
	sealers    chan struct{}
	locks      [64]sync.Mutex // per address, striped: room is checked and taken together
	// kt verifies the key transparency proofs of the service address at
	// another post office that role mail is forwarded to (rolemail.go).
	kt *kt.Verifier
}

func newOldMail(cfg OldMailConfig, served []string, cacheBytes int64) (*oldMail, error) {
	cfg.Domains = slices.Clone(cfg.Domains)
	for i, d := range cfg.Domains {
		cfg.Domains[i] = strings.ToLower(d)
		if !slices.Contains(served, cfg.Domains[i]) {
			return nil, errors.New("office: old email domain " + d + " is not served here")
		}
	}
	cfg.OwnSenders = slices.Clone(cfg.OwnSenders)
	for i, d := range cfg.OwnSenders {
		cfg.OwnSenders[i] = strings.ToLower(d)
	}
	cfg.FrontMailboxes = slices.Clone(cfg.FrontMailboxes)
	for i, a := range cfg.FrontMailboxes {
		addr, err := dearpost.NormalizeAddress(a)
		if err != nil {
			return nil, errors.New("office: bad address of a front mailbox")
		}
		if _, domain := dearpost.SplitAddress(addr); !slices.Contains(served, domain) {
			return nil, errors.New("office: a front mailbox is on a domain not served here")
		}
		cfg.FrontMailboxes[i] = addr
	}
	if cfg.Postmaster != "" {
		pm, err := dearpost.NormalizeAddress(cfg.Postmaster)
		if err != nil {
			return nil, errors.New("office: bad postmaster address")
		}
		cfg.Postmaster = pm
	}
	if cfg.InviteBase == "" {
		cfg.InviteBase = dearpost.InviteLinkBase
	}
	if cfg.Bulk == nil {
		cfg.Bulk = DefaultBulkRules()
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = defaultOldMailMessage
	}
	if cfg.MaxMessageBytes > dearpost.MaxOldEmailMessage {
		return nil, errors.New("office: old email size limit above the protocol maximum")
	}
	if cfg.Memory == nil {
		cfg.Memory = smtpd.NewBudget(max(defaultOldMailMemory, cfg.MaxMessageBytes+traceBytes))
	}
	if cfg.SealMemory == nil {
		cfg.SealMemory = smtpd.NewBudget(max(defaultOldMailMemory, sealMemory(cfg.MaxMessageBytes+traceBytes)))
	}
	if cfg.Memory.Total() < cfg.MaxMessageBytes+traceBytes {
		return nil, errors.New("office: old email memory must hold one message of the largest size")
	}
	if cfg.SealMemory.Total() < sealMemory(cfg.MaxMessageBytes+traceBytes) {
		return nil, errors.New("office: old email sealing memory must hold the sealing of one message of the largest size")
	}
	if cfg.PerRecipientHour <= 0 {
		cfg.PerRecipientHour = 60
	}
	if cfg.AddressBytes <= 0 {
		cfg.AddressBytes = max(2*cfg.MaxMessageBytes, cacheBytes/100)
	}
	if cfg.NetworkBytesPerDay <= 0 {
		cfg.NetworkBytesPerDay = max(2*cfg.MaxMessageBytes, cacheBytes/32)
	}
	if cfg.TTL <= 0 {
		cfg.TTL = defaultOldEmailTTL
	}
	if cfg.Sealers <= 0 {
		cfg.Sealers = min(4, max(1, runtime.GOMAXPROCS(0)/2))
	}
	return &oldMail{
		cfg:        cfg,
		bulk:       cfg.Bulk,
		memory:     cfg.Memory,
		sealMemory: cfg.SealMemory,
		holds:      newRoomHolds(),
		admitted:   newAdmissions(),
		harvest:    newLimiter(30, 20),
		recipients: newLimiter(float64(cfg.PerRecipientHour), cfg.PerRecipientHour),
		notices:    newRollingCounts(dayWindow),
		netBytes:   newLeakyCounts(dayWindow),
		instances:  newInstanceSet(time.Hour),
		sealers:    make(chan struct{}, cfg.Sealers),
	}, nil
}

// OldMailMemory splits total bytes of memory for old email between
// receiving and sealing. It fails unless total holds one message of
// maxSize being received and the same message being sealed: about five
// times maxSize.
func OldMailMemory(total, maxSize int64) (receive, seal *smtpd.Budget, err error) {
	one := maxSize + traceBytes
	if total < one+sealMemory(one) {
		return nil, nil, fmt.Errorf("office: old email needs at least %d bytes of memory for messages of %d bytes", one+sealMemory(one), maxSize)
	}
	s := max(sealMemory(one), total/2)
	return smtpd.NewBudget(total - s), smtpd.NewBudget(s), nil
}

// sealMemory is the memory sealing a message of n bytes takes.
func sealMemory(n int64) int64 { return sealMemoryFactor*n + envelopeOverhead }

func (m *oldMail) cleanup(now time.Time) {
	m.holds.cleanup(now)
	m.admitted.cleanup(now)
	m.harvest.cleanup(now)
	m.recipients.cleanup(now)
	m.notices.cleanup(now)
	m.netBytes.cleanup(now)
	m.instances.cleanup(now)
}

func (m *oldMail) lock(address string) *sync.Mutex {
	h := sha256.Sum256([]byte(address))
	return &m.locks[int(h[0])%len(m.locks)]
}

func (o *Office) oldMailDomain(domain string) bool {
	return slices.Contains(o.om.cfg.Domains, strings.ToLower(domain))
}

// oldEmailHere reports whether this post office receives old email for the
// address (section 9.9).
func (o *Office) oldEmailHere(address string) bool {
	_, domain := dearpost.SplitAddress(address)
	return o.oldMailDomain(domain) && !o.keptInFront(address)
}

// keptInFront reports whether the ordinary mailbox of a normalized address
// stays on the front mail server, whether or not it is a DearPost address.
func (o *Office) keptInFront(address string) bool {
	return slices.Contains(o.om.cfg.FrontMailboxes, address)
}

// Replies of the intake. Texts are US-ASCII.
var (
	replyNotOurs    = smtpd.Reply{Code: 550, Status: "5.7.1", Text: "Relaying denied"}
	replyNoSuchUser = smtpd.Reply{Code: 550, Status: "5.1.1", Text: "No such address here"}
	replyHarvest    = smtpd.Reply{Code: 450, Status: "4.7.1", Text: "Too many unknown recipients, try again later"}
	// replyMisrouted answers, over LMTP, a recipient that is not a
	// DearPost address: the front mail server routed it here by mistake,
	// and must keep the mail, never lose it.
	replyMisrouted    = smtpd.Reply{Code: 451, Status: "4.3.0", Text: "Not a DearPost address; the mail server must deliver it elsewhere"}
	replyForged       = smtpd.Reply{Code: 550, Status: "5.7.1", Text: "This domain sends no ordinary email; the sender address is forged"}
	replyBulk         = smtpd.Reply{Code: 550, Status: "5.7.1", Text: strings.TrimPrefix(bulkRefusal, "5.7.1 ")}
	replyAutomatic    = smtpd.Reply{Code: 550, Status: "5.7.1", Text: "Automatic messages such as delivery reports are not accepted here"}
	replyTooBig       = smtpd.Reply{Code: 552, Status: "5.3.4", Text: "Message too big for this address"}
	replyFlood        = smtpd.Reply{Code: 451, Status: "4.7.1", Text: "Too much mail for this address now, try again later"}
	replyNetwork      = smtpd.Reply{Code: 451, Status: "4.7.1", Text: "Too much mail from your network now, try again later"}
	replyUnavailable  = smtpd.Reply{Code: 450, Status: "4.2.0", Text: "Mailbox temporarily unavailable, try again later"}
	replyMailboxFull  = smtpd.Reply{Code: 452, Status: "4.2.2", Text: "Mailbox full, try again later"}
	replyCacheFull    = smtpd.Reply{Code: 452, Status: "4.3.1", Text: "Mailbox cache full, try again later"}
	replyResources    = smtpd.Reply{Code: 452, Status: "4.3.1", Text: "Insufficient system resources, try again later"}
	replyMixed        = smtpd.Reply{Code: 452, Status: "4.5.3", Text: "Too many recipients for one message, send the rest separately"}
	replyLocal        = smtpd.Reply{Code: 451, Status: "4.3.0", Text: "Local error, try again later"}
	replyDelivered    = smtpd.Reply{Code: 250, Status: "2.0.0", Text: "Delivered"}
	replyRecipientOK  = smtpd.Reply{Code: 250, Status: "2.1.5", Text: "Recipient OK"}
	replyHeaderTooBig = smtpd.Reply{Code: 552, Status: "5.3.4", Text: "Message header too large"}
	replyLongLine     = smtpd.Reply{Code: 550, Status: "5.6.0", Text: "Message header line longer than 998 characters"}
)

// rcptResult is the decision on one recipient.
type rcptResult struct {
	reply   smtpd.Reply // Code 0: not a DearPost address here; the mail server decides
	to      string      // DearPost address that receives the message
	role    bool        // a role address routed to the postmaster
	unknown bool        // the address does not exist (counts against harvesting)
}

// roomCheck says how decideRcpt treats the cache room of an address.
type roomCheck struct {
	skip bool  // the caller checks room itself
	own  int64 // room reserved for this message already
	// received is when the front server took the message, if it did
	// (oldMailbox).
	received time.Time
}

// decideRcpt decides on a recipient of old email. The same decision serves
// the policy server at a front mail server and the LMTP and SMTP receivers,
// and it is made again at the end of data. Everything that can be decided
// before the message arrives is decided here, temporary failures included,
// so that a front server refuses during the SMTP session and never has to
// write a notice of its own (section 12.7). size is the declared or the
// real size of the message, 0 if unknown. Room is only looked at, never
// taken: a recipient costs nothing until the message is there.
func (o *Office) decideRcpt(ctx context.Context, from, to smtpd.Path, size int64, rc roomCheck) rcptResult {
	if to.Postmaster {
		return o.roleResult(ctx)
	}
	if !o.oldMailDomain(to.Domain) {
		return rcptResult{}
	}
	local := strings.ToLower(to.Local)
	if slices.Contains(roleNames, local) {
		return o.roleResult(ctx)
	}
	addr, err := dearpost.NormalizeAddress(local + "@" + strings.ToLower(to.Domain))
	if err != nil {
		return rcptResult{reply: replyNoSuchUser, unknown: true}
	}
	if o.keptInFront(addr) {
		return rcptResult{}
	}
	rec, err := o.oldMailbox(ctx, addr, rc.received)
	if errors.Is(err, store.ErrNotFound) && o.reservedName(addr) {
		return rcptResult{} // a mailbox of the front mail server, or nothing
	}
	if noMailbox(err) {
		// Never issued, or closed, left or deleted: one answer.
		return rcptResult{reply: replyNoSuchUser, unknown: true}
	} else if err != nil {
		return rcptResult{reply: replyLocal}
	}
	addr = rec.Address // the one the person has now
	if r := o.checkSender(from); r != nil {
		return rcptResult{reply: *r}
	}
	on, lang, err := o.addressSettings(ctx, addr)
	if err != nil {
		return rcptResult{reply: replyLocal}
	}
	if !on {
		return rcptResult{reply: smtpd.Reply{Code: 550, Status: "5.7.1", Text: o.refusal(ctx, addr, lang)}}
	}
	if size > o.om.cfg.MaxMessageBytes {
		return rcptResult{reply: replyTooBig}
	}
	res := rcptResult{reply: replyRecipientOK, to: addr}
	if rc.skip {
		return res
	}
	if r := o.oldMailRoom(ctx, rec, size, rc.own); r != nil {
		return rcptResult{reply: *r}
	}
	return res
}

// misrouted tells whether a recipient the front mail server passed on by
// LMTP was never a DearPost address, so that the mail must stay with the
// front server. An address that was issued once and is gone is still
// ours: its mail is dropped like any other refused mail.
func (o *Office) misrouted(ctx context.Context, rcpt smtpd.Path, res rcptResult) bool {
	if res.reply.Code != 0 && !res.unknown {
		return false
	}
	addr, err := dearpost.NormalizeAddress(strings.ToLower(rcpt.Local) + "@" + strings.ToLower(rcpt.Domain))
	if err != nil || !o.oldMailDomain(rcpt.Domain) || o.keptInFront(addr) {
		return true
	}
	issued, err := o.store.NameIssued(ctx, dearpost.AddressHash(addr))
	return err != nil || !issued
}

// frontMailbox tells whether a recipient on an old email domain is a
// mailbox only the front mail server can keep: one it is told to keep, or
// a reserved name.
func (o *Office) frontMailbox(to smtpd.Path) bool {
	addr, err := dearpost.NormalizeAddress(strings.ToLower(to.Local) + "@" + strings.ToLower(to.Domain))
	return err == nil && (o.keptInFront(addr) || o.reservedName(addr))
}

// reservedName tells whether the name of an address on one of our domains
// is reserved: such an address is never a DearPost address, and only the
// front mail server can keep a mailbox under it.
func (o *Office) reservedName(address string) bool {
	_, domain := dearpost.SplitAddress(address)
	return o.names.Reserved(address, o.isOwnDomain(domain))
}

func (o *Office) roleResult(ctx context.Context) rcptResult {
	if o.om.cfg.Postmaster == "" {
		return rcptResult{}
	}
	return rcptResult{reply: replyRecipientOK, to: o.postmaster(ctx), role: true}
}

// isRole tells whether a recipient is a role address taken by this post
// office.
func (o *Office) isRole(p smtpd.Path) bool {
	return o.om.cfg.Postmaster != "" &&
		(p.Postmaster || o.oldMailDomain(p.Domain) && slices.Contains(roleNames, strings.ToLower(p.Local)))
}

// checkSender refuses the null sender, envelope senders of bulk sending
// services and forged senders on our DearPost-only domains, which send no
// ordinary email (section 12.9). Role addresses do not get here: they take
// everything.
func (o *Office) checkSender(from smtpd.Path) *smtpd.Reply {
	if from.Null {
		return &replyAutomatic
	}
	if from.Postmaster {
		return nil
	}
	domain := strings.TrimSuffix(strings.ToLower(from.Domain), ".")
	if o.om.bulk.SenderIsBulk(domain) {
		return &replyBulk
	}
	if o.oldMailDomain(domain) && !slices.Contains(o.om.cfg.OwnSenders, domain) {
		return &replyForged
	}
	return nil
}

// oldMailRoom checks, without taking anything, that a message of size
// bytes fits now: the hourly count of the address, its share of the cache,
// the share of all old email, and a device to seal it to. Room reserved
// for other messages counts as taken; own is the room reserved for this
// one.
func (o *Office) oldMailRoom(ctx context.Context, rec dearpost.AddressRecord, size, own int64) *smtpd.Reply {
	now := o.cfg.Now()
	if _, blocked := o.om.recipients.blocked(o.oldMailKey(ctx, rec.Address), now); blocked {
		return &replyFlood
	}
	if r := o.oldMailFits(ctx, rec.Address, size+envelopeOverhead, own); r != nil {
		return r
	}
	if _, err := o.lastResortBundle(ctx, rec); errors.Is(err, store.ErrNotFound) {
		return &replyUnavailable // no device can take it now
	} else if err != nil {
		return &replyLocal
	}
	return nil
}

// oldMailKey is the key of the person of an address in the hourly limit of
// old email.
func (o *Office) oldMailKey(ctx context.Context, address string) string {
	return keyedName(o.sec.memory, "old-email", o.person(ctx, address))
}

// oldMailFits checks that need more bytes fit in the cache share of the
// address and of all old email, counting what is stored and what is
// reserved, less own, the room reserved for this message.
func (o *Office) oldMailFits(ctx context.Context, address string, need, own int64) *smtpd.Reply {
	mine, all, err := o.store.OldEmailBytes(ctx, address)
	if err != nil {
		return &replyLocal
	}
	heldMine, heldAll := o.om.holds.held(address, o.cfg.Now())
	mine += max(0, heldMine-own)
	all += max(0, heldAll-own)
	if mine+need > o.om.cfg.AddressBytes {
		return &replyMailboxFull
	}
	if all+need > o.oldEmailShare() {
		return &replyCacheFull
	}
	return nil
}

// oldEmailShare is what all old email together may take of the cache: the
// share of one other post office (a quarter by default), so that it never
// crowds out letters (section 12.6).
func (o *Office) oldEmailShare() int64 {
	return int64(float64(o.cfg.CacheBytes) * o.cfg.DomainShare)
}

// refusal is the text for old email to an address that turned it off: an
// invitation to write through DearPost, whose page is in the owner's
// language.
func (o *Office) refusal(ctx context.Context, address, language string) string {
	link := dearpost.LanguageLink(o.om.cfg.InviteBase, language)
	if rec, err := o.localRecord(ctx, address); err == nil {
		inv := dearpost.Invitation{Address: address, IdentityFingerprint: rec.IdentityKey.Fingerprint()}
		link = inv.RefusalLink(o.om.cfg.InviteBase, language)
	}
	return refusalText(address, link)
}

// ----- SMTP and LMTP -----

// OldMailBackend returns the backend of the SMTP and LMTP receivers.
func (o *Office) OldMailBackend() smtpd.Backend { return oldMailBackend{o} }

type oldMailBackend struct{ o *Office }

func (b oldMailBackend) Mail(ctx context.Context, s *smtpd.Session, from smtpd.Path, utf8 bool) *smtpd.Reply {
	return nil // senders are judged per recipient: role addresses take everything
}

func (o *Office) networkKey(s *smtpd.Session) string {
	if s.LMTP || !s.ClientIP.IsValid() {
		return "" // behind a front server, the policy server knows the client
	}
	return keyedName(o.sec.memory, "network", smtpd.ClientNetwork(s.ClientIP).String())
}

func (b oldMailBackend) Rcpt(ctx context.Context, t *smtpd.Transaction, to smtpd.Path) smtpd.Reply {
	o := b.o
	if t.Session.LMTP {
		// The front mail server checked the recipient during its own SMTP
		// session (section 12.7) and has the message already. Everything
		// is decided at DATA, where a refusal becomes a silent drop rather
		// than a notice from the front server.
		return replyRecipientOK
	}
	now := o.cfg.Now()
	network := o.networkKey(t.Session)
	if network != "" {
		if _, blocked := o.om.harvest.blocked(network, now); blocked {
			return replyHarvest
		}
	}
	// Over SMTP one reply answers the whole message, so role addresses,
	// which take everything, and DearPost addresses, which refuse mass
	// mail, go in separate messages (RFC 5321, section 4.5.3.1.10).
	if len(t.Rcpts) > 0 && o.isRole(t.Rcpts[0]) != o.isRole(to) {
		return replyMixed
	}
	// Room is only looked at: the message is checked and delivered at
	// DATA, with its real size, under the address's lock.
	res := o.decideRcpt(ctx, t.From, to, t.Size, roomCheck{})
	if res.unknown && network != "" {
		o.om.harvest.allow(network, now)
	}
	switch {
	case res.reply.Code == 0:
		return replyNotOurs
	case !res.reply.OK():
		return res.reply
	}
	if network != "" && !o.om.netBytes.peekN(network, float64(t.Size), int(o.om.cfg.NetworkBytesPerDay), now) {
		return replyNetwork
	}
	return res.reply
}

// Header limits of old email: generous for real mail, bounded for memory.
const (
	maxHeaderFields = 1000
	maxHeaderField  = 64 << 10
)

func (b oldMailBackend) Data(ctx context.Context, t *smtpd.Transaction, m smtpd.Message) []smtpd.Reply {
	o := b.o
	now := o.cfg.Now()
	replies := make([]smtpd.Reply, len(t.Rcpts))
	// Decisions on the content apply to DearPost addresses, not to role
	// addresses.
	content := o.contentRefusal(m.Data)
	h, _ := smtpd.ParseHeader(m.Data, maxHeaderFields, maxHeaderField)
	defer h.Wipe()
	fromField, _ := h.Get("from")
	fromText := dearpost.SanitizeHeaderText(fromField) // part of the message: wiped
	defer clear(fromText)
	digest := sha256.Sum256(m.Data)
	network := o.networkKey(t.Session)
	lmtp := t.Session.LMTP
	// Over LMTP the front server's trace field tells its queue id, by
	// which the policy server admitted the message, and how long it has
	// held the message (section 12.7).
	var queue string
	var final bool
	var received time.Time
	if lmtp {
		tr := readFrontTrace(h)
		received = tr.at
		final = tr.age(now) > queuedTooLong
		for i, id := range frontQueueIDs(h) {
			// Admitted under this id, before a filter of the front
			// server queued the message again; else the newest counts.
			key := keyedName(o.sec.memory, "queue", id)
			if i == 0 {
				queue = key
			}
			if o.om.admitted.knows(key, now) {
				queue = key
				break
			}
		}
	}
	done := map[string]smtpd.Reply{}
	for i, rcpt := range t.Rcpts {
		res := o.decideRcpt(ctx, t.From, rcpt, int64(len(m.Data)), roomCheck{skip: true, received: received})
		if lmtp && o.misrouted(ctx, rcpt, res) {
			// Not a DearPost address: the front server keeps the mail,
			// however long it has held it.
			replies[i] = replyMisrouted
			continue
		}
		if r, ok := done[res.to]; ok && res.to != "" && res.reply.OK() {
			replies[i] = r // two recipients that lead to one address
			continue
		}
		switch {
		case res.reply.Code == 0:
			replies[i] = replyNoSuchUser
		case !res.reply.OK():
			replies[i] = res.reply
		case !res.role && content != nil:
			replies[i] = *content
		default:
			var own int64
			admitted := false
			if queue != "" {
				own = o.om.holds.bytes(holdKey(queue, res.to), now)
				admitted = o.om.admitted.has(queue, res.to, now)
			}
			if res.role && o.roleMailAway() {
				replies[i] = o.forwardRoleMail(ctx, o.writtenTo(rcpt), t.From, fromText, m.Raw, digest[:], network, admitted)
			} else {
				replies[i] = o.deliverOldEmail(ctx, res.to, t.From, fromText, m.Raw, digest[:], network, own, admitted)
			}
			if queue != "" && !replies[i].Temporary() {
				o.om.holds.release(holdKey(queue, res.to))
				o.om.admitted.done(queue, res.to)
			}
		}
		// The front mail server has taken the message already: a
		// permanent refusal now would make it write a notice to a sender
		// that may be forged (section 12.7). The refusals that matter were
		// given during its SMTP session; what is decided only now is
		// dropped. A message it has held too long ends.
		if lmtp {
			switch {
			case replies[i].Permanent():
				replies[i] = smtpd.Discarded(replies[i])
			case replies[i].Temporary() && final && res.to != "" && res.reply.OK() && !res.role:
				replies[i] = o.finalFailure(ctx, res.to, t.From, h, digest[:], replies[i])
			case replies[i].Temporary() && final:
				replies[i] = smtpd.Discarded(replies[i])
			}
		}
		if res.to != "" && res.reply.OK() {
			done[res.to] = replies[i]
		}
	}
	return replies
}

// Unkept decides on an LMTP message the receiver could not keep in memory
// (smtpd.UnkeptBackend). The front server tries it again later, unless it
// has held it too long: then it ends like any other (see finalFailure).
func (b oldMailBackend) Unkept(ctx context.Context, t *smtpd.Transaction, head []byte, why smtpd.Reply) []smtpd.Reply {
	o := b.o
	replies := make([]smtpd.Reply, len(t.Rcpts))
	for i := range replies {
		replies[i] = why
	}
	h, _ := smtpd.ParseHeader(head, maxHeaderFields, maxHeaderField)
	defer h.Wipe()
	tr := readFrontTrace(h)
	if !t.Session.LMTP || tr.age(o.cfg.Now()) <= queuedTooLong {
		return replies
	}
	digest := sha256.Sum256(head)
	for i, rcpt := range t.Rcpts {
		res := o.decideRcpt(ctx, t.From, rcpt, 0, roomCheck{skip: true, received: tr.at})
		switch {
		case o.misrouted(ctx, rcpt, res):
			replies[i] = replyMisrouted
		case res.reply.OK() && !res.role:
			replies[i] = o.finalFailure(ctx, res.to, t.From, h, digest[:], why)
		default:
			replies[i] = smtpd.Discarded(why)
		}
	}
	return replies
}

// contentRefusal is the refusal of a message for its content, which
// applies alike to every DearPost address, or nil.
func (o *Office) contentRefusal(data []byte) *smtpd.Reply {
	h, err := smtpd.ParseHeader(data, maxHeaderFields, maxHeaderField)
	if err != nil {
		return &replyHeaderTooBig
	}
	defer h.Wipe()
	if _, bulk := o.om.bulk.MessageIsBulk(h); bulk {
		return &replyBulk
	}
	// A header line longer than RFC 5322 allows may hide where the front
	// server's filters saw the header section end (section 12.7).
	if smtpd.LongHeaderLine(data) {
		return &replyLongLine
	}
	return nil
}

// deliverOldEmail seals a message to the devices of a local address and
// hands it over like an envelope: directly to a connected device, else to
// the cache. The envelope id is derived from the recipient, the envelope
// sender and the message, and delivered messages are remembered for a
// day, so a message its sending server retries is delivered only once.
// own is the room reserved for the message. A message the policy server
// admitted (admitted) is not held to the hourly and network limits again:
// only the room in the cache can defer it. The limits are counted only
// once the message is delivered, and the address's lock is held only to
// check room and store, not while waiting to seal.
func (o *Office) deliverOldEmail(ctx context.Context, to string, from smtpd.Path, fromText, raw, digest []byte, network string, own int64, admitted bool) smtpd.Reply {
	now := o.cfg.Now()
	mailFrom := string(dearpost.SanitizeHeaderText([]byte(from.Address())))
	// By person, so that a message retried across a change of address is
	// still the same one.
	person, err := o.personOf(ctx, to)
	if err != nil {
		return replyLocal
	}
	id := mac(o.sec.oldEmailID, []byte(person), []byte(mailFrom), digest)[:dearpost.EnvelopeIDSize]
	seen := mac(o.sec.delivered, id)[:16]
	if done, err := o.store.OldEmailDelivered(ctx, seen, now); err != nil {
		return replyLocal
	} else if done {
		return replyDelivered
	}
	if int64(len(raw)) > o.om.cfg.MaxMessageBytes+traceBytes || len(raw) > dearpost.MaxOldEmailMessage {
		return replyTooBig
	}
	limits := !admitted
	if limits {
		if _, blocked := o.om.recipients.blocked(o.oldMailKey(ctx, to), now); blocked {
			return replyFlood
		}
		if network != "" && !o.om.netBytes.peekN(network, float64(len(raw)), int(o.om.cfg.NetworkBytesPerDay), now) {
			return replyNetwork
		}
	}
	rec, err := o.mailboxRecord(ctx, to)
	if noMailbox(err) {
		return replyNoSuchUser
	}
	if err != nil {
		return replyLocal
	}
	to = rec.Address // changed since it was decided on
	need := int64(len(raw)) + envelopeOverhead
	// A first look at the room, so that nothing is sealed in vain; it is
	// checked again under the lock before the message is stored.
	if r := o.oldMailFits(ctx, to, need, own); r != nil {
		return *r
	}
	// Sealing copies the message a few times. That memory is a budget of
	// its own, taken only once a sealer is free, so that waiting messages
	// hold none of it.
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
	bundle, err := o.lastResortBundle(ctx, rec)
	if err != nil {
		<-o.om.sealers
		o.om.sealMemory.Release(mem)
		if errors.Is(err, store.ErrNotFound) {
			return replyUnavailable // no device can take it now
		}
		return replyLocal
	}
	env, err := dearpost.SealOldEmail(dearpost.SealOldEmailOptions{
		Mail: dearpost.OldEmail{
			To:       to,
			Received: uint64(now.Unix()) / 60 * 60,
			MailFrom: mailFrom,
			Message:  raw,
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
		o.om.sealMemory.Release(mem)
		o.log.Warn("seal old email", "err", err)
		return replyLocal
	}
	// The sealed envelope and its stored form stay within the budget until
	// the message is handed over.
	defer o.om.sealMemory.Release(mem)
	if refused := o.storeOldEmail(ctx, rec, env, need, own, now); refused != nil {
		return *refused
	}
	if limits {
		o.om.recipients.allow(o.oldMailKey(ctx, to), now)
		if network != "" {
			o.om.netBytes.takeN(network, float64(len(raw)), int(o.om.cfg.NetworkBytesPerDay), now)
		}
	}
	if err := o.store.MarkOldEmailDelivered(ctx, seen, now.Add(deliveredFor)); err != nil {
		o.log.Warn("remember old email", "err", err)
	}
	return replyDelivered
}

// storeOldEmail stores sealed old email in the cache. Room is checked
// and taken under the address's lock, so that messages delivered at the
// same time cannot together take more than there is.
func (o *Office) storeOldEmail(ctx context.Context, rec dearpost.AddressRecord, env dearpost.Envelope, need, own int64, now time.Time) *smtpd.Reply {
	mu := o.om.lock(rec.Address)
	mu.Lock()
	defer mu.Unlock()
	if r := o.oldMailFits(ctx, rec.Address, need, own); r != nil {
		return r
	}
	// All old email together is charged to one party, as a sending domain
	// is, until each message expires.
	share := o.oldEmailShare()
	q := store.Quota{DomainShare: share, SenderDomain: store.OldEmailParty, Tags: share / store.ChargeOf(0)}
	switch err := o.putOldEmail(ctx, rec, env, now, q); {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrCacheFull), errors.Is(err, store.ErrTooLarge):
		return &replyCacheFull
	case errors.Is(err, errNoDevices):
		return &replyUnavailable
	default:
		o.log.Warn("store old email", "err", err)
		return &replyLocal
	}
}

// putOldEmail stores sealed old email for the active devices of rec, until
// the old email TTL, and wakes them. Its sender field stays empty: old
// email is never returned. A message retried after its delivered mark
// ended has the same id as the one stored: it is a repeat, and delivered.
func (o *Office) putOldEmail(ctx context.Context, rec dearpost.AddressRecord, env dearpost.Envelope, now time.Time, q store.Quota) error {
	devices := activeDeviceIDs(rec, now)
	if len(devices) == 0 {
		return errNoDevices
	}
	data := dearpost.MustMarshal(env)
	err := o.store.PutItem(ctx, store.Item{
		Kind:    store.KindEnvelope,
		ID:      env.EnvelopeID,
		Address: rec.Address,
		Size:    int64(len(data)),
		Expires: now.Add(o.om.cfg.TTL).Unix(),
		Data:    data,
	}, devices, q)
	if err != nil {
		o.refusedBy(err)
		return err
	}
	go o.notify(context.WithoutCancel(ctx), rec.Address, devices)
	return nil
}

// ----- Postfix -----

// holdKey is the key of the room held for a queued message and address.
func holdKey(queue, address string) string { return queue + "\x00" + address }

// PolicyHandler answers a front Postfix (section 12.7): at RCPT time for
// every recipient, and at the end of data for messages with DearPost
// recipients. Mail it should refuse is refused there, during the SMTP
// session, so the sender's own server writes the notice and nobody gets
// mail from us.
func (o *Office) PolicyHandler() smtpd.PolicyHandler {
	return func(ctx context.Context, attrs map[string]string) string {
		switch attrs["protocol_state"] {
		case "RCPT":
			return o.policyRcpt(ctx, attrs)
		case "END-OF-MESSAGE":
			return o.policyEndOfMessage(ctx, attrs)
		}
		return smtpd.PolicyDunno
	}
}

func (o *Office) policyNetwork(attrs map[string]string) string {
	ip, err := netip.ParseAddr(attrs["client_address"])
	if err != nil {
		return ""
	}
	return keyedName(o.sec.memory, "network", smtpd.ClientNetwork(ip.Unmap()).String())
}

func policySize(attrs map[string]string) int64 {
	n, err := strconv.ParseInt(attrs["size"], 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// policyRcpt decides on a recipient at RCPT time. Nothing is reserved or
// taken here: the declared size is only a hint, and a client that never
// sends the message must not hold anything.
func (o *Office) policyRcpt(ctx context.Context, attrs map[string]string) string {
	to, err := smtpd.ParseAddress(attrs["recipient"])
	if err != nil || to.Null {
		return smtpd.PolicyDunno
	}
	from := smtpd.ParseSender(attrs["sender"])
	now := o.cfg.Now()
	network := o.policyNetwork(attrs)
	size := policySize(attrs)
	inst := keyedName(o.sec.memory, "instance", attrs["instance"])
	if network != "" {
		// A network that tried too many unknown addresses waits for every
		// address that could be a DearPost address, so that the answers do
		// not tell which exist. The front server's own mailboxes, kept
		// under reserved names, are not ours to defer.
		if _, blocked := o.om.harvest.blocked(network, now); blocked && o.oldMailDomain(to.Domain) && !o.isRole(to) && !o.frontMailbox(to) {
			return smtpd.PolicyReply(replyHarvest)
		}
	}
	res := o.decideRcpt(ctx, from, to, size, roomCheck{})
	if res.reply.Code == 0 || res.role {
		if attrs["instance"] != "" {
			o.om.instances.add(inst, "", now)
		}
		return smtpd.PolicyDunno // not ours: the mail server decides
	}
	if res.unknown && network != "" {
		o.om.harvest.allow(network, now)
	}
	if !res.reply.OK() {
		return smtpd.PolicyReply(res.reply)
	}
	if network != "" && !o.om.netBytes.peekN(network, float64(size), int(o.om.cfg.NetworkBytesPerDay), now) {
		return smtpd.PolicyReply(replyNetwork)
	}
	if attrs["instance"] != "" {
		o.om.instances.add(inst, res.to, now)
	}
	return smtpd.PolicyDunno
}

// policyEndOfMessage admits a message with DearPost recipients once it is
// there, with its real size: for each address it checks the hourly limit
// and the room, and reserves the room until the front server hands the
// message over by LMTP; then it counts the hour and the bytes of the
// client network, and remembers the admitted recipients by the front
// server's queue id, so that LMTP does not apply those limits again. It
// refuses only when every recipient is a DearPost address: the front
// server's own mailboxes are not ours to refuse for. A recipient of a
// mixed message that does not fit now is not admitted and is decided at
// LMTP.
func (o *Office) policyEndOfMessage(ctx context.Context, attrs map[string]string) string {
	now := o.cfg.Now()
	in := o.om.instances.take(keyedName(o.sec.memory, "instance", attrs["instance"]), now)
	if in == nil || len(in.addrs) == 0 {
		return smtpd.PolicyDunno
	}
	all := in.others == 0
	size := policySize(attrs)
	network := o.policyNetwork(attrs)
	if size > o.om.cfg.MaxMessageBytes {
		if all {
			return smtpd.PolicyReply(replyTooBig)
		}
		return smtpd.PolicyDunno
	}
	limit := int(o.om.cfg.NetworkBytesPerDay)
	if network != "" && !o.om.netBytes.peekN(network, float64(size*int64(len(in.addrs))), limit, now) {
		if all {
			return smtpd.PolicyReply(replyNetwork)
		}
		return smtpd.PolicyDunno
	}
	var queue string
	if id := attrs["queue_id"]; id != "" && len(id) <= 64 && isQueueIDText(id) {
		queue = keyedName(o.sec.memory, "queue", id)
	}
	ad := &admission{network: network, addrs: map[string]struct{}{}, expires: now.Add(admittedFor)}
	var refusal *smtpd.Reply
	for _, addr := range in.addrs {
		if r := o.admitOldEmail(ctx, queue, addr, network, size, now); r != nil {
			if refusal == nil {
				refusal = r
			}
			continue
		}
		ad.addrs[addr] = struct{}{}
	}
	if refusal != nil && all {
		for addr := range ad.addrs {
			o.om.holds.release(holdKey(queue, addr))
		}
		return smtpd.PolicyReply(*refusal)
	}
	if len(ad.addrs) == 0 || queue == "" {
		// Without a queue id LMTP cannot know the message admitted, so
		// it applies and counts the limits itself.
		return smtpd.PolicyDunno
	}
	for addr := range ad.addrs {
		o.om.recipients.allow(o.oldMailKey(ctx, addr), now)
	}
	if network != "" {
		ad.bytes = float64(size * int64(len(ad.addrs)))
		o.om.netBytes.takeN(network, ad.bytes, limit, now)
	}
	o.om.admitted.add(queue, ad)
	return smtpd.PolicyDunno
}

// admitOldEmail checks, under the address's lock, that a message of size
// bytes may go to address now, and reserves its room for the queued
// message.
func (o *Office) admitOldEmail(ctx context.Context, queue, address, network string, size int64, now time.Time) *smtpd.Reply {
	mu := o.om.lock(address)
	mu.Lock()
	defer mu.Unlock()
	if _, blocked := o.om.recipients.blocked(o.oldMailKey(ctx, address), now); blocked {
		return &replyFlood
	}
	need := size + envelopeOverhead
	if r := o.oldMailFits(ctx, address, need, 0); r != nil {
		return r
	}
	if queue == "" {
		return nil
	}
	// The holds of one client network stay within its daily bytes also
	// when its messages end at the same time: the daily count is taken
	// only after the holds.
	if !o.om.holds.reserve(holdKey(queue, address), address, network, need, size, o.om.cfg.NetworkBytesPerDay, now.Add(holdTTL), now) {
		return &replyResources
	}
	return nil
}

// releaseMessage gives back what the policy server reserved and counted
// for a queued message that was refused or aborted after all.
func (o *Office) releaseMessage(ctx context.Context, queue string) {
	if queue == "" {
		return
	}
	ad := o.om.admitted.take(queue)
	if ad == nil {
		return
	}
	for addr := range ad.addrs {
		o.om.holds.release(holdKey(queue, addr))
		o.om.recipients.refund(o.oldMailKey(ctx, addr))
	}
	if ad.network != "" {
		o.om.netBytes.give(ad.network, ad.bytes)
	}
}

// MilterHandler decides on a message at the end of data at a front
// Postfix, before Postfix queues it (section 12.7). When every recipient
// is a DearPost address, whatever would refuse the message at LMTP time
// refuses it here instead, in the SMTP session, so the connecting server
// writes any notice and nothing is dropped later: its content (mass mail,
// a header too large), its real size, and, for a recipient the policy
// server did not admit, a fresh decision. A message for a recipient of the
// front server too always goes on; LMTP drops it for the DearPost
// recipients that refuse it.
func (o *Office) MilterHandler() smtpd.MilterHandler {
	return o.milterEnd
}

// MilterAbort gives back what was reserved for a message the front server
// aborted before its end.
func (o *Office) MilterAbort() func(queueID string) {
	return func(queueID string) {
		if isQueueIDText(queueID) {
			o.releaseMessage(context.Background(), keyedName(o.sec.memory, "queue", queueID))
		}
	}
}

func (o *Office) milterEnd(ctx context.Context, m *smtpd.MilterMessage) smtpd.Reply {
	now := o.cfg.Now()
	var content *smtpd.Reply
	if m.Size > o.om.cfg.MaxMessageBytes {
		content = &replyTooBig
	} else {
		content = o.contentRefusal(m.Header)
	}
	var queue string
	if m.QueueID != "" && isQueueIDText(m.QueueID) {
		queue = keyedName(o.sec.memory, "queue", m.QueueID)
	}
	var (
		temp, perm *smtpd.Reply
		delivered  bool
	)
	for _, rcpt := range m.Rcpts {
		res := o.decideRcpt(ctx, m.From, rcpt, m.Size, roomCheck{skip: true})
		if res.reply.Code == 0 {
			return smtpd.Reply{} // a recipient of the front server: not ours to refuse
		}
		reply := res.reply
		switch {
		case !reply.OK():
		case res.role:
			// Role addresses take everything within the size limit.
			if m.Size > o.om.cfg.MaxMessageBytes {
				reply = replyTooBig
			}
		case content != nil:
			reply = *content
		case queue != "" && o.om.admitted.has(queue, res.to, now):
			// Admitted at the end of data, with its room reserved.
		default:
			reply = o.decideRcpt(ctx, m.From, rcpt, m.Size, roomCheck{}).reply
		}
		switch {
		case reply.Temporary() && temp == nil:
			temp = &reply
		case reply.Permanent() && perm == nil:
			perm = &reply
		case reply.OK():
			delivered = true
		}
	}
	switch {
	case temp != nil:
		o.releaseMessage(ctx, queue)
		return *temp // the sending server tries the whole message again
	case perm != nil && !delivered:
		o.releaseMessage(ctx, queue)
		return *perm
	}
	// Delivered to some recipients and refused for others, which happens
	// only if something changed since RCPT time: one reply cannot say both,
	// so the message goes on and LMTP drops it for the others.
	return smtpd.Reply{}
}

// SocketmapHandler answers Postfix socketmap lookups (section 12.7):
// "recipient" finds DearPost addresses (for virtual_mailbox_maps) and
// "transport" names the LMTP next hop for them (for transport_maps). With
// a postmaster set, the role addresses on old email domains are found too:
// the office passes their mail to the postmaster.
func (o *Office) SocketmapHandler() smtpd.SocketmapHandler {
	return func(ctx context.Context, name, key string) (string, string) {
		if name != "recipient" && name != "transport" {
			return smtpd.SocketmapPerm, "unknown map"
		}
		if strings.HasPrefix(key, "@") || !strings.Contains(key, "@") {
			return smtpd.SocketmapNotFound, "" // domain-wide keys are never DearPost addresses
		}
		addr, err := dearpost.NormalizeAddress(key)
		if err != nil {
			return smtpd.SocketmapNotFound, ""
		}
		local, domain := dearpost.SplitAddress(addr)
		if !o.oldMailDomain(domain) {
			return smtpd.SocketmapNotFound, ""
		}
		if o.keptInFront(addr) {
			return smtpd.SocketmapNotFound, ""
		}
		if !o.isRole(smtpd.Path{Local: local, Domain: domain}) {
			_, err := o.homeRecord(ctx, addr)
			if wasIssued(err) && name == "transport" {
				// Closed, left or deleted: nobody can write there, but
				// the front server may hold mail it took before. It
				// hands that to the post office, which decides, rather
				// than write a notice to a sender that may be forged.
				err = nil
			}
			if noMailbox(err) {
				return smtpd.SocketmapNotFound, ""
			} else if err != nil {
				return smtpd.SocketmapTemp, "database"
			}
		}
		if name == "recipient" {
			return smtpd.SocketmapOK, "dearpost"
		}
		if o.om.cfg.LMTPNextHop == "" {
			return smtpd.SocketmapNotFound, ""
		}
		return smtpd.SocketmapOK, o.om.cfg.LMTPNextHop
	}
}

// HeaderChecks returns Postfix header_checks for the configured mass mail
// signs.
func (o *Office) HeaderChecks() string { return o.om.bulk.HeaderChecks() }
