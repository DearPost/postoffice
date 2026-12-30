package office

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/regdomain"
	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Abuse resistance (PROTOCOL.md, section 13). Every rule here reacts to
// behaviour no person shows when writing letters to people they know: many
// first letters a day, first letters that several recipients report,
// prekey claims that are never followed by a letter. Honest people never
// meet these limits.

const (
	dayWindow = 24 * time.Hour

	// A first letter is a letter without the recipient's acceptance
	// (section 13.2). Local senders start with baseFirstLetters new
	// recipients a day; every 5 replies they receive add one, up to
	// maxFirstLetters; every report costs reportCost. A sender is silenced,
	// and cannot start conversations until the reports fade, once it has
	// silenceReports reports and fewer than silenceRatio replies per
	// report. One reporter counts at most once per sender (see handleReport),
	// so silencing takes several people.
	baseFirstLetters = 20
	maxFirstLetters  = 60
	reportCost       = 3
	silenceReports   = 5
	silenceRatio     = 8

	// A sender from another post office: at most remoteFirstLetters new
	// recipients here a day, none once remoteSilenceReports people here
	// reported it (with the same ratio to its replies here).
	remoteFirstLetters   = maxFirstLetters
	remoteSilenceReports = 3

	// A domain starts at domainBaseLetters first letters a day, gains
	// domainLettersPerDay for every day of age up to 30 days and one for
	// every two replies its people get here (up to domainMaxReplyBonus),
	// and loses domainReportCost for every person here who reported one of
	// its senders. It is silenced at domainSilenceReports reporters with
	// fewer than domainSilenceRatio replies per report.
	domainBaseLetters    = 50
	domainLettersPerDay  = 50
	domainMinLetters     = 5
	domainMaxReplyBonus  = 1000
	domainReportCost     = 10
	domainSilenceReports = 50
	domainSilenceRatio   = 4

	// A reporting post office adds at most fedReportSlots reports about
	// one sender in reportDays, however many people it serves: it can
	// vouch for its reporters, and it can also lie.
	fedReportSlots = 2
	// Replies to the people of one other post office add at most
	// remoteReplySlots to a sender's standing in reportDays, for the same
	// reason: that post office issues the acceptances its people hold, and
	// it can invent people. Post offices count by registrable domain, so
	// subdomains of one owner share their slots, and replies to the people
	// of all other post offices together add at most remoteReplyTotal.
	remoteReplySlots = 10
	remoteReplyTotal = 30

	// A report counts for reportDays after the letter arrived; the hashes
	// that make a reporter count once are kept as long. A reply counts once
	// per pair of people in the same time.
	reportDays = 30
	// A delivery tag is accepted a little longer: the reporting post
	// office waits before it sends a report and retries for a week.
	fedTagDays = reportDays + 10
	// Reports for other post offices wait a random time in this range, so
	// that their arrival does not tell when the recipient read the letter.
	reportDelayMin = 6 * time.Hour
	reportDelayMax = 48 * time.Hour
	reportRetryFor = 7 * dayWindow

	// Distinct addresses a person may look up or claim prekeys for a day.
	lookupTargets = 200

	// Lookups of addresses that do not exist (section 13.5): per writer
	// of another post office a few at once and writerMissesPerDay a day, so
	// that a handful of writers cannot spend their post office's budget
	// quickly; per post office a budget that grows with the distinct
	// existing addresses it looked up. While that budget is spent, each
	// writer that has missed less than writerMissFloor times today is
	// still served, from a second budget of the same size, so a few
	// abusive accounts cannot shut out the honest people of their post
	// office: they spend the second budget only writerMissFloor at a time,
	// and a post office that invents writers gets twice its budget at most.
	// Requests with a valid acceptance from the address are not limited.
	// This post office holds its own people to the same per-writer limit
	// before it asks another post office.
	writerMissesPerDay  = 10
	writerMissesBurst   = 5
	writerMissFloor     = 2
	domainMissesPerDay  = 200
	domainMissesMaxPlus = 5000

	// Claims of a writer for one recipient that are free before a letter
	// follows (section 13.5).
	freeClaims = 3

	// One-time prekeys of one device (section 13.5). A claim with a valid
	// acceptance from the recipient comes from someone it wrote to: it gets
	// one while the device has any, up to historyPerHour an hour. Other
	// claims get one only while the device keeps more than historyReserve,
	// up to strangerPerHour an hour (strangerBurst at once) for all of them
	// together, and each requesting post office and each local writer only
	// its own share of that. Past that, claims get the last-resort prekey:
	// letters still go out, and nobody can empty the stock.
	//
	// The hourly rates are low for a stock of 10. Whoever spends the part
	// for strangers sees when it is full again, so that the device was
	// online (section 14), and that part is only 5: a post office gets it
	// about once in 5 hours. No post office can take it all at once either.
	//
	// A device silent for weeks has no valid last-resort prekey left. Then
	// other claims get one-time prekeys, within the same limits, down to
	// silentReserve: only a letter that waits brings such a device back
	// (its app may be closed, which no silent push opens), and a first
	// letter could never be written to it. The last silentReserve stay for
	// people the owner wrote to, whom strangers must not lock out.
	historyReserve     = 5
	silentReserve      = 2
	historyPerHour     = 10
	historyBurst       = 20
	strangerPerHour    = 3
	strangerBurst      = 12
	domainSharePerHour = 1
	domainShareBurst   = 4
	writerSharePerHour = 1
	writerShareBurst   = 2
	// lowPrekeys is the stock of one-time prekeys below which a device is
	// asked to upload more: above historyReserve, which strangers never
	// take, so that their claims too lead to a refill, and well below the
	// 10 a device keeps, so that not every letter does.
	lowPrekeys = dearpost.LowOneTimeStock
)

// abuse holds the in-memory state of section 13.
type abuse struct {
	firstLetters   *distinctTargets // per sender: new recipients today
	lookups        *distinctTargets // per local address: addresses looked up today
	domains        *leakyCounts     // per remote dom: first letters received
	claims         *claimGuard      // per (writer, recipient)
	historyClaims  *limiter         // per device: one-time prekeys for claims with an acceptance
	strangerClaims *limiter         // per device: one-time prekeys for other claims
	domainShares   *limiter         // per (device, requesting domain)
	writerShares   *limiter         // per (device, local writer)
	reportLimit    *limiter         // per reporter
	writerMisses   *limiter         // per (remote domain, writer): lookups of missing addresses
	writerMissDay  *leakyCounts     // per (remote domain, writer): misses today, up to writerMissFloor
	ownMisses      *limiter         // per (local writer, other post office): lookups of missing addresses there
	ownMissDay     *rollingCounts   // per (local writer, other post office): the same in any 24 hours
	ownWaiting     *flightCounts    // per local writer: requests to other post offices waiting for their turn
	ownFlights     *flightCounts    // per local writer: requests to other post offices in flight
	ownTurns       *flightCounts    // per (local writer, other post office): the same
	domainMisses   *leakyCounts     // per remote dom: lookups of missing addresses
	floorMisses    *leakyCounts     // per remote dom: misses of writers below the floor once domainMisses is spent
	domainHits     *decayingCounts  // per group and name of a remote dom: distinct existing addresses looked up
	hitSeen        *seenSet         // (group or name of a remote dom, address) looked up today
	pushLow        *limiter         // per device: push signals for a low stock, which share its push window with letters'
}

func newAbuse() *abuse {
	return &abuse{
		firstLetters:   newDistinctTargets(dayWindow),
		lookups:        newDistinctTargets(dayWindow),
		domains:        newLeakyCounts(dayWindow),
		claims:         newClaimGuard(freeClaims),
		historyClaims:  newLimiter(historyPerHour, historyBurst),
		strangerClaims: newLimiter(strangerPerHour, strangerBurst),
		domainShares:   newLimiter(domainSharePerHour, domainShareBurst),
		writerShares:   newLimiter(writerSharePerHour, writerShareBurst),
		reportLimit:    newLimiter(20.0/24, 10),
		writerMisses:   newLimiter(writerMissesPerDay/24.0, writerMissesBurst),
		writerMissDay:  newLeakyCounts(dayWindow),
		ownMisses:      newLimiter(writerMissesPerDay/24.0, writerMissesBurst),
		ownMissDay:     newRollingCounts(dayWindow),
		ownWaiting:     newFlightCounts(),
		ownFlights:     newFlightCounts(),
		ownTurns:       newFlightCounts(),
		domainMisses:   newLeakyCounts(dayWindow),
		floorMisses:    newLeakyCounts(dayWindow),
		domainHits:     newDecayingCounts(dayWindow),
		hitSeen:        newSeenSet(dayWindow),
		pushLow:        newLimiter(1, 1),
	}
}

func (a *abuse) cleanup(now time.Time) {
	a.firstLetters.cleanup(now)
	a.lookups.cleanup(now)
	a.domains.cleanup(now)
	a.claims.cleanup(now)
	a.domainMisses.cleanup(now)
	a.writerMissDay.cleanup(now)
	a.floorMisses.cleanup(now)
	a.ownMissDay.cleanup(now)
	a.domainHits.cleanup(now)
	a.hitSeen.cleanup(now)
	for _, l := range []*limiter{a.historyClaims, a.strangerClaims, a.domainShares, a.writerShares, a.reportLimit, a.writerMisses, a.ownMisses, a.pushLow} {
		l.cleanup(now)
	}
}

// reportWeight is what one reporter adds: "abuse" counts whole,
// "unwanted" half.
func reportWeight(reason string) float64 {
	if reason == dearpost.ReportAbuse {
		return 1
	}
	return 0.5
}

// silenced reports whether a sender with these counters has at least
// reports reports and fewer than ratio replies per report.
func silenced(st store.Standing, reports, ratio float64) bool {
	return st.Reports >= reports && st.Reports*ratio > st.Accepted
}

// firstLetterLimit is the number of new recipients a local sender may
// write to in a day.
func firstLetterLimit(st store.Standing) int {
	if silenced(st, silenceReports, silenceRatio) {
		return 0
	}
	l := baseFirstLetters + min(maxFirstLetters-baseFirstLetters, int(st.Accepted/5)) - int(math.Round(reportCost*st.Reports))
	return max(1, min(maxFirstLetters, l))
}

// domainFirstLetterLimit is the number of first letters this post office
// takes from another domain in a day. A new domain starts small and grows
// with age and with the replies its people receive.
func domainFirstLetterLimit(age time.Duration, st store.Standing) int {
	if silenced(st, domainSilenceReports, domainSilenceRatio) {
		return 0
	}
	days := min(30, int(age.Hours()/24))
	l := domainBaseLetters + domainLettersPerDay*days + min(domainMaxReplyBonus, int(st.Accepted/2)) - int(math.Round(domainReportCost*st.Reports))
	return max(domainMinLetters, l)
}

// suffixFirstLetters is the number of first letters this post office takes
// in a day from all names under one private suffix together: what a domain
// of full age gets without replies. Each name has its own age and standing,
// and so its own limit within it.
var suffixFirstLetters = domainFirstLetterLimit(30*dayWindow, store.Standing{})

func (o *Office) tooMany(w http.ResponseWriter, code string, wait time.Duration, msg string) {
	retryAfter(w, wait)
	writeErr(w, http.StatusTooManyRequests, code, msg)
}

// standingKey is the key of a sender's standing: a keyed hash, so the
// table holds no addresses.
func (o *Office) standingKey(address string) []byte {
	return mac(o.sec.standing, []byte(address))[:16]
}

// personKey names a person in the standing and in the hashes that make a
// report or a reply count once: the first address of a person here, so
// that a change of address sheds nothing (section 6.8), and the address
// itself of a person at another post office. A post office that knows
// which addresses share one registration account returns the keyed hash
// of the account instead, so that the three addresses of one account count
// as one person (sections 13.2 and 13.3).
func (o *Office) personKey(ctx context.Context, address string) string { return o.person(ctx, address) }

// ----- acceptances and first letters (section 13.2) -----

// issueAcceptance states that from wrote to to. office is the served domain
// it is issued under: the domain of from when this post office took the
// letter, the domain of to when it delivers it. The tag is made with the
// key of the current epoch.
func (o *Office) issueAcceptance(ctx context.Context, from, to, office string, now time.Time) (dearpost.Acceptance, error) {
	epoch := dearpost.AcceptanceKeyEpoch(now)
	key, err := o.acceptanceKey(ctx, epoch, true)
	if err != nil {
		return dearpost.Acceptance{}, err
	}
	exp := dearpost.AcceptanceEpochExpiry(epoch)
	return dearpost.Acceptance{V: dearpost.Version, From: from, To: to, Office: office, Expires: exp,
		Tag: dearpost.ReferenceAcceptanceTag(key, epoch, from, to, office, exp)}, nil
}

// ownAcceptance reports whether a is one this post office issued. Only the
// issuing post office can check one.
func (o *Office) ownAcceptance(a dearpost.Acceptance) bool { return o.isLocal(a.Office) }

// accepted reports whether list holds a current acceptance issued here
// that from wrote to to. It needs no records and no requests: the tag
// proves it, checked in constant time with the key of the epoch the tag
// names, which must be the epoch of its expiry. It names the addresses of
// its time: any address of a person here stands for the person (sections
// 6.8 and 13.2).
func (o *Office) accepted(ctx context.Context, list []dearpost.Acceptance, from, to string, now time.Time) bool {
	ok := false
	for _, a := range list {
		if !o.ownAcceptance(a) || !a.Current(now) || a.CheckShape() != nil ||
			len(a.Tag) != 4+dearpost.TagMACSize {
			continue
		}
		epoch := binary.BigEndian.Uint32(a.Tag)
		if dearpost.AcceptanceEpochExpiry(epoch) != a.Expires {
			continue
		}
		key, err := o.acceptanceKey(ctx, epoch, false)
		if err != nil {
			o.log.Warn("acceptance key", "err", err)
			continue
		}
		if key == nil {
			continue
		}
		if hmac.Equal(dearpost.ReferenceAcceptanceTag(key, epoch, a.From, a.To, a.Office, a.Expires), a.Tag) &&
			o.samePerson(ctx, a.From, from) && o.samePerson(ctx, a.To, to) {
			ok = true
		}
	}
	return ok
}

// othersAcceptances returns the acceptances in list that other post
// offices issued; they go on in the delivery's meta.
func (o *Office) othersAcceptances(list []dearpost.Acceptance) []dearpost.Acceptance {
	var out []dearpost.Acceptance
	for _, a := range list {
		if !o.ownAcceptance(a) {
			out = append(out, a)
		}
	}
	return out
}

// acceptancesFor are the acceptances a recipient's devices get with a
// letter from from: the one this post office issues and, for a letter
// from another post office, the one that post office sent along (remote),
// passed on unchecked if it is about this letter. One post office serving
// both people issues one.
func (o *Office) acceptancesFor(ctx context.Context, from, to string, remote *dearpost.Acceptance, now time.Time) ([]dearpost.Acceptance, error) {
	_, fromDomain := dearpost.SplitAddress(from)
	_, toDomain := dearpost.SplitAddress(to)
	issuer := toDomain
	if o.isLocal(fromDomain) {
		issuer = fromDomain
	}
	var out []dearpost.Acceptance
	if !o.isLocal(fromDomain) && remote != nil && remote.From == from && remote.To == to && remote.Office == fromDomain && remote.CheckShape() == nil {
		out = append(out, *remote)
	}
	own, err := o.issueAcceptance(ctx, from, to, issuer, now)
	if err != nil {
		return nil, err
	}
	return append(out, own), nil
}

// countReply raises the standing of a sender whose letter was a reply to
// correspondent, and of its domain if it is remote (remoteDomain). Each
// counts once per pair of people in reportDays, like reports: a pair of
// accounts writing to each other every day counts once a month, and a
// person here counts once per sending domain. Replies to the people of one
// other post office add at most remoteReplySlots to a sender.
func (o *Office) countReply(ctx context.Context, sender, correspondent, remoteDomain string, now time.Time) {
	_, cDomain := dearpost.SplitAddress(correspondent)
	person := o.personKey(ctx, correspondent)
	sender = o.personKey(ctx, sender)
	e := store.ReplyEffect{
		Sender:     o.standingKey(sender),
		SenderOnce: mac(o.sec.reportSeen, []byte("reply-pair"), []byte(person), []byte(sender))[:16],
		Expires:    now.Add(reportDays * dayWindow),
		Now:        now,
	}
	if !o.isLocal(cDomain) {
		office := domOf(cDomain).group
		for i := range remoteReplySlots {
			e.SenderSlots = append(e.SenderSlots, mac(o.sec.reportSeen, []byte("reply-office"), []byte(office), []byte(sender), []byte{byte(i)})[:16])
		}
		for i := range remoteReplyTotal {
			e.TotalSlots = append(e.TotalSlots, mac(o.sec.reportSeen, []byte("reply-total"), []byte(sender), []byte{byte(i)})[:16])
		}
	}
	if remoteDomain != "" {
		e.Domain = domOf(remoteDomain).unit()
		e.DomainOnce = mac(o.sec.reportSeen, []byte("reply-domain"), []byte(person), []byte(e.Domain))[:16]
	}
	if _, _, err := o.store.CountReply(ctx, e); err != nil {
		o.log.Warn("standing", "err", err)
	}
}

// admitLetter applies section 13.2 at the sender's post office. A letter
// with an acceptance this post office issued, saying that the recipient
// wrote to the sender, is a reply; any other letter is a first letter and
// spends the sender's daily budget of new recipients. The decision depends
// on nothing the recipient or another post office controls. It reports
// whether the letter to to is a first letter and whether it may go on; the
// caller calls settle once, when it knows whether the letter was taken.
func (o *Office) admitLetter(w http.ResponseWriter, ctx context.Context, snd envelopeSender, to string) (first bool, settle func(taken bool), ok bool) {
	now := o.cfg.Now()
	if o.accepted(ctx, snd.acceptances, to, snd.address, now) {
		o.countReply(ctx, snd.person, to, "", now)
		return false, func(bool) {}, true
	}
	st, err := o.store.SenderStanding(ctx, o.standingKey(snd.person), now)
	if err != nil {
		o.internal(w, err)
		return false, nil, false
	}
	key, target := keyedName(o.sec.memory, "first", snd.person), keyedHash64(o.sec.memory, o.person(ctx, to))
	if ok, wait := o.ab.firstLetters.begin(key, target, firstLetterLimit(st), now); !ok {
		o.tooMany(w, dearpost.ErrCodeFirstLetterLimit, wait, "too many first letters today; the letter waits")
		return false, nil, false
	}
	// The recipient is given back only if no letter to it was taken and
	// none is still in flight: a letter that fails while another to the
	// same recipient is taken gives nothing back.
	return true, func(taken bool) { o.ab.firstLetters.end(key, target, taken) }, true
}

// admitRemoteLetter applies section 13.2 at the recipient's post office to
// a letter from another post office, which may not enforce budgets itself.
// Only an acceptance this post office issued, saying that the recipient
// wrote to the sender, makes the letter a reply. It reports whether the
// letter to to is a first letter and whether it may go on; the caller
// calls settle once, when it knows whether the letter was taken.
func (o *Office) admitRemoteLetter(w http.ResponseWriter, ctx context.Context, from, domain, to string, acceptances []dearpost.Acceptance) (first bool, settle func(taken bool), ok bool) {
	now := o.cfg.Now()
	if o.accepted(ctx, acceptances, to, from, now) {
		o.countReply(ctx, from, to, domain, now)
		return false, func(bool) {}, true
	}
	st, err := o.store.SenderStanding(ctx, o.standingKey(from), now)
	if err != nil {
		o.internal(w, err)
		return false, nil, false
	}
	if silenced(st, remoteSilenceReports, silenceRatio) {
		o.tooMany(w, dearpost.ErrCodeFirstLetterLimit, dayWindow, "people here reported first letters from this sender")
		return false, nil, false
	}
	d := domOf(domain)
	ds, err := o.store.DomainStanding(ctx, d.unit(), now)
	if err != nil {
		o.internal(w, err)
		return false, nil, false
	}
	firstSeen, err := o.store.DomainFirstSeen(ctx, d.unit())
	if err != nil {
		o.internal(w, err)
		return false, nil, false
	}
	age := time.Duration(0)
	if !firstSeen.IsZero() {
		// Only the day is known: the age counts from its end.
		age = max(0, now.Sub(firstSeen)-dayWindow)
	}
	// The domain's share is taken first and given back if the sender's
	// budget is spent, so concurrent letters never take more than the
	// limit.
	if ok, wait := o.ab.domains.takeDom(d, domainFirstLetterLimit(age, ds), suffixFirstLetters, now); !ok {
		o.metrics.hitLimit("domain-letters")
		o.tooMany(w, dearpost.ErrCodeFirstLetterLimit, wait, "too many first letters from this domain today")
		return false, nil, false
	}
	key, target := keyedName(o.sec.memory, "remote-first", from), keyedHash64(o.sec.memory, o.person(ctx, to))
	if ok, wait := o.ab.firstLetters.begin(key, target, remoteFirstLetters, now); !ok {
		o.ab.domains.giveDom(d)
		o.metrics.hitLimit("sender-letters")
		o.tooMany(w, dearpost.ErrCodeFirstLetterLimit, wait, "too many first letters from this sender today")
		return false, nil, false
	}
	return true, func(taken bool) {
		if !taken {
			o.ab.domains.giveDom(d)
		}
		o.ab.firstLetters.end(key, target, taken)
	}, true
}

// ----- lookups and claims (section 13.5) -----

// admitLookup limits the distinct addresses one person looks up a day.
func (o *Office) admitLookup(w http.ResponseWriter, requester, target string) bool {
	now := o.cfg.Now()
	key := keyedName(o.sec.memory, "lookup", requester)
	if ok, wait := o.ab.lookups.take(key, keyedHash64(o.sec.memory, target), lookupTargets, now); !ok {
		o.metrics.hitLimit("lookups")
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "too many different addresses today")
		return false
	}
	return true
}

// claimKey names a writer and a recipient, both as persons (person.go), in
// the claim guard.
func (o *Office) claimKey(writer, recipient string) string {
	return keyedName(o.sec.memory, "claim", writer, recipient)
}

// prekeyHash names a prekey in the claim guard.
func (o *Office) prekeyHash(deviceID []byte, prekeyID uint64) uint64 {
	return keyedHash64(o.sec.memory, "prekey", string(deviceID), strconv.FormatUint(prekeyID, 10))
}

// admitClaim slows down a writer who claims prekeys of a local recipient
// again and again without writing.
func (o *Office) admitClaim(w http.ResponseWriter, writer, recipient string) bool {
	if ok, wait := o.ab.claims.claim(o.claimKey(writer, recipient), o.cfg.Now()); !ok {
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "prekeys were claimed without a letter")
		return false
	}
	return true
}

// handedOut records the prekeys a claim gave to a writer, so that only a
// letter sealed to one of them settles the claims.
func (o *Office) handedOut(writer, recipient string, b dearpost.PrekeyBundle) {
	hs := make([]uint64, 0, len(b.Prekeys))
	for _, p := range b.Prekeys {
		hs = append(hs, o.prekeyHash(p.DeviceID, p.PrekeyID))
	}
	o.ab.claims.hand(o.claimKey(writer, recipient), hs)
}

// letterArrived settles the claims of a writer for a recipient if the
// envelope was sealed to prekeys handed to that writer.
func (o *Office) letterArrived(writer, to string, keys sealedTo) {
	hs := make([]uint64, 0, len(keys)/sealedKeySize)
	keys.each(func(deviceID []byte, prekeyID uint64) {
		hs = append(hs, o.prekeyHash(deviceID, prekeyID))
	})
	o.ab.claims.delivered(o.claimKey(writer, to), hs)
}

// fedMiss is a lookup of an address that may not exist, taken from the
// budgets of section 13.5 before the address is looked at, so that
// concurrent requests cannot together take more than the budgets allow.
// It is given back when the address exists. Lookups, claims and
// deliveries from another post office take one: each answer tells whether
// an address exists. A request with a valid acceptance from the address
// (history) takes nothing: the writer got a letter from it, so the answer
// tells nothing new.
type fedMiss struct {
	o       *Office
	dom     dom
	key     string // per (domain, writer)
	history bool
	day     bool // counted in writerMissDay
	budget  bool // taken from domainMisses
	floor   bool // taken from floorMisses
}

// takeFedMiss takes a miss for a request of writer at domain. While a
// budget is spent every request of that writer or post office waits,
// existing addresses included: answering only the misses with "wait"
// would itself say "does not exist". A post office that finds many
// existing addresses gets a larger budget; while it is spent, a writer
// that has missed less than writerMissFloor times today is still served
// from a second budget of the same size.
func (o *Office) takeFedMiss(w http.ResponseWriter, domain, writer string, history bool) (*fedMiss, bool) {
	d := domOf(domain)
	m := &fedMiss{o: o, dom: d, key: keyedName(o.sec.memory, "miss", domain, writer), history: history}
	if history {
		return m, true
	}
	now := o.cfg.Now()
	if ok, wait := o.ab.writerMisses.allow(m.key, now); !ok {
		o.metrics.hitLimit("writer-misses")
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "")
		return nil, false
	}
	own, limit := o.domainMissLimit(d, now)
	if ok, wait := o.ab.domainMisses.takeDom(d, own, limit, now); ok {
		m.budget = true
	} else if _, used := o.ab.writerMissDay.blocked(m.key, writerMissFloor, now); used {
		o.ab.writerMisses.refund(m.key)
		o.metrics.hitLimit("domain-misses")
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "")
		return nil, false
	} else if ok, _ := o.ab.floorMisses.takeDom(d, own, limit, now); ok {
		m.floor = true
	} else {
		o.ab.writerMisses.refund(m.key)
		o.metrics.hitLimit("domain-misses")
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "")
		return nil, false
	}
	m.day, _ = o.ab.writerMissDay.take(m.key, writerMissFloor, now)
	return m, true
}

// giveBack returns what the miss took.
func (m *fedMiss) giveBack() {
	if m.history {
		return
	}
	ab := m.o.ab
	ab.writerMisses.refund(m.key)
	if m.day {
		ab.writerMissDay.give(m.key, 1)
	}
	if m.budget {
		ab.domainMisses.giveDom(m.dom)
	}
	if m.floor {
		ab.floorMisses.giveDom(m.dom)
	}
}

// found gives the miss back for an address that exists, and counts the
// distinct existing addresses the post office looked up.
func (m *fedMiss) found(address string) {
	m.giveBack()
	now := m.o.cfg.Now()
	for _, unit := range []string{m.dom.group, m.dom.name} {
		if unit != "" && m.o.ab.hitSeen.first(keyedName(m.o.sec.memory, "hit", unit, address), now) {
			m.o.ab.domainHits.add(unit, 1, now)
		}
	}
}

// domainMissLimit returns the budget of missing addresses of a post office,
// and the one of its registrable domain. They are the same, but under a
// private suffix the names share one: with no more than regdomain.NamePart
// times the base of a domain, so that a name alone gets the full base.
func (o *Office) domainMissLimit(d dom, now time.Time) (own, limit int) {
	bonus := func(unit string) int {
		return min(domainMissesMaxPlus, int(o.ab.domainHits.get(unit, now)/5))
	}
	own = domainMissesPerDay + bonus(d.unit())
	if d.name == "" {
		return own, own
	}
	return own, regdomain.NamePart*domainMissesPerDay + bonus(d.group)
}

// ownMiss is a request of a person here for an address at another post
// office, held to the limit on lookups of missing addresses that other post
// offices apply per writer (section 13.5), so that a few people here
// cannot spend this post office's budget there. The limit is kept per
// person and other post office, however many domains it serves (see
// otheroffice.go): misses at one do not lock a person out of others, and
// the domains of one count together, as that post office counts them.
// Only an answer that the address does not exist counts, when it comes:
// requests in flight count nothing, so that letters to people who exist
// never wait hours for each other. Instead a person has at most as many
// requests at once to one other post office as the misses left there, at
// most writerMissesBurst: the other post office takes one in advance from
// the same budget for each request, so more at once would be refused
// there although the addresses exist. And a person has at most
// ownRequestsInFlight at once to all of them, which bounds how far misses
// in flight pass the limit. Further ones wait here for their turn rather
// than being refused there, at most ownRequestsWaiting per person. A
// request takes its place among those in flight only once it has its
// turn, so requests waiting for a slow post office never keep the person
// from others.
type ownMiss struct {
	o      *Office
	key    string // per (writer, other post office)
	wait   string // per writer
	flight string // per writer
	turn   string // per (writer, other post office)
}

const (
	// ownRequestsInFlight is how many requests to other post offices
	// one person may have at once.
	ownRequestsInFlight = 8
	// ownRequestsWaiting is how many requests to other post offices one
	// person may have waiting for their turn.
	ownRequestsWaiting = 32
	// ownFlightWait is the wait a request gets when its writer has too
	// many waiting already: those in flight end within a round trip.
	ownFlightWait = 5 * time.Second
	// ownTurnWait bounds how long a request waits for its turn.
	ownTurnWait = 30 * time.Second
)

// takeOwnMiss admits a request of writer to the post office of domain
// while the writer's misses there are within the limit: at most
// writerMissesBurst at once, regaining writerMissesPerDay a day, and at
// most writerMissesPerDay in any 24 hours. The caller calls settle once
// with the answer.
func (o *Office) takeOwnMiss(ctx context.Context, w http.ResponseWriter, writer, domain string) (*ownMiss, bool) {
	m := &ownMiss{
		o:      o,
		wait:   keyedName(o.sec.memory, "own-wait", writer),
		flight: keyedName(o.sec.memory, "own-flight", writer),
	}
	if !o.ab.ownWaiting.begin(m.wait, ownRequestsWaiting) {
		o.tooMany(w, dearpost.ErrCodeRateLimited, ownFlightWait, "too many requests at once")
		return nil, false
	}
	wctx, cancel := context.WithTimeout(ctx, ownTurnWait)
	defer cancel()
	// The limits count per other post office, however many domains it
	// serves. Finding it is a request to it: while that runs it takes a
	// place among the person's requests in flight, as any other.
	office, known := o.cachedOffice(domain)
	if !known {
		if !o.ab.ownFlights.wait(wctx, m.flight, func() int { return ownRequestsInFlight }) {
			o.ab.ownWaiting.end(m.wait)
			o.tooMany(w, dearpost.ErrCodeRateLimited, ownFlightWait, "too many requests at once")
			return nil, false
		}
		office = o.findOffice(wctx, domain)
		o.ab.ownFlights.end(m.flight)
	}
	m.key = keyedName(o.sec.memory, "own-miss", writer, office)
	m.turn = keyedName(o.sec.memory, "own-turn", writer, office)
	// The turn at the other post office first, then a place among the
	// person's requests in flight: one that waits holds neither.
	room := func() int {
		return max(0, min(writerMissesBurst, int(o.ab.ownMisses.tokens(m.key, o.cfg.Now()))))
	}
	turn := o.ab.ownTurns.wait(wctx, m.turn, room)
	flight := turn && o.ab.ownFlights.wait(wctx, m.flight, func() int { return ownRequestsInFlight })
	o.ab.ownWaiting.end(m.wait)
	if !flight {
		if turn {
			o.ab.ownTurns.end(m.turn)
		}
		if room() > 0 {
			o.tooMany(w, dearpost.ErrCodeRateLimited, ownFlightWait, "too many requests at once")
			return nil, false
		}
		// No miss is left there: the requests before this one missed.
		_, wait := o.ab.ownMisses.peek(m.key, o.cfg.Now())
		o.tooMany(w, dearpost.ErrCodeRateLimited, max(wait, time.Second), "too many addresses that do not exist")
		return nil, false
	}
	// Looked at only once it is this request's turn: the requests before
	// it may have missed.
	now := o.cfg.Now()
	ok, wait := o.ab.ownMisses.peek(m.key, now)
	if ok {
		ok, wait = o.ab.ownMissDay.peek(m.key, writerMissesPerDay, now)
	}
	if !ok {
		m.end()
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "too many addresses that do not exist")
		return nil, false
	}
	return m, true
}

func (m *ownMiss) end() {
	m.o.ab.ownTurns.end(m.turn)
	m.o.ab.ownFlights.end(m.flight)
}

// settle ends the request and counts a miss if the other post office
// answered that the address does not exist: status and data are its
// answer, status 0 if there was none.
func (m *ownMiss) settle(status int, data []byte) {
	defer m.end()
	if status != http.StatusNotFound {
		return
	}
	var e dearpost.ErrorResponse
	if dearpost.Unmarshal(data, &e) != nil || e.Error != dearpost.ErrCodeNoSuchAddress {
		return
	}
	now := m.o.cfg.Now()
	m.o.ab.ownMisses.charge(m.key, now)
	m.o.ab.ownMissDay.add(m.key, now)
}

// ----- report tags (section 13.3) -----

// Only first letters carry report tags. The tags have the reference form
// of section 13.3 (dearpost.ReferenceReportTag and ReferenceDeliveryTag):
// the MAC binds the kind of letter, the day, the envelope id, the sender,
// the recipient and the sending office's delivery tag, so the post office
// can check a report without any record of deliveries.

func dayNumber(t time.Time) uint32 { return dearpost.TagDay(t) }

// tagDayValid accepts tags issued today or in the days days before.
func tagDayValid(day uint32, now time.Time, days uint32) bool {
	today := dayNumber(now)
	return day <= today && today-day < days
}

func (o *Office) reportTag(envelopeID []byte, sender, recipient string, remote []byte, now time.Time) []byte {
	return dearpost.ReferenceReportTag(o.sec.reportTag, dayNumber(now), envelopeID, sender, recipient, remote)
}

// checkReportTag verifies a tag and returns the sending office's part and
// the day it was issued.
func (o *Office) checkReportTag(tag, envelopeID []byte, sender, recipient string, now time.Time) ([]byte, uint32, bool) {
	const head = 4 + dearpost.TagMACSize
	if len(tag) < head || len(tag) > dearpost.MaxReportTag {
		return nil, 0, false
	}
	day := binary.BigEndian.Uint32(tag[:4])
	if !tagDayValid(day, now, reportDays) {
		return nil, 0, false
	}
	remote := tag[head:]
	want := dearpost.ReferenceReportTag(o.sec.reportTag, day, envelopeID, sender, recipient, remote)
	if !hmac.Equal(want[4:head], tag[4:head]) {
		return nil, 0, false
	}
	return remote, day, true
}

// fedTag is the delivery tag a sending post office puts on a first letter
// to another domain (Delivery.ReportTag).
func (o *Office) fedTag(envelopeID []byte, sender, toDomain string, now time.Time) []byte {
	return dearpost.ReferenceDeliveryTag(o.sec.fedTag, dayNumber(now), envelopeID, sender, toDomain)
}

func (o *Office) checkFedTag(tag, envelopeID []byte, sender, toDomain string, now time.Time) bool {
	if len(tag) != 4+dearpost.TagMACSize {
		return false
	}
	day := binary.BigEndian.Uint32(tag[:4])
	if !tagDayValid(day, now, fedTagDays) {
		return false
	}
	want := dearpost.ReferenceDeliveryTag(o.sec.fedTag, day, envelopeID, sender, toDomain)
	return hmac.Equal(want[4:], tag[4:])
}

// ----- reports (sections 9.8 and 10.5) -----

// reportDelay is a random wait before a report goes to another post office.
func reportDelay() time.Duration {
	return reportDelayMin + time.Duration(mrand.Int64N(int64(reportDelayMax-reportDelayMin)))
}

func (o *Office) handleReport(w http.ResponseWriter, r *http.Request) {
	a, body, ok := o.readDevice(w, r, o.pickMem, maxSmallBody)
	if !ok {
		return
	}
	var rep dearpost.Report
	if !decode(w, body, &rep) {
		return
	}
	if err := rep.CheckShape(); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	now := o.cfg.Now()
	if ok, wait := o.ab.reportLimit.allow(a.person, now); !ok {
		o.tooMany(w, dearpost.ErrCodeRateLimited, wait, "")
		return
	}
	// The tag names the address the letter came to, which the reporter may
	// have left since.
	names, err := o.namesOf(r.Context(), a.address)
	if err != nil {
		o.internal(w, err)
		return
	}
	var remote []byte
	var name string
	for _, n := range names {
		if rest, _, ok := o.checkReportTag(rep.ReportTag, rep.EnvelopeID, rep.Sender, n, now); ok {
			name, remote = n, rest
			break
		}
	}
	if name == "" {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "the report tag does not match")
		return
	}
	_, senderDomain := dearpost.SplitAddress(rep.Sender)
	if o.isLocal(senderDomain) {
		if deleted, err := o.store.Deleted(r.Context(), rep.Sender); err != nil {
			o.internal(w, err)
			return
		} else if deleted {
			w.WriteHeader(http.StatusNoContent) // nobody is left to count it against
			return
		}
	}
	sender := o.personKey(r.Context(), rep.Sender)
	// The envelope counts once for its recipient: an id names one
	// envelope for one recipient, so a sender that reuses the id of a
	// letter to an accomplice cannot use the accomplice's report to spend
	// its victim's. The reporter counts once per sender and once per
	// sending domain in reportDays, however many letters it reports.
	e := store.ReportEffect{
		Envelope:   mac(o.sec.reportSeen, []byte("envelope"), rep.EnvelopeID, []byte(rep.Sender), []byte(name))[:16],
		Expires:    now.Add(reportDays * dayWindow),
		Weight:     reportWeight(rep.Reason),
		Sender:     o.standingKey(sender),
		SenderOnce: [][]byte{mac(o.sec.reportSeen, []byte("reporter-sender"), []byte(a.person), []byte(sender))[:16]},
		Now:        now,
	}
	// The sender's post office checks its tag against the domain the
	// letter went to.
	_, signer := dearpost.SplitAddress(name)
	if domain := senderDomain; !o.isLocal(domain) {
		e.Domain = domOf(domain).unit()
		e.DomainOnce = mac(o.sec.reportSeen, []byte("reporter-domain"), []byte(a.person), []byte(e.Domain))[:16]
		if len(remote) > 0 {
			next := now.Add(reportDelay())
			fr := dearpost.FederatedReport{Sender: rep.Sender, EnvelopeID: rep.EnvelopeID, Reason: rep.Reason, ReportTag: remote}
			e.Outbox = &store.OutboundReport{
				ID:      mac(o.sec.reportSeen, []byte("outbox"), rep.EnvelopeID, []byte(rep.Sender), []byte(name))[:16],
				Domain:  domain,
				Signer:  signer,
				Body:    dearpost.MustMarshal(fr),
				NextTry: next,
				Expires: next.Add(reportRetryFor),
			}
		}
	}
	if _, err := o.store.RecordReport(r.Context(), e); err != nil {
		o.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (o *Office) handleFedReport(w http.ResponseWriter, r *http.Request) {
	domain, body, ok := o.readOffice(w, r, maxSmallBody)
	if !ok {
		return
	}
	var fr dearpost.FederatedReport
	if !decode(w, body, &fr) {
		return
	}
	if err := fr.CheckShape(); err != nil {
		writeErr(w, http.StatusBadRequest, dearpost.ErrCodeBadRequest, err.Error())
		return
	}
	if _, senderDomain := dearpost.SplitAddress(fr.Sender); !o.isLocal(senderDomain) {
		writeErr(w, http.StatusNotFound, dearpost.ErrCodeNoPostOffice, "")
		return
	}
	now := o.cfg.Now()
	if !o.checkFedTag(fr.ReportTag, fr.EnvelopeID, fr.Sender, domain, now) {
		writeErr(w, http.StatusForbidden, dearpost.ErrCodeForbidden, "the report tag does not match")
		return
	}
	if deleted, err := o.store.Deleted(r.Context(), fr.Sender); err != nil {
		o.internal(w, err)
		return
	} else if deleted {
		w.WriteHeader(http.StatusAccepted) // nobody is left to count it against
		return
	}
	sender := o.personKey(r.Context(), fr.Sender)
	once := make([][]byte, fedReportSlots)
	for i := range once {
		once[i] = mac(o.sec.reportSeen, []byte("office-sender"), []byte(domOf(domain).group), []byte(sender), []byte{byte(i)})[:16]
	}
	// The envelope counts once per reporting post office: the delivery tag
	// names that post office's domain, and another post office's report of
	// the same id must not use it up.
	e := store.ReportEffect{
		Envelope:   mac(o.sec.reportSeen, []byte("federated"), fr.EnvelopeID, []byte(fr.Sender), []byte(domain))[:16],
		Expires:    now.Add(reportDays * dayWindow),
		Weight:     reportWeight(fr.Reason),
		Sender:     o.standingKey(sender),
		SenderOnce: once,
		Now:        now,
	}
	if _, err := o.store.RecordReport(r.Context(), e); err != nil {
		o.internal(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// Sending reports to other post offices runs on its own, outside Sweep:
// a slow post office must not hold up the cache.
const (
	reportBatch        = 1000             // due reports read at a time
	reportsPerDomain   = 50               // sent to one post office in one round
	reportSenders      = 8                // post offices served at the same time
	reportRequestLimit = 15 * time.Second // one request
	reportDomainLimit  = time.Minute      // all requests to one post office in one round
)

// sendReports passes due reports to the senders' post offices, several
// post offices at once and a bounded number to each.
func (o *Office) sendReports(ctx context.Context) {
	now := o.cfg.Now()
	due, err := o.store.DueReports(ctx, now, reportBatch)
	if err != nil {
		o.log.Warn("due reports", "err", err)
		return
	}
	byDomain := map[string][]store.OutboundReport{}
	var order []string
	for _, rep := range due {
		if len(byDomain[rep.Domain]) == 0 {
			order = append(order, rep.Domain)
		}
		if len(byDomain[rep.Domain]) < reportsPerDomain {
			byDomain[rep.Domain] = append(byDomain[rep.Domain], rep)
		}
	}
	sem := make(chan struct{}, reportSenders)
	var wg sync.WaitGroup
	for _, domain := range order {
		sem <- struct{}{}
		wg.Add(1)
		go func(reps []store.OutboundReport) {
			defer func() { <-sem; wg.Done() }()
			// A slow post office gets a bounded time in each round, so
			// that it cannot hold a sender for many requests.
			dctx, cancel := context.WithTimeout(ctx, reportDomainLimit)
			defer cancel()
			for _, rep := range reps {
				if dctx.Err() != nil || !o.sendReport(dctx, rep) {
					return // that post office fails or is slow now; try the rest later
				}
			}
		}(byDomain[domain])
	}
	wg.Wait()
}

// sendReport sends one report and reports whether the post office answered.
// It calls as the return workers do, apart from senders' requests.
func (o *Office) sendReport(ctx context.Context, rep store.OutboundReport) bool {
	rctx, cancel := context.WithTimeout(ctx, reportRequestLimit)
	defer cancel()
	ans, err := o.retFed.call(rctx, rep.Domain, outbound{
		method: http.MethodPost,
		path:   "/v0/federation/reports",
		signer: rep.Signer,
		small:  rep.Body,
		limit:  maxErrorAnswer,
	})
	if err == nil {
		ans.release()
	}
	switch {
	case err == nil && ans.status/100 == 2,
		errors.Is(err, ErrNoOffice),
		err == nil && ans.status/100 == 4 && ans.status != http.StatusTooManyRequests:
		o.store.ReportSent(context.WithoutCancel(ctx), rep.ID) // delivered or never deliverable
		return true
	default:
		o.store.ReportFailed(context.WithoutCancel(ctx), rep.ID, rep.Attempts, o.cfg.Now())
		return false
	}
}

// runReports sends reports until ctx is done.
func (o *Office) runReports(ctx context.Context) {
	t := time.NewTicker(o.cfg.SweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			o.sendReports(ctx)
		}
	}
}
