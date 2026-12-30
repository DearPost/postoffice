package office

import (
	"errors"
	"net/netip"
	"time"
)

// Lookups that strangers cause. A request signed for a domain whose
// descriptor is not held makes the office fetch it before it knows who
// asks: anyone can name any domain, and a host that answers slowly holds
// the fetch for fetchTimeout, also after the stranger left. So these
// fetches have places of their own, apart from those of the office's own
// calls (letters, returns, lookups of its people), and memory of their own
// (memoryPlan). One client network and one registrable domain have only
// some of them at once, and a network whose requests turn out unsigned
// runs out of them for a while. What is refused is asked to come back
// (errLookupsBusy), so an honest post office loses nothing.
const (
	strangerFlights = 64 // fetches under way at once
	// One post office sends from one address or a few, also when it serves
	// thousands of domains: after a restart of this office, 8 at once take
	// some 40 of them a second.
	strangerPerNetwork = 8  // for one IPv4 address or IPv6 /64
	strangerPerSite    = 16 // for one /24 or /48
	strangerPerDomain  = 8  // of one registrable domain

	// Fetches for requests whose signature then failed, per network. A
	// request that verifies gives its fetch back, so only a network whose
	// requests fail runs out.
	lookupFailuresPerHour = 600
	lookupFailuresBurst   = 60

	// strangerMem is the memory of these fetches, taken out of the budget
	// as a whole, so none waits for memory.
	strangerMem = strangerFlights * maxDescriptor
)

// errLookupsBusy means that no fetch may start for a stranger's request
// now. Whoever sent it is asked to come back.
var errLookupsBusy = errors.New("too many descriptors fetched for strangers")

type strangerLookups struct {
	flights  inflight // "" in all, "n:" and "w:" networks, "d:" registrable domains
	failures *netLimiter
	now      func() time.Time
}

func newStrangerLookups(now func() time.Time) *strangerLookups {
	return &strangerLookups{failures: newNarrowLimiter(lookupFailuresPerHour, lookupFailuresBurst, 100_000), now: now}
}

// stranger is one request that may cause fetches; nil is the office itself.
type stranger struct {
	l       *strangerLookups
	from    netip.Addr
	fetches int
}

// start takes a place for a fetch of domain, given back by the returned
// function when the fetch ends, whoever still waits for it then.
func (s *stranger) start(domain string) (end func(), err error) {
	if s == nil {
		return func() {}, nil
	}
	narrow, wide := networkKeys(s.from, false)
	places := []capKey{
		{&s.l.flights, "", strangerFlights},
		{&s.l.flights, "n:" + narrow, strangerPerNetwork},
		{&s.l.flights, "w:" + wide, strangerPerSite},
		{&s.l.flights, "d:" + registrable(domain), strangerPerDomain},
	}
	if !takeAll(1, places...) {
		return nil, errLookupsBusy
	}
	if ok, _ := s.l.failures.allow(s.from, s.l.now()); !ok {
		giveAll(1, places...)
		return nil, errLookupsBusy
	}
	s.fetches++
	return func() { giveAll(1, places...) }, nil
}

// verified gives the network of a request back what its fetches took.
func (s *stranger) verified() {
	if s == nil {
		return
	}
	for ; s.fetches > 0; s.fetches-- {
		s.l.failures.refund(s.from)
	}
}
