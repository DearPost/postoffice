package store

import (
	"time"

	"github.com/DearPost/postoffice/internal/regdomain"
	"github.com/DearPost/protocol/go/dearpost"
)

// Names under a private suffix (PROTOCOL.md, section 13.4). A service that
// gives out names for nothing (duckdns.org) counts as one sending domain,
// or its names would multiply the share. So that a few of them cannot take
// it from the others, each name is also a party of its own, of the same
// classes and under its own name, and gets a part of the share that
// shrinks with what the other names were charged (regdomain.NameLimit).

// suffixName returns the name of a sender under the private suffix domain, or
// "" if domain, what the domain share counts, is not one.
func suffixName(sender, domain string) string {
	if group, name := regdomain.Of(domainOf(sender)); group == domain {
		return name
	}
	return ""
}

func nameLimit(limit, others, largest int64) float64 {
	return regdomain.NameLimit(float64(limit), float64(others), float64(largest))
}

// partyUse is what a party counts against its share now: its charges and
// its uploads in flight, in bytes and items.
func partyUse(db quotaDB, party []byte, resKey string, now time.Time) (bytes, items int64, err error) {
	bytes, items, err = db.chargeSum(party, now.Unix())
	if err != nil || resKey == "" {
		return bytes, items, err
	}
	reserved, n, err := db.usageOf(resKey)
	return bytes + reserved, items + n, err
}

// checkName applies the part of a name to an item of charge bytes, whose
// suffix, the party of domain, has room in share.
func (s *Store) checkName(db quotaDB, name, domain string, suffix []byte, share, charge int64, now time.Time) error {
	party, err := s.chargedParty(db, partyDomain, name, true)
	if err != nil {
		return err
	}
	used, _, err := partyUse(db, party, "d:"+name, now)
	if err != nil {
		return err
	}
	all, _, err := partyUse(db, suffix, "d:"+domain, now)
	if err != nil {
		return err
	}
	// The largest letter fits while the suffix uses nothing, in a small
	// cache too: a name must never be told to wait for what cannot be.
	largest := min(share, ChargeOf(dearpost.MaxEnvelopeSize))
	part := int64(nameLimit(share, all-used, largest))
	switch {
	case used+charge <= part:
		return nil
	case used > 0:
		return shareFull(db, ScopeDomain, party, min(used, used+charge-part), now)
	}
	// Only the others hold it up: until some of their charges end.
	return shareFull(db, ScopeDomain, suffix, charge-part, now)
}
