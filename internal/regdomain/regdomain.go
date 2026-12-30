// Package regdomain tells which domain the limits of a server count
// another post office under (PROTOCOL.md, sections 10.5 and 13.4).
package regdomain

import (
	"strings"

	"golang.org/x/net/publicsuffix"
)

// NamePart: a name under a private suffix gets at most a NamePart-th of
// the suffix's limits.
const NamePart = 4

// Of returns the registrable domain of a domain, its public suffix and one
// more label ("mail.example.co.uk" gives "example.co.uk"), or the domain
// itself if it has none. Limits apply per registrable domain, so many
// subdomains, which anyone can make with a wildcard DNS record, count as
// one post office.
//
// Under a suffix of the private section of the Public Suffix List (a
// service that gives out names to anyone: github.io, duckdns.org,
// netlify.app, pages.dev, ...) group is that suffix: its names cost
// nothing and need no proof of anything, so all of them together count as
// one registrable domain. name is then the name under it
// (home.duckdns.org), which gets a part of the suffix's limits, so that one
// name cannot take what the others need; otherwise it is empty.
func Of(domain string) (group, name string) {
	r, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if suffix, icann := publicsuffix.PublicSuffix(domain); !icann && strings.Contains(suffix, ".") {
		if err != nil {
			return suffix, "" // the suffix itself
		}
		return suffix, r
	}
	if err != nil {
		return domain, ""
	}
	return r, ""
}

// Unit returns the domain that has an age and a standing: the name under a
// private suffix, whose names belong to different people, so that none
// answers for another; else the registrable domain.
func Unit(domain string) string {
	group, name := Of(domain)
	if name != "" {
		return name
	}
	return group
}

// NameLimit returns how much of limit one name may use while the others
// under its suffix use others: a NamePart-th while they use nothing, but at
// least largest, the most one request takes; then less with the square of
// what they leave. So however many names take all they can, together they
// stay within limit and leave a quiet name a part: n of them leave about
// 4/(n+4) of the limit free, also when each takes its part only once and
// keeps it. A fixed part per name would leave nothing after NamePart names.
func NameLimit(limit, others, largest float64) float64 {
	if limit <= 0 {
		return 0
	}
	left := min(1, max(0, limit-others)/limit)
	return max(limit/NamePart, largest) * left * left
}
