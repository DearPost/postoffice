package office

import "golang.org/x/net/publicsuffix"

// registrable returns the registrable domain of a domain (its public
// suffix and one label more), or the domain itself if it has none.
func registrable(domain string) string {
	if r, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		return r
	}
	return domain
}
