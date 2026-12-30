package outgoing

import "net/netip"

// notPublic lists the special-purpose ranges of the IANA IPv4 and IPv6
// registries (RFC 6890 and later) that are not plain global unicast, and the
// IPv4 ranges reserved for the future. Post offices are never there; a lookup
// that resolves into one is someone pointing the caller at internal or
// unusual networks. A few anycast services inside these ranges are reachable
// but host no post offices.
var notPublic = prefixes(
	// IPv4
	"0.0.0.0/8",       // this network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // shared address space (carrier-grade NAT)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link local
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // 6to4 relay anycast (deprecated)
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, and the limited broadcast address
	// IPv6
	"::/128",         // unspecified
	"::1/128",        // loopback
	"::/96",          // IPv4-compatible (deprecated)
	"64:ff9b:1::/48", // local-use IPv4/IPv6 translation
	"100::/64",       // discard only
	"2001::/23",      // IETF protocol assignments: Teredo, benchmarking, ORCHID
	"2001:db8::/32",  // documentation
	"2002::/16",      // 6to4
	"3fff::/20",      // documentation
	"5f00::/16",      // segment routing SIDs
	"fc00::/7",       // unique local
	"fe80::/10",      // link local
	"ff00::/8",       // multicast
)

var (
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
	nat64          = netip.MustParsePrefix("64:ff9b::/96")
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// publicAddr reports whether ip is a public unicast address. IPv4-mapped
// addresses must be unmapped first.
func publicAddr(ip netip.Addr) bool {
	if nat64.Contains(ip) {
		// An IPv4 address behind NAT64: judge the IPv4 address.
		b := ip.As16()
		return publicAddr(netip.AddrFrom4([4]byte(b[12:])))
	}
	if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && !globalUnicast6.Contains(ip) {
		return false // only 2000::/3 is allocated for global unicast
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
