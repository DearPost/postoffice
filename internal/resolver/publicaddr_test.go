package resolver

import (
	"net/netip"
	"testing"
)

// TestPublicAddrEmbedded: an IPv6 address that carries an IPv4 address
// (NAT64, 6to4) is public only if that address is, and the deprecated
// IPv4-compatible and site-local blocks are not public.
func TestPublicAddrEmbedded(t *testing.T) {
	for a, want := range map[string]bool{
		"127.0.0.1":              false,
		"169.254.169.254":        false,
		"::ffff:169.254.169.254": false,
		"fd00::1":                false,
		"64:ff9b::a9fe:a9fe":     false, // 169.254.169.254
		"64:ff9b::a00:1":         false, // 10.0.0.1
		"64:ff9b::7f00:1":        false, // 127.0.0.1
		"64:ff9b::6440:1":        false, // 100.64.0.1
		"2002:7f00:1::1":         false, // 127.0.0.1
		"2002:a9fe:a9fe::1":      false, // 169.254.169.254
		"2002:c000:201::1":       false, // 192.0.2.1
		"::7f00:1":               false,
		"::808:808":              false,
		"fec0::1":                false,
		"64:ff9b::808:808":       true, // 8.8.8.8
		"2002:808:808::1":        true, // 8.8.8.8
		"8.8.8.8":                true,
		"2001:4860:4860::8888":   true,
	} {
		if got := PublicAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("PublicAddr(%s) = %v", a, got)
		}
	}
}
