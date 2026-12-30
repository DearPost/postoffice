package office

import (
	"fmt"
	"net/url"

	"github.com/DearPost/protocol/go/dearpost"
)

// A request of a device or an identity key is signed for the post office it
// goes to (PROTOCOL.md 9.2). Devices take their keys along when a person
// moves, so without that the post office they left could pass a request on
// to the new one and read the person's inbox there.

// signedHost returns the host that requests to the API at base are signed
// for.
func signedHost(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", fmt.Errorf("API base URL %q must be an absolute http(s) URL without a path, e.g. https://post.example.org", base)
	}
	host, err := dearpost.RequestHost(u)
	if err != nil {
		return "", fmt.Errorf("API base URL %q: %w", base, err)
	}
	return host, nil
}

// signedHosts returns the hosts whose requests this office takes: that of
// its API, then its others.
func (c Config) signedHosts() ([]string, error) {
	var hosts []string
	for _, base := range append([]string{c.APIBase}, c.OtherAPIs...) {
		h, err := signedHost(base)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// verifySigned checks the signature of a request of a device or an identity
// key: made for a host of this office, or, unless the operator requires the
// host, in the form of the test versions of the apps, which name none. The
// hosts are those of the configuration, never the Host header or one of a
// proxy, which whoever passes a request on writes. Each form that does not
// fit costs one Ed25519 check: ML-DSA is checked only after that passed.
func (o *Office) verifySigned(p *dearpost.ParsedRequestAuth, key dearpost.HybridPublicKey) error {
	for _, host := range o.signedHosts {
		if p.VerifyFor(host, key) == nil {
			return nil
		}
	}
	if o.cfg.RequireSignedHost {
		return errUnauthorized
	}
	if p.Verify(key) != nil {
		return errUnauthorized
	}
	o.metrics.unnamedHost.Add(1)
	return nil
}
