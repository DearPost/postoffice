package office

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Other post offices are counted as post offices, not as domains, in the
// limits this post office holds its own people to there (PROTOCOL.md,
// section 13.5): one post office that serves several domains counts a
// writer's requests across all of them, so a person here is held to one
// budget for all of them. Domains are one post office when discovery
// finds them at the same host and port, or when their descriptors carry
// the same domain key; a domain whose discovery fails counts as its
// registrable domain. Both signs come from the other post office's own
// answers: a descriptor for the domain served at that host and port, and
// signed by that key. Nobody else can join a domain to a post office or
// part one from it.

const (
	// maxOfficeNames bounds the hosts and keys remembered, each.
	maxOfficeNames = 1 << 16
	// officeNameMemory is how long an unused name is kept: longer than
	// the 24 hours over which the limits count.
	officeNameMemory = 48 * time.Hour
)

// officeNames names other post offices by the hosts and keys discovery
// found them at, in memory only.
type officeNames struct {
	mu         sync.Mutex
	byEndpoint map[string]officeName
	byKey      map[string]officeName
}

type officeName struct {
	name string
	seen time.Time
}

func newOfficeNames() *officeNames {
	return &officeNames{byEndpoint: map[string]officeName{}, byKey: map[string]officeName{}}
}

// name returns the name of the post office found at endpoint with key:
// the name already given to that endpoint, else the one given to that
// key, else a new one from the endpoint.
func (n *officeNames) name(endpoint string, key dearpost.HybridPublicKey, now time.Time) string {
	sum := sha256.Sum256(dearpost.MustMarshal(key))
	k := string(sum[:])
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.byEndpoint[endpoint]
	if !ok {
		e, ok = n.byKey[k]
	}
	if !ok {
		e = officeName{name: "office " + endpoint}
	}
	e.seen = now
	put(n.byEndpoint, endpoint, e, now)
	if cur, ok := n.byKey[k]; !ok || cur.name == e.name {
		put(n.byKey, k, e, now)
	}
	return e.name
}

// put sets m[k], keeping m within maxOfficeNames on insert: names unused
// for officeNameMemory go first, then any, down to three quarters of the
// bound, so a full map is swept once in many inserts.
func put(m map[string]officeName, k string, v officeName, now time.Time) {
	if _, ok := m[k]; !ok && len(m) >= maxOfficeNames {
		for x, e := range m {
			if now.Sub(e.seen) > officeNameMemory {
				delete(m, x)
			}
		}
		for x := range m {
			if len(m) < maxOfficeNames*3/4 {
				break
			}
			delete(m, x)
		}
	}
	m[k] = v
}

// cachedOffice returns the name of the post office of domain if
// discovery found it recently, without asking anyone.
func (o *Office) cachedOffice(domain string) (string, bool) {
	c, ok := o.resolver.cached(domain)
	if !ok {
		return "", false
	}
	return o.otherOffices.name(c.endpoint, c.d.DomainKey, o.cfg.Now()), true
}

// findOffice returns the name of the post office of domain, finding it
// first; the registrable domain stands in when discovery fails.
func (o *Office) findOffice(ctx context.Context, domain string) string {
	c, err := o.fed.discover(ctx, domain)
	if err != nil {
		return "domain " + registrable(domain)
	}
	return o.otherOffices.name(c.endpoint, c.d.DomainKey, o.cfg.Now())
}
