package office

import (
	"fmt"
	"time"
)

// Every request somebody signed counts against a rate of its signer: a
// device or an identity key of an address here (signerRate), or the domain
// of another post office (fedLimit). So every route has a bound, whatever
// other limits it has, and the nonces a signer can leave in memory have one
// too (PROTOCOL.md, section 9.2).
//
// The busiest honest hour of a device, an app that comes back after weeks:
//
//   - 500 letters waiting: 5 pages of the inbox and 5 acknowledgements,
//     500 downloads, and as many again for transfers that broke off: 1,010;
//   - 100 letters of its own leaving, each of the largest size, in parts of
//     1 MiB, on a line that breaks once a minute: 34 requests a letter and
//     about 100 more: 3,500;
//   - 100 lookups and claims (lookupLimit), prekeys, record, settings,
//     blocks and streams opened anew each minute: 300;
//   - a build that asks twice for everything: about 9,600 in all.
//
// That fits into signerBurst and signerPerHour, 15,000 in the first hour.
// Several addresses in one app have a device each, with its own rate. One
// device at its rate costs the office about 4 seconds of one core an hour.
const (
	signerPerHour = 12000
	signerBurst   = 3000
)

// errLater refuses a request of a signer that made too many: name is the
// limit, for the metrics.
type errLater struct {
	name string
	wait time.Duration
}

func (e *errLater) Error() string { return fmt.Sprintf("%s: wait %v", e.name, e.wait) }

// signerBlocked says before the signature is checked whether a request of
// signer would be refused. It takes nothing: anyone can name a signer, and
// must not be able to use up what is another's.
func (o *Office) signerBlocked(signer string, now time.Time) error {
	if ok, wait := o.signerRate.peek(signer, now); !ok {
		return &errLater{"signer-rate", wait}
	}
	return o.nonceRoom(signer, now)
}

func (o *Office) nonceRoom(signer string, now time.Time) error {
	if ok, wait := o.nonces.room(signer, now); !ok {
		return &errLater{"nonces", wait}
	}
	return nil
}

// signerProved counts a request whose signature proved signer, and uses up
// its nonce. A request seen before costs its signer nothing: whoever
// repeats one need not be the signer.
func (o *Office) signerProved(signer string, nonce []byte, now time.Time) error {
	if err := o.nonceRoom(signer, now); err != nil {
		return err
	}
	if ok, wait := o.signerRate.allow(signer, now); !ok {
		return &errLater{"signer-rate", wait}
	}
	if !o.nonces.use(signer, nonce, now) {
		o.signerRate.refund(signer)
		return errUnauthorized
	}
	return nil
}
