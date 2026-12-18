package office

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/DearPost/postoffice/internal/store"
)

// secrets are keys derived from registration.key, a 32-byte secret kept in
// the data directory next to domain.key. Losing it makes every account
// count start again and voids open challenges, tickets and grants of
// names; operators back it up with domain.key.
type secrets struct {
	account   []byte // HMAC key for account subjects (9.1)
	challenge []byte // MAC key for registration challenges
	ticket    []byte // MAC key for rebind tickets
	name      []byte // HMAC key for the operator's grants of names
}

// readSecret reads registration.key, which must exist.
func readSecret(path string) (*secrets, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return deriveSecrets(seed, path)
}

func loadOrCreateSecret(path string) (*secrets, error) {
	seed, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(seed); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return deriveSecrets(seed, path)
}

func deriveSecrets(seed []byte, path string) (*secrets, error) {
	if len(seed) != 32 {
		return nil, fmt.Errorf("office: %s must hold 32 bytes", path)
	}
	derive := func(info string) []byte {
		k, err := hkdf.Key(sha256.New, seed, nil, "dearpost-postoffice "+info, 32)
		if err != nil {
			panic(err)
		}
		return k
	}
	return &secrets{account: derive("account"), challenge: derive("challenge"), ticket: derive("rebind-ticket"), name: derive("name-grant")}, nil
}

func mac(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		m.Write(n[:])
		m.Write(p)
	}
	return m.Sum(nil)
}

// accountHash is the only trace of a sign-in account the office keeps:
// HMAC(provider, subject) under the office secret. Without the secret the
// hash cannot be tested against known subjects.
func (s *secrets) accountHash(provider, subject string) []byte {
	return mac(s.account, []byte(provider), []byte(subject))
}

// nameGrant returns what the office keeps of the operator's grant of the
// name address with a one-time code: keyed hashes of the address, and of
// the code with the address.
func (s *secrets) nameGrant(address string, code []byte) store.NameGrant {
	return store.NameGrant{
		Name: mac(s.name, []byte("name"), []byte(address)),
		Code: mac(s.name, []byte("code"), []byte(address), code),
	}
}

// Challenges are stateless: version || expires || random || MAC. The
// random part is the id that makes a challenge single-use.
const (
	challengeVersion = 1
	challengeTTL     = 10 * time.Minute
	challengeSize    = 1 + 8 + 16 + 16
)

func (s *secrets) newChallenge(now time.Time) ([]byte, time.Time) {
	exp := now.Add(challengeTTL)
	c := make([]byte, 0, challengeSize)
	c = append(c, challengeVersion)
	c = binary.BigEndian.AppendUint64(c, uint64(exp.Unix()))
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		panic(err)
	}
	c = append(c, id...)
	c = append(c, mac(s.challenge, c)[:16]...)
	return c, exp
}

var (
	errChallengeBad     = errors.New("challenge is not ours")
	errChallengeExpired = errors.New("challenge expired")
)

// checkChallenge returns the challenge id and expiry.
func (s *secrets) checkChallenge(c []byte, now time.Time) ([]byte, int64, error) {
	if len(c) != challengeSize || c[0] != challengeVersion {
		return nil, 0, errChallengeBad
	}
	if !hmac.Equal(c[25:], mac(s.challenge, c[:25])[:16]) {
		return nil, 0, errChallengeBad
	}
	exp := int64(binary.BigEndian.Uint64(c[1:9]))
	if now.Unix() >= exp {
		return nil, 0, errChallengeExpired
	}
	return c[9:25], exp, nil
}

// Rebind tickets bind a verified rebind request to what the commit must
// carry: version || expires || MAC(address, new identity, current
// version, active_from, expires).
const (
	ticketVersion = 1
	ticketTTL     = 10 * time.Minute
	ticketSize    = 1 + 8 + 32
)

func (s *secrets) ticketMAC(address string, identity []byte, version uint64, activeFrom uint64, exp uint64) []byte {
	return mac(s.ticket, []byte(address), identity,
		binary.BigEndian.AppendUint64(nil, version),
		binary.BigEndian.AppendUint64(nil, activeFrom),
		binary.BigEndian.AppendUint64(nil, exp))
}

func (s *secrets) newTicket(address string, identity []byte, version, activeFrom uint64, now time.Time) []byte {
	exp := uint64(now.Add(ticketTTL).Unix())
	t := []byte{ticketVersion}
	t = binary.BigEndian.AppendUint64(t, exp)
	return append(t, s.ticketMAC(address, identity, version, activeFrom, exp)...)
}

func (s *secrets) checkTicket(t []byte, address string, identity []byte, version, activeFrom uint64, now time.Time) error {
	if len(t) != ticketSize || t[0] != ticketVersion {
		return errChallengeBad
	}
	exp := binary.BigEndian.Uint64(t[1:9])
	if !hmac.Equal(t[9:], s.ticketMAC(address, identity, version, activeFrom, exp)) {
		return errChallengeBad
	}
	if uint64(now.Unix()) >= exp {
		return errChallengeExpired
	}
	return nil
}
