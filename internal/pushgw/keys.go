package pushgw

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Key schedule (PROTOCOL.md, section 11.6).
//
// The gateway keeps two secrets on disk and nothing else:
//
//   - gateway.key: the 64-byte seed of its hybrid signing key. Apps pin the
//     public key; it signs the gateway descriptor.
//   - handles.key: a 32-byte master secret. Every other key is derived from
//     it per epoch with HKDF-SHA256, so keys rotate by themselves and every
//     instance of the gateway that shares the two files agrees on them
//     without coordination or any writable state.
//
// One epoch lasts KeyEpoch. The KEM key that devices seal push tokens to
// changes every epoch; the previous, current and next ones are accepted. Handle
// keys are derived per handle from the master secret, the epoch and a random
// salt, so no two handles share an AES key.
const (
	KeyEpoch      = 7 * 24 * time.Hour
	signingFile   = "gateway.key"
	masterFile    = "handles.key"
	masterKeySize = 32
)

// Keys holds the gateway secrets.
type Keys struct {
	sign   *dearpost.SigningKey
	master []byte
	id     [4]byte // names the master secret inside every handle
	ticket []byte  // MAC key of tickets (tickets.go)

	mu  sync.Mutex
	kem map[uint32]dearpost.PrekeyPair
}

// LoadKeys reads the gateway secrets from dir. Both files must exist: a
// missing file is never replaced silently, because a new master secret
// makes every handle that post offices hold dead, and a new signing key no
// longer matches the key the apps pin. InitKeys creates them once.
func LoadKeys(dir string) (*Keys, error) {
	seed, err := readSecret(filepath.Join(dir, signingFile), dearpost.SigningSeedSize)
	if err != nil {
		return nil, err
	}
	sk, err := dearpost.SigningKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	master, err := readSecret(filepath.Join(dir, masterFile), masterKeySize)
	if err != nil {
		return nil, err
	}
	return NewKeys(sk, master)
}

// ErrKeysExist means InitKeys found a secret already in place: both, or
// one that it cannot pair safely.
var ErrKeysExist = errors.New("pushgw: gateway keys already exist")

// InitKeys creates the two secrets of a new gateway in dir. It never
// overwrites a secret and never pairs a new one with an old one. Both are
// first written to a staging directory and synced, then linked into place
// one after the other. If a crash stopped an earlier run between the two
// links, InitKeys finishes that run from the staging copy; if one secret
// is there without a matching staged pair, it refuses.
func InitKeys(dir string) (*Keys, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Two runs of -init must not work on one staging directory at once.
	unlock, err := lockFile(dir, false)
	if errors.Is(err, errLocked) {
		return nil, fmt.Errorf("pushgw: another -init is running in %s", dir)
	}
	if err != nil {
		return nil, err
	}
	defer unlock()
	stage := filepath.Join(dir, initStaging)
	have := 0
	for _, f := range secretFiles {
		if _, err := os.Lstat(filepath.Join(dir, f)); err == nil {
			have++
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	switch have {
	case len(secretFiles):
		return nil, fmt.Errorf("%w in %s", ErrKeysExist, dir)
	case 0:
	default:
		if err := finishInit(dir, stage); err != nil {
			return nil, err
		}
		return LoadKeys(dir)
	}
	// No secret was published: whatever an interrupted run staged is
	// unused, and starting over is safe.
	if err := os.RemoveAll(stage); err != nil {
		return nil, err
	}
	if err := os.Mkdir(stage, 0o700); err != nil {
		return nil, err
	}
	sk, err := dearpost.NewSigningKey()
	if err != nil {
		return nil, err
	}
	master := dearpost.RandomBytes(masterKeySize)
	if err := writeSynced(filepath.Join(stage, signingFile), sk.Seed()); err != nil {
		return nil, err
	}
	if err := writeSynced(filepath.Join(stage, masterFile), master); err != nil {
		return nil, err
	}
	if err := syncDir(stage); err != nil {
		return nil, err
	}
	if err := finishInit(dir, stage); err != nil {
		return nil, err
	}
	return NewKeys(sk, master)
}

var secretFiles = []string{signingFile, masterFile}

// initStaging is where InitKeys stages a new pair.
const initStaging = ".init"

// finishInit links the staged pair into dir where a secret is missing, after
// checking that any secret already there is the staged one, then removes the
// staging directory.
func finishInit(dir, stage string) error {
	sizes := map[string]int{signingFile: dearpost.SigningSeedSize, masterFile: masterKeySize}
	staged := map[string][]byte{}
	for _, f := range secretFiles {
		b, err := os.ReadFile(filepath.Join(stage, f))
		if err != nil || len(b) != sizes[f] {
			return fmt.Errorf("%w: %s holds only one of the two secrets and there is no unfinished -init to complete; restore the other one from the backup", ErrKeysExist, dir)
		}
		staged[f] = b
	}
	for _, f := range secretFiles {
		final, err := os.ReadFile(filepath.Join(dir, f))
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return err
		case !bytes.Equal(final, staged[f]):
			return fmt.Errorf("%w: %s is not from the unfinished -init in %s; restore the other secret from the backup", ErrKeysExist, filepath.Join(dir, f), stage)
		}
	}
	for _, f := range secretFiles {
		err := os.Link(filepath.Join(stage, f), filepath.Join(dir, f))
		if err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	if err := os.RemoveAll(stage); err != nil {
		return err
	}
	return syncDir(dir)
}

// NewKeys builds the key schedule from a signing key and a master secret.
func NewKeys(sign *dearpost.SigningKey, master []byte) (*Keys, error) {
	if len(master) != masterKeySize {
		return nil, fmt.Errorf("pushgw: master secret must be %d bytes", masterKeySize)
	}
	k := &Keys{sign: sign, master: append([]byte(nil), master...), kem: map[uint32]dearpost.PrekeyPair{}}
	id, err := hkdf.Key(sha256.New, k.master, nil, "DearPost-v"+dearpost.Version+":push-master-id", len(k.id))
	if err != nil {
		return nil, err
	}
	copy(k.id[:], id)
	if k.ticket, err = hkdf.Key(sha256.New, k.master, nil, "DearPost-v"+dearpost.Version+":push-ticket-key", 32); err != nil {
		return nil, err
	}
	return k, nil
}

// MasterID names the master secret; it is in every handle and safe to log.
func (k *Keys) MasterID() string { return hex.EncodeToString(k.id[:]) }

func readSecret(path string, size int) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("pushgw: %s is missing; restore it from the backup, or create the keys of a new gateway with -init", path)
	}
	if err != nil {
		return nil, err
	}
	if len(b) != size {
		return nil, fmt.Errorf("pushgw: %s must hold %d bytes", path, size)
	}
	return b, nil
}

// writeSynced creates a new file with b and syncs it.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Public returns the gateway's public signing key, which apps pin.
func (k *Keys) Public() dearpost.HybridPublicKey { return k.sign.Public() }

// Epoch returns the key epoch of a time.
func Epoch(t time.Time) uint32 { return uint32(t.Unix() / int64(KeyEpoch/time.Second)) }

// EpochStart returns the first second of an epoch.
func EpochStart(e uint32) time.Time { return time.Unix(int64(e)*int64(KeyEpoch/time.Second), 0) }

func be32(e uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], e)
	return string(b[:])
}

func (k *Keys) derive(label string, salt []byte, epoch uint32) []byte {
	out, err := hkdf.Key(sha256.New, k.master, salt, "DearPost-v"+dearpost.Version+":"+label+be32(epoch), 32)
	if err != nil {
		panic(err) // only for impossible lengths
	}
	return out
}

// KEM returns the X-Wing key pair of an epoch.
func (k *Keys) KEM(epoch uint32) dearpost.PrekeyPair {
	k.mu.Lock()
	defer k.mu.Unlock()
	if p, ok := k.kem[epoch]; ok {
		return p
	}
	p, err := dearpost.PrekeyPairFromSeed(k.derive("push-kem-seed", nil, epoch))
	if err != nil {
		panic(err)
	}
	// Keep only the epochs in use.
	for e := range k.kem {
		if e+2 < epoch || e > epoch+2 {
			delete(k.kem, e)
		}
	}
	k.kem[epoch] = p
	return p
}

// kemSeedFor returns the KEM seed for a key id if that epoch is accepted now:
// the previous, the current or, for instances whose clocks differ around the
// weekly change, the next one.
func (k *Keys) kemSeedFor(id uint64, now time.Time) ([]byte, bool) {
	cur := uint64(Epoch(now))
	if id+1 < cur || id > cur+1 {
		return nil, false
	}
	return k.KEM(uint32(id)).Seed, true
}

// handleKey derives the AES-256 key of one handle.
func (k *Keys) handleKey(epoch uint32, salt []byte) []byte {
	return k.derive("push-handle-key", salt, epoch)
}

// Descriptor builds the signed descriptor for the current epoch.
func (k *Keys) Descriptor(url string, now time.Time) (dearpost.PushGatewayDescriptor, error) {
	e := Epoch(now)
	d := dearpost.PushGatewayDescriptor{
		V:        dearpost.Version,
		URL:      url,
		KEMKey:   k.KEM(e).Public,
		KEMKeyID: uint64(e),
		// The gateway accepts this KEM key until the epoch after next starts
		// (kemSeedFor). The descriptor ends an hour earlier, so a token
		// sealed just before it expires still reaches the gateway in time.
		ValidUntil: uint64(EpochStart(e + 2).Add(-time.Hour).Unix()),
	}
	err := d.Sign(k.sign)
	return d, err
}
