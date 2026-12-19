package office

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Keys of acceptance tags (section 13.2). Each key epoch of
// dearpost.AcceptanceEpoch has a random key of its own, made when the
// first acceptance of the epoch is issued and deleted once the last one
// made with it has expired, so keys rotate without breaking acceptances
// people hold. The keys are stored wrapped with a key derived from the
// office secret: the database alone does not give them away.

const acceptanceKeySize = 32

type acceptanceKeys struct {
	mu   sync.Mutex
	keys map[uint32][]byte
}

func newAcceptanceKeys() *acceptanceKeys { return &acceptanceKeys{keys: map[uint32][]byte{}} }

func (k *acceptanceKeys) get(epoch uint32) []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys[epoch]
}

func (k *acceptanceKeys) put(epoch uint32, key []byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys[epoch] = key
}

func (k *acceptanceKeys) cleanup(now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for e := range k.keys {
		if dearpost.AcceptanceEpochExpiry(e) <= uint64(max(0, now.Unix())) {
			delete(k.keys, e)
		}
	}
}

// acceptanceKey returns the key of an epoch. With create it makes the key
// if there is none; otherwise an epoch without a key gives nil.
func (o *Office) acceptanceKey(ctx context.Context, epoch uint32, create bool) ([]byte, error) {
	if k := o.acceptKeys.get(epoch); k != nil {
		return k, nil
	}
	var fresh []byte
	if create {
		key := make([]byte, acceptanceKeySize)
		rand.Read(key)
		var err error
		if fresh, err = o.wrapAcceptanceKey(epoch, key); err != nil {
			return nil, err
		}
	}
	expires := time.Unix(int64(dearpost.AcceptanceEpochExpiry(epoch)), 0)
	wrapped, err := o.store.AcceptanceKey(ctx, epoch, fresh, expires)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := o.unwrapAcceptanceKey(epoch, wrapped)
	if err != nil {
		return nil, err
	}
	o.acceptKeys.put(epoch, key)
	return key, nil
}

func (o *Office) acceptanceAEAD() (cipher.AEAD, error) {
	b, err := aes.NewCipher(o.sec.acceptance)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (o *Office) wrapAcceptanceKey(epoch uint32, key []byte) ([]byte, error) {
	aead, err := o.acceptanceAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return aead.Seal(nonce, nonce, key, binary.BigEndian.AppendUint32(nil, epoch)), nil
}

func (o *Office) unwrapAcceptanceKey(epoch uint32, wrapped []byte) ([]byte, error) {
	aead, err := o.acceptanceAEAD()
	if err != nil {
		return nil, err
	}
	if len(wrapped) < aead.NonceSize() {
		return nil, errors.New("office: stored acceptance key is damaged")
	}
	key, err := aead.Open(nil, wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():], binary.BigEndian.AppendUint32(nil, epoch))
	if err != nil || len(key) != acceptanceKeySize {
		return nil, errors.New("office: stored acceptance key does not open with this office secret")
	}
	return key, nil
}
