package pushgw

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A handle is the push token of one device, encrypted by the gateway to
// itself and bound to the post office domain that registered it
// (PROTOCOL.md, section 11.4). The gateway keeps no table of tokens:
// everything it needs to deliver a signal is inside the handle.
//
//	handle = version (1) || master id (4) || epoch (4, big endian) || salt (16)
//	         || nonce (12) || AES-256-GCM(key, nonce, padded, aad)
//	id     = HKDF-SHA256(master, empty salt, "DearPost-v0.1:push-master-id"), 4 bytes
//	key    = HKDF-SHA256(master, salt, "DearPost-v0.1:push-handle-key" || epoch)
//	aad    = "DearPost-v0.1:push-handle" || 0x00 || office domain || 0x00 || header
//	padded = uint16 length || cbor(handle-content) || zeros, handlePlainSize bytes
//
// Every handle has the same length whatever the platform, token and app,
// and a fresh random salt and nonce, so handles of one device issued to
// different post offices or at different times cannot be linked. A handle
// presented by any other post office does not decrypt. A key derived per
// handle keeps every AES-GCM key far below its nonce limit. The master id
// tells a handle of another master secret, which an instance started with
// the wrong handles.key would see, from a forged or dead one.
const (
	handleVersion    = 1
	handleSaltSize   = 16
	handleNonceSize  = 12
	handleHeaderSize = 1 + 4 + 4 + handleSaltSize + handleNonceSize
	// handlePlainSize holds the largest content: a 7-entry map with a
	// 256-byte token, a 128-byte app id, two 64-bit times and notice is
	// 464 bytes, plus the 2-byte length (TestLargestHandleFits).
	handlePlainSize = 476
	// HandleSize is the length of every handle this gateway issues.
	HandleSize = handleHeaderSize + handlePlainSize + 16
)

// HandleTTL is how long a handle stays valid after it is issued.
const HandleTTL = dearpost.MaxPushHandleTTL

// handleContent is what a handle carries.
type handleContent struct {
	Platform string `cbor:"platform"`
	Token    []byte `cbor:"token"`
	App      string `cbor:"app"`
	Sandbox  bool   `cbor:"sandbox"`
	Issued   uint64 `cbor:"issued"`
	Expires  uint64 `cbor:"expires"`
	Notice   bool   `cbor:"notice,omitempty"` // the app carries the texts of the notices
}

// Target is where a signal goes, and what the person sees of it.
type Target struct {
	Platform string
	App      string
	Sandbox  bool
	Token    []byte
	// Texts: the app carries the texts of the notices (the notice of its
	// push token).
	Texts bool
	// Notice is the notice this push shows, dearpost.NoticeLetters or
	// dearpost.NoticeSecurity, or "" for an empty push. The sender sets it.
	Notice string
}

// Handle errors. Each of them means the post office should forget the
// handle, except errHandleOtherMaster: that handle was made with another
// master secret, which is a mistake of the gateway's operator, not a dead
// device.
var (
	errHandleMalformed   = errors.New("malformed handle")
	errHandleKey         = errors.New("handle key retired")
	errHandleForged      = errors.New("handle does not open for this office")
	errHandleExpired     = errors.New("handle expired")
	errHandleOtherMaster = errors.New("handle made with another master secret")
)

// otherMasterError is errHandleOtherMaster with the master id the handle
// names.
type otherMasterError struct{ id [4]byte }

func (e otherMasterError) Error() string        { return errHandleOtherMaster.Error() }
func (e otherMasterError) Is(target error) bool { return target == errHandleOtherMaster }

func handleAAD(office string, header []byte) []byte {
	aad := make([]byte, 0, 32+len(office)+len(header))
	aad = append(aad, "DearPost-v"+dearpost.Version+":push-handle"...)
	aad = append(aad, 0)
	aad = append(aad, office...)
	aad = append(aad, 0)
	aad = append(aad, header...)
	return aad
}

// sealHandle issues a handle for a token, bound to an office domain.
func (k *Keys) sealHandle(office string, t dearpost.PushToken, now time.Time) ([]byte, time.Time, error) {
	issued := now.Truncate(time.Second)
	expires := issued.Add(HandleTTL)
	body, err := dearpost.Marshal(handleContent{
		Platform: t.Platform,
		Token:    t.Token,
		App:      t.App,
		Sandbox:  t.Sandbox,
		Issued:   uint64(issued.Unix()),
		Expires:  uint64(expires.Unix()),
		Notice:   t.Notice,
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	if 2+len(body) > handlePlainSize {
		return nil, time.Time{}, errors.New("pushgw: token too long for a handle")
	}
	padded := make([]byte, handlePlainSize)
	binary.BigEndian.PutUint16(padded, uint16(len(body)))
	copy(padded[2:], body)

	epoch := Epoch(now)
	out := make([]byte, handleHeaderSize, HandleSize)
	out[0] = handleVersion
	copy(out[1:5], k.id[:])
	binary.BigEndian.PutUint32(out[5:9], epoch)
	copy(out[9:], dearpost.RandomBytes(handleSaltSize+handleNonceSize))
	salt, nonce := out[9:9+handleSaltSize], out[9+handleSaltSize:handleHeaderSize]
	gcm, err := newGCM(k.handleKey(epoch, salt))
	if err != nil {
		return nil, time.Time{}, err
	}
	out = gcm.Seal(out, nonce, padded, handleAAD(office, out[:handleHeaderSize]))
	return out, expires, nil
}

// openHandle checks and decrypts a handle presented by an office. It
// returns the target and when the handle was issued.
func (k *Keys) openHandle(office string, h []byte, now time.Time) (Target, time.Time, error) {
	if len(h) != HandleSize || h[0] != handleVersion {
		return Target{}, time.Time{}, errHandleMalformed
	}
	if id := [4]byte(h[1:5]); id != k.id {
		return Target{}, time.Time{}, otherMasterError{id}
	}
	epoch := binary.BigEndian.Uint32(h[5:9])
	// A key older than the handle lifetime can only belong to expired
	// handles. A handle from the next epoch comes from an instance whose
	// clock is a little ahead around the weekly change; the AEAD still
	// proves this gateway made it.
	cur := Epoch(now)
	if epoch > cur+1 || epoch+uint32(HandleTTL/KeyEpoch)+1 < cur {
		return Target{}, time.Time{}, errHandleKey
	}
	salt, nonce := h[9:9+handleSaltSize], h[9+handleSaltSize:handleHeaderSize]
	gcm, err := newGCM(k.handleKey(epoch, salt))
	if err != nil {
		return Target{}, time.Time{}, err
	}
	padded, err := gcm.Open(nil, nonce, h[handleHeaderSize:], handleAAD(office, h[:handleHeaderSize]))
	if err != nil {
		return Target{}, time.Time{}, errHandleForged
	}
	// From here on the content is authentic: this gateway made it.
	n := int(binary.BigEndian.Uint16(padded))
	if n > handlePlainSize-2 {
		return Target{}, time.Time{}, errHandleMalformed
	}
	var c handleContent
	if err := dearpost.Unmarshal(padded[2:2+n], &c); err != nil {
		return Target{}, time.Time{}, errHandleMalformed
	}
	if c.Expires <= uint64(now.Unix()) {
		return Target{}, time.Time{}, errHandleExpired
	}
	t := dearpost.PushToken{Platform: c.Platform, Token: c.Token, App: c.App, Sandbox: c.Sandbox}
	if t.Check() != nil {
		return Target{}, time.Time{}, errHandleMalformed
	}
	return Target{Platform: c.Platform, App: c.App, Sandbox: c.Sandbox, Token: c.Token, Texts: c.Notice}, time.Unix(int64(c.Issued), 0), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
