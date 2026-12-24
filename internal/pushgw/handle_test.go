package pushgw

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Unix(1_800_000_000, 0)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func testKeys(t testing.TB) *Keys {
	t.Helper()
	sk, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := NewKeys(sk, dearpost.RandomBytes(32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var apnsToken = dearpost.PushToken{Platform: dearpost.PushPlatformAPNs, Token: bytes.Repeat([]byte{0x5a}, 32), App: "app.dearpost.ios"}

func TestHandleRoundTrip(t *testing.T) {
	k := testKeys(t)
	now := time.Unix(1_800_000_000, 0)
	h, exp, err := k.sealHandle("main.example", apnsToken, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != HandleSize || len(h) > dearpost.MaxPushHandleSize {
		t.Fatalf("handle is %d bytes", len(h))
	}
	if !exp.Equal(now.Add(HandleTTL)) {
		t.Fatalf("expires %v", exp)
	}
	tg, issued, err := k.openHandle("main.example", h, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if tg.Platform != apnsToken.Platform || tg.App != apnsToken.App || tg.Sandbox || !bytes.Equal(tg.Token, apnsToken.Token) || !issued.Equal(now) {
		t.Fatalf("got %+v issued %v", tg, issued)
	}

	// Bound to the post office.
	if _, _, err := k.openHandle("dearpost.org", h, now); err != errHandleForged {
		t.Fatalf("other office: %v", err)
	}
	// Bound to the gateway's secret, which the handle names.
	if _, _, err := testKeys(t).openHandle("main.example", h, now); !errors.Is(err, errHandleOtherMaster) {
		t.Fatalf("other gateway: %v", err)
	}
	other := testKeys(t)
	other.id = k.id // another secret that happens to have the same id
	if _, _, err := other.openHandle("main.example", h, now); err != errHandleForged {
		t.Fatalf("other gateway, same id: %v", err)
	}
	// Every byte is covered: the header by the AAD, the rest by the tag.
	for i := range h {
		bad := append([]byte(nil), h...)
		bad[i] ^= 0x01
		if _, _, err := k.openHandle("main.example", bad, now); err == nil {
			t.Fatalf("handle with byte %d changed still opens", i)
		}
	}
	// Truncated or extended.
	if _, _, err := k.openHandle("main.example", h[:len(h)-1], now); err != errHandleMalformed {
		t.Fatalf("short: %v", err)
	}
	if _, _, err := k.openHandle("main.example", append(h, 0), now); err != errHandleMalformed {
		t.Fatalf("long: %v", err)
	}
}

func TestHandlesAreUnlinkable(t *testing.T) {
	k := testKeys(t)
	now := time.Unix(1_800_000_000, 0)
	fcm := dearpost.PushToken{Platform: dearpost.PushPlatformFCM, Token: []byte(strings.Repeat("a", 200)), App: "app.dearpost.android"}
	a, _, _ := k.sealHandle("main.example", apnsToken, now)
	b, _, _ := k.sealHandle("main.example", apnsToken, now)
	c, _, _ := k.sealHandle("dearpost.org", apnsToken, now)
	d, _, _ := k.sealHandle("main.example", fcm, now)
	for _, other := range [][]byte{b, c, d} {
		if len(other) != len(a) {
			t.Fatal("handles differ in length")
		}
		// Only the version and the epoch are shared; salt, nonce and
		// ciphertext are fresh.
		if !bytes.Equal(a[:5], other[:5]) {
			t.Fatal("header differs within an epoch")
		}
		same := 0
		for i := 5; i < len(a); i++ {
			if a[i] == other[i] {
				same++
			}
		}
		// Random bytes agree in about 1 of 256 positions.
		if same > len(a)/32 {
			t.Fatalf("%d equal bytes between two handles", same)
		}
	}
}

func TestHandleLifetime(t *testing.T) {
	k := testKeys(t)
	now := time.Unix(1_800_000_000, 0)
	h, _, _ := k.sealHandle("main.example", apnsToken, now)
	if _, _, err := k.openHandle("main.example", h, now.Add(HandleTTL-time.Second)); err != nil {
		t.Fatalf("just before expiry: %v", err)
	}
	if _, _, err := k.openHandle("main.example", h, now.Add(HandleTTL)); err != errHandleExpired {
		t.Fatalf("at expiry: %v", err)
	}
	if _, _, err := k.openHandle("main.example", h, now.Add(HandleTTL+2*KeyEpoch)); err != errHandleKey {
		t.Fatalf("key long retired: %v", err)
	}
	// An instance whose clock is behind across the weekly change still
	// opens a handle made by one that is ahead.
	if _, _, err := k.openHandle("main.example", h, now.Add(-KeyEpoch)); err != nil {
		t.Fatalf("key of the next epoch: %v", err)
	}
	if _, _, err := k.openHandle("main.example", h, now.Add(-2*KeyEpoch)); err != errHandleKey {
		t.Fatalf("key two epochs ahead: %v", err)
	}
}

func TestLargestHandleFits(t *testing.T) {
	k := testKeys(t)
	tok := dearpost.PushToken{
		Platform: dearpost.PushPlatformFCM,
		Token:    bytes.Repeat([]byte("A"), dearpost.MaxPushTokenSize),
		App:      strings.Repeat("a", dearpost.MaxPushAppSize),
		Notice:   true,
	}
	if err := tok.Check(); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1<<40, 0) // times far in the future encode as 9 bytes
	h, _, err := k.sealHandle("main.example", tok, now)
	if err != nil {
		t.Fatal(err)
	}
	if tg, _, err := k.openHandle("main.example", h, now); err != nil || !bytes.Equal(tg.Token, tok.Token) || tg.App != tok.App || !tg.Texts {
		t.Fatalf("largest handle: %v", err)
	}
}

func TestKeysOnDisk(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	// A normal start never creates keys: a new master secret would kill
	// every handle, a new signing key would not match the pinned one.
	if _, err := LoadKeys(dir); err == nil || !strings.Contains(err.Error(), "-init") {
		t.Fatalf("missing keys: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, signingFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed start created a key")
	}
	// A crash in an earlier -init left a temporary file behind.
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "."+signingFile+".tmp-123"), []byte("partial"), 0o600)
	k1, err := InitKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{signingFile, masterFile} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v", f, st.Mode())
		}
	}
	if _, err := InitKeys(dir); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("second init: %v", err)
	}
	k2, err := LoadKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !k1.Public().Equal(k2.Public()) {
		t.Fatal("signing key changed on reload")
	}
	// Two instances sharing the files agree on every derived key.
	now := time.Unix(1_800_000_000, 0)
	h, _, _ := k1.sealHandle("main.example", apnsToken, now)
	if _, _, err := k2.openHandle("main.example", h, now); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1.KEM(Epoch(now)).Public, k2.KEM(Epoch(now)).Public) {
		t.Fatal("KEM keys differ between instances")
	}
	if bytes.Equal(k1.KEM(Epoch(now)).Public, k1.KEM(Epoch(now)+1).Public) {
		t.Fatal("KEM key does not rotate")
	}
	// One file lost: the start fails, and -init does not pair a new
	// secret with the old one.
	master := filepath.Join(dir, masterFile)
	saved, _ := os.ReadFile(master)
	os.Remove(master)
	if _, err := LoadKeys(dir); err == nil {
		t.Fatal("start without the master secret")
	}
	if _, err := InitKeys(dir); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("init next to an existing signing key: %v", err)
	}
	os.WriteFile(master, saved[:10], 0o600)
	if _, err := LoadKeys(dir); err == nil {
		t.Fatal("damaged key file accepted")
	}
}

func TestDescriptorAndKEMEpochs(t *testing.T) {
	k := testKeys(t)
	now := EpochStart(100).Add(3 * 24 * time.Hour)
	d, err := k.Descriptor("https://push.dearpost.app", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyPinned(k.Public(), now); err != nil {
		t.Fatal(err)
	}
	if d.KEMKeyID != 100 {
		t.Fatalf("key id %d", d.KEMKeyID)
	}
	tok := apnsToken
	tok.Time = uint64(now.Unix())
	s, err := dearpost.SealPushToken(d, "main.example", tok)
	if err != nil {
		t.Fatal(err)
	}
	// Accepted in its own epoch and the next, until the descriptor ends.
	for _, at := range []time.Time{now, EpochStart(101), time.Unix(int64(d.ValidUntil), 0)} {
		seed, ok := k.kemSeedFor(s.KEMKeyID, at)
		if !ok {
			t.Fatalf("key refused at %v", at)
		}
		if _, err := dearpost.OpenPushToken(seed, "main.example", s); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := k.kemSeedFor(s.KEMKeyID, EpochStart(102)); ok {
		t.Fatal("key accepted two epochs later")
	}
	// The next epoch's key is accepted, for instances whose clocks differ
	// around the change; the one after is not.
	if _, ok := k.kemSeedFor(101, now); !ok {
		t.Fatal("key of the next epoch refused")
	}
	if _, ok := k.kemSeedFor(102, now); ok {
		t.Fatal("key two epochs ahead accepted")
	}
}

func FuzzOpenHandle(f *testing.F) {
	k := testKeys(f)
	now := time.Unix(1_800_000_000, 0)
	h, _, err := k.sealHandle("main.example", apnsToken, now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(h)
	f.Add(h[:40])
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{handleVersion}, HandleSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		tg, _, err := k.openHandle("main.example", data, now)
		if err != nil {
			return
		}
		// Only a handle this gateway made opens, and it opens to the
		// token it was made for.
		if !bytes.Equal(data, h) {
			t.Fatalf("a handle the gateway did not make opened: %x", data)
		}
		if !bytes.Equal(tg.Token, apnsToken.Token) {
			t.Fatal("handle opened to another token")
		}
	})
}

func TestInitKeysRecovers(t *testing.T) {
	// A crash between the two links: one secret is in place, both are
	// staged. The next -init finishes the same pair.
	dir := t.TempDir()
	k, err := InitKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(dir, initStaging)
	os.Mkdir(stage, 0o700)
	for _, f := range secretFiles {
		os.Link(filepath.Join(dir, f), filepath.Join(stage, f))
	}
	os.Remove(filepath.Join(dir, masterFile))
	k2, err := InitKeys(dir)
	if err != nil {
		t.Fatalf("finish: %v", err)
	}
	if !k2.Public().Equal(k.Public()) || !bytes.Equal(k2.master, k.master) {
		t.Fatal("finished with another pair")
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatal("staging left behind")
	}

	// A crash before the first link: nothing in place, a stale staged pair.
	// The next -init starts over.
	dir = t.TempDir()
	stage = filepath.Join(dir, initStaging)
	os.Mkdir(stage, 0o700)
	os.WriteFile(filepath.Join(stage, signingFile), []byte("partial"), 0o600)
	if _, err := InitKeys(dir); err != nil {
		t.Fatalf("stale staging: %v", err)
	}
	if _, err := LoadKeys(dir); err != nil {
		t.Fatal(err)
	}

	// One secret in place that is not from the staged pair: refused, and
	// nothing is changed.
	dir = t.TempDir()
	if _, err := InitKeys(dir); err != nil {
		t.Fatal(err)
	}
	signing, _ := os.ReadFile(filepath.Join(dir, signingFile))
	os.Remove(filepath.Join(dir, masterFile))
	stage = filepath.Join(dir, initStaging)
	os.Mkdir(stage, 0o700)
	os.WriteFile(filepath.Join(stage, signingFile), bytes.Repeat([]byte{7}, dearpost.SigningSeedSize), 0o600)
	os.WriteFile(filepath.Join(stage, masterFile), bytes.Repeat([]byte{8}, masterKeySize), 0o600)
	if _, err := InitKeys(dir); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("foreign staging: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, masterFile)); !os.IsNotExist(err) {
		t.Fatal("paired an old secret with a new one")
	}
	if now, _ := os.ReadFile(filepath.Join(dir, signingFile)); !bytes.Equal(now, signing) {
		t.Fatal("signing key changed")
	}

	// A complete pair is never touched.
	if _, err := InitKeys(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	full := t.TempDir()
	k, _ = InitKeys(full)
	if _, err := InitKeys(full); !errors.Is(err, ErrKeysExist) {
		t.Fatalf("second init: %v", err)
	}
	if k3, _ := LoadKeys(full); !k3.Public().Equal(k.Public()) {
		t.Fatal("pair changed")
	}
}
