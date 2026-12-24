package attest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/attest/attesttest"
)

func newTestPlay(t *testing.T) (*PlayIntegrity, *attesttest.Play, *testClock, []byte) {
	clock := &testClock{t: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	fake := attesttest.NewPlay("app.dearpost.android", clock.Now)
	t.Cleanup(fake.Close)
	sa, err := ParseServiceAccount(fake.ServiceAccountJSON(), PlayIntegrityScope)
	if err != nil {
		t.Fatal(err)
	}
	sa.Now = clock.Now
	digest := sha256.Sum256([]byte("signing certificate"))
	p := &PlayIntegrity{Package: "app.dearpost.android", CertDigests: [][]byte{digest[:]}, Tokens: sa, BaseURL: fake.Server.URL, Now: clock.Now}
	return p, fake, clock, digest[:]
}

func TestPlayIntegrityVerdicts(t *testing.T) {
	p, fake, clock, digest := newTestPlay(t)
	ctx := context.Background()
	ok := attesttest.PlayToken{Device: "d1", RequestHash: "hash-1", CertDigest: digest}
	v, err := p.Verify(ctx, fake.Issue(ok), "hash-1")
	if err != nil {
		t.Fatalf("good verdict: %v", err)
	}
	if v.Recall == nil || v.Recall.Bits != [3]bool{} || !v.Recall.Written.IsZero() {
		t.Fatalf("recall of a new device: %+v", v.Recall)
	}
	other := sha256.Sum256([]byte("other certificate"))
	bad := map[string]attesttest.PlayToken{
		"other request":     {Device: "d1", RequestHash: "hash-2", CertDigest: digest},
		"other package":     {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Package: "com.evil"},
		"other certificate": {Device: "d1", RequestHash: "hash-1", CertDigest: other[:]},
		"not recognized":    {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Recognition: "UNRECOGNIZED_VERSION"},
		"basic integrity":   {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Integrity: []string{"MEETS_BASIC_INTEGRITY"}},
		"emulator":          {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Integrity: []string{"MEETS_VIRTUAL_INTEGRITY"}},
		"no integrity":      {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Integrity: []string{}},
		"busy device":       {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Activity: "LEVEL_4"},
		"strong only":       {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Integrity: []string{"MEETS_STRONG_INTEGRITY"}},
		"stale":             {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Issued: clock.Now().Add(-11 * time.Minute)},
		"future":            {Device: "d1", RequestHash: "hash-1", CertDigest: digest, Issued: clock.Now().Add(5 * time.Minute)},
	}
	for name, tok := range bad {
		if _, err := p.Verify(ctx, fake.Issue(tok), "hash-1"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	strong := attesttest.PlayToken{Device: "d1", RequestHash: "hash-1", CertDigest: digest, Integrity: []string{"MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"}, Activity: "LEVEL_3"}
	if _, err := p.Verify(ctx, fake.Issue(strong), "hash-1"); err != nil {
		t.Errorf("strong integrity: %v", err)
	}
	// Sideloaded installs pass unless the office requires a Play license.
	side := attesttest.PlayToken{Device: "d1", RequestHash: "hash-1", CertDigest: digest, Licensing: "UNLICENSED"}
	if _, err := p.Verify(ctx, fake.Issue(side), "hash-1"); err != nil {
		t.Errorf("unlicensed allowed: %v", err)
	}
	p.RequireLicensed = true
	if _, err := p.Verify(ctx, fake.Issue(side), "hash-1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("unlicensed with RequireLicensed: %v", err)
	}
	p.RequireLicensed = false
	if _, err := p.Verify(ctx, "not-a-token", "hash-1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown token: %v", err)
	}
	fake.SetFail(http.StatusServiceUnavailable)
	if _, err := p.Verify(ctx, fake.Issue(ok), "hash-1"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Google down: %v", err)
	}
	fake.SetFail(0)
}

func TestPlayDeviceRecall(t *testing.T) {
	p, fake, clock, digest := newTestPlay(t)
	ctx := context.Background()
	tok := fake.Issue(attesttest.PlayToken{Device: "d1", RequestHash: "h", CertDigest: digest})
	if err := p.WriteRecall(ctx, tok, [3]bool{false, true, true}); err != nil {
		t.Fatal(err)
	}
	if fake.Recall("d1") != [3]bool{false, true, true} {
		t.Fatal("recall not written")
	}
	v, err := p.Verify(ctx, fake.Issue(attesttest.PlayToken{Device: "d1", RequestHash: "h", CertDigest: digest}), "h")
	if err != nil {
		t.Fatal(err)
	}
	if v.Recall.Bits != [3]bool{false, true, true} || v.Recall.Written != time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("recall %+v", v.Recall)
	}
	n := DeviceCount(DeviceBits{Bits: v.Recall.Bits[:], Written: v.Recall.Written}, clock.Now(), 365*24*time.Hour)
	if n != 3 {
		t.Fatalf("count %d", n)
	}
	// Only bits set to true carry a write date.
	if err := p.WriteRecall(ctx, tok, [3]bool{true, false, false}); err != nil {
		t.Fatal(err)
	}
	clock.Add(40 * 24 * time.Hour)
	v, _ = p.Verify(ctx, fake.Issue(attesttest.PlayToken{Device: "d1", RequestHash: "h", CertDigest: digest}), "h")
	if v.Recall.Bits != [3]bool{true, false, false} || v.Recall.Written != time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("recall after rewrite %+v", v.Recall)
	}

	// Play could not evaluate recall: no bits, no recall, and Google
	// refuses writes with the token.
	unev := fake.Issue(attesttest.PlayToken{Device: "d3", RequestHash: "h", CertDigest: digest, RecallUnevaluated: true})
	v, err = p.Verify(ctx, unev, "h")
	if err != nil || v.Recall != nil || !v.RecallUnevaluated {
		t.Fatalf("unevaluated recall: %+v %v", v, err)
	}
	if err := p.WriteRecall(ctx, unev, [3]bool{true, false, false}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("write with an unevaluated token: %v", err)
	}
	// Device recall off for the app.
	v, err = p.Verify(ctx, fake.Issue(attesttest.PlayToken{Device: "d3", RequestHash: "h", CertDigest: digest, NoRecall: true}), "h")
	if err != nil || v.Recall != nil || v.RecallUnevaluated {
		t.Fatalf("recall off: %+v %v", v, err)
	}
	// A device whose bits were never written is evaluated with all false.
	v, _ = p.Verify(ctx, fake.Issue(attesttest.PlayToken{Device: "fresh", RequestHash: "h", CertDigest: digest}), "h")
	if v.Recall == nil || v.Recall.Bits != [3]bool{} || !v.Recall.Written.IsZero() {
		t.Fatalf("fresh device: %+v", v.Recall)
	}

	// The access token is reused, not fetched for every call.
	before := fake.Decodes()
	for range 3 {
		p.Verify(ctx, fake.Issue(attesttest.PlayToken{Device: "d2", RequestHash: "h", CertDigest: digest}), "h")
	}
	if fake.Decodes() != before+3 {
		t.Fatal("decodes not counted")
	}
}

func TestServiceAccountTokenCache(t *testing.T) {
	_, fake, clock, _ := newTestPlay(t)
	sa, err := ParseServiceAccount(fake.ServiceAccountJSON(), PlayIntegrityScope)
	if err != nil {
		t.Fatal(err)
	}
	sa.Now = clock.Now
	ctx := context.Background()
	a1, err := sa.AccessToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := sa.AccessToken(ctx)
	if a1 != a2 {
		t.Fatal("token not cached")
	}
	clock.Add(56 * time.Minute)
	a3, err := sa.AccessToken(ctx)
	if err != nil || a3 == a1 {
		t.Fatalf("token not renewed before expiry: %v", err)
	}
	// A wrong scope is refused by the token endpoint.
	sa2, _ := ParseServiceAccount(fake.ServiceAccountJSON(), "https://www.googleapis.com/auth/other")
	if _, err := sa2.AccessToken(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong scope: %v", err)
	}
	for _, bad := range []string{`{}`, `{"type":"user"}`, `{"type":"service_account","client_email":"a","private_key":"x"}`, `nope`} {
		if _, err := ParseServiceAccount([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestCertDigestFormats(t *testing.T) {
	d := sha256.Sum256([]byte("c"))
	hexColons := ""
	for i, b := range d {
		if i > 0 {
			hexColons += ":"
		}
		hexColons += string("0123456789ABCDEF"[b>>4]) + string("0123456789ABCDEF"[b&15])
	}
	for _, s := range []string{hexColons, b64url.EncodeToString(d[:])} {
		got, err := ParseCertDigest(s)
		if err != nil || !bytes.Equal(got, d[:]) {
			t.Errorf("%s: %v", s, err)
		}
	}
	if _, err := ParseCertDigest("abcd"); err == nil {
		t.Error("short digest accepted")
	}
}

func TestDeviceCheck(t *testing.T) {
	clock := &testClock{t: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	fake := attesttest.NewDeviceCheck("TEAMID1234", clock.Now)
	defer fake.Close()
	dc := &DeviceCheck{TeamID: fake.TeamID, KeyID: fake.KeyID, Key: fake.Key, BaseURL: fake.Server.URL, Now: clock.Now}
	ctx := context.Background()
	tok := []byte("device-token-1")
	b, err := dc.Query(ctx, tok)
	if err != nil || len(b.Bits) != 2 || b.Bits[0] || b.Bits[1] || !b.Written.IsZero() {
		t.Fatalf("new device: %+v %v", b, err)
	}
	if err := dc.Update(ctx, tok, []bool{true, false}); err != nil {
		t.Fatal(err)
	}
	b, err = dc.Query(ctx, tok)
	if err != nil || !b.Bits[0] || b.Bits[1] || b.Written != time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("after update: %+v %v", b, err)
	}
	if DeviceCount(b, clock.Now(), 365*24*time.Hour) != 2 {
		t.Fatal("count")
	}
	if _, err := dc.Query(ctx, []byte("bad-token")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad token: %v", err)
	}
	if _, err := dc.Query(ctx, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty token: %v", err)
	}
	fake.SetFail(http.StatusServiceUnavailable)
	if _, err := dc.Query(ctx, tok); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Apple down: %v", err)
	}
	fake.SetFail(0)
	wrong := &DeviceCheck{TeamID: "OTHERTEAM1", KeyID: fake.KeyID, Key: fake.Key, BaseURL: fake.Server.URL, Now: clock.Now}
	if _, err := wrong.Query(ctx, tok); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong team: %v", err)
	}
	// The provider token is renewed after half an hour.
	first, _ := dc.authorization()
	clock.Add(31 * time.Minute)
	if second, _ := dc.authorization(); second == first {
		t.Fatal("provider token not renewed")
	}
	if _, err := dc.Query(ctx, tok); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceCount(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	year := 365 * 24 * time.Hour
	for n := range 8 {
		b := DeviceBits{Bits: CountBits(n, 3), Written: now.AddDate(0, -1, 0)}
		if got := DeviceCount(b, now, year); got != n {
			t.Errorf("count %d decoded as %d", n, got)
		}
	}
	if got := CountBits(9, 2); got[0] != true || got[1] != true {
		t.Error("counter does not saturate")
	}
	old := DeviceBits{Bits: []bool{true, true}, Written: now.AddDate(-2, 0, 0)}
	if DeviceCount(old, now, year) != 0 {
		t.Error("old counter not reset")
	}
}

// Apple and Google tell the month of the last write, read as its first day:
// a count ends 30 days after that, and not before the month does.
func TestDeviceCountEnds(t *testing.T) {
	date := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
	const month = 30 * 24 * time.Hour
	for _, c := range []struct {
		written time.Time
		window  time.Duration
		ends    time.Time
	}{
		{date(2026, 12, 1), month, date(2027, 1, 1)}, // 31 days
		{date(2027, 1, 1), month, date(2027, 2, 1)},
		{date(2027, 4, 1), month, date(2027, 5, 1)}, // 30 days
		{date(2027, 2, 1), month, date(2027, 3, 3)}, // 28 days
		{date(2028, 2, 1), month, date(2028, 3, 2)}, // 29 days
		{date(2027, 1, 1), 365 * 24 * time.Hour, date(2028, 1, 1)},
		{date(2027, 1, 1), 24 * time.Hour, date(2027, 2, 1)}, // never within the month
	} {
		ends := DeviceCountEnds(c.written, c.window)
		if !ends.Equal(c.ends) {
			t.Errorf("written in %s, window %v: ends %v, want %v", c.written.Format("2006-01"), c.window, ends, c.ends)
		}
		b := DeviceBits{Bits: []bool{true, true}, Written: c.written}
		if n := DeviceCount(b, ends.Add(-time.Second), c.window); n != 3 {
			t.Errorf("a moment before %v: %d", ends, n)
		}
		if n := DeviceCount(b, ends, c.window); n != 0 {
			t.Errorf("at %v: %d", ends, n)
		}
	}
}

// TestPlayRecallAsDocumented decodes device recall exactly as Google's
// verdict documentation shows it.
func TestPlayRecallAsDocumented(t *testing.T) {
	digest := sha256.Sum256([]byte("signing certificate"))
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	p := &PlayIntegrity{Package: "com.package.name", CertDigests: [][]byte{digest[:]}, Now: func() time.Time { return now }}
	payload := func(recall string) *playPayload {
		raw := `{"tokenPayloadExternal": {
			"requestDetails": {"requestPackageName": "com.package.name", "requestHash": "aGVsbG8", "timestampMillis": "` +
			strconv.FormatInt(now.UnixMilli(), 10) + `"},
			"appIntegrity": {"appRecognitionVerdict": "PLAY_RECOGNIZED", "packageName": "com.package.name",
				"certificateSha256Digest": ["` + base64.RawURLEncoding.EncodeToString(digest[:]) + `"], "versionCode": "42"},
			"deviceIntegrity": {"deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"]` + recall + `},
			"accountDetails": {"appLicensingVerdict": "LICENSED"}}}`
		var v playPayload
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			t.Fatal(err)
		}
		return &v
	}
	v, err := p.check(payload(`, "deviceRecall": {"values": {"bitFirst": true, "bitSecond": false, "bitThird": true},
		"writeDates": {"yyyymmFirst": 202401, "yyyymmThird": 202310}}`), "aGVsbG8")
	if err != nil || v.Recall == nil || v.Recall.Bits != [3]bool{true, false, true} ||
		v.Recall.Written != time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("evaluated: %+v %v", v.Recall, err)
	}
	v, err = p.check(payload(`, "deviceRecall": {"values": {}, "writeDates": {}}`), "aGVsbG8")
	if err != nil || v.Recall != nil || !v.RecallUnevaluated {
		t.Fatalf("unevaluated: %+v %v", v, err)
	}
	v, err = p.check(payload(``), "aGVsbG8")
	if err != nil || v.Recall != nil || v.RecallUnevaluated {
		t.Fatalf("not enabled: %+v %v", v, err)
	}
}
