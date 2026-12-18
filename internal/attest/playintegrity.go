package attest

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Play Integrity verification with Google's server-side decryption, as
// described in "Decrypt and verify the integrity verdict" of the Play
// Integrity API documentation: the post office sends the token the app
// received to the decodeIntegrityToken method and checks the verdict.

// TokenSource gives OAuth 2.0 access tokens; ServiceAccount is one.
type TokenSource interface {
	AccessToken(ctx context.Context) (string, error)
}

// PlayIntegrity verifies integrity tokens of one Android app.
type PlayIntegrity struct {
	Package     string
	CertDigests [][]byte // SHA-256 of the app signing certificates
	Tokens      TokenSource
	BaseURL     string // default https://playintegrity.googleapis.com
	Client      *http.Client
	Now         func() time.Time
	MaxAge      time.Duration // oldest accepted verdict, default 10 minutes
	// RequireLicensed refuses installs that did not come from Google Play
	// (appLicensingVerdict other than LICENSED).
	RequireLicensed bool
}

// PlayVerdict is the part of a verified verdict a post office uses.
type PlayVerdict struct {
	// Recall holds the device recall bits if Play evaluated them for this
	// device. It is nil when device recall is off for the app (it is a beta
	// open only to eligible apps) and when Play could not evaluate it: the
	// device is not uniquely identifiable, the account has no Play license,
	// or Play is too old. Such a token cannot be used to write recall bits.
	Recall *DeviceRecall
	// RecallUnevaluated is true when the verdict carried device recall but
	// Play did not evaluate it ("values": {}).
	RecallUnevaluated bool
}

// DeviceRecall is Play's per-device storage of three bits for the app,
// which survives reinstalls and resets
// (https://developer.android.com/google/play/integrity/device-recall).
type DeviceRecall struct {
	Bits    [3]bool
	Written time.Time // latest write of a true bit, zero if none
}

const playBaseURL = "https://playintegrity.googleapis.com"

type playPayload struct {
	TokenPayloadExternal struct {
		RequestDetails struct {
			RequestPackageName string `json:"requestPackageName"`
			RequestHash        string `json:"requestHash"`
			Nonce              string `json:"nonce"`
			TimestampMillis    string `json:"timestampMillis"`
		} `json:"requestDetails"`
		AppIntegrity struct {
			AppRecognitionVerdict   string   `json:"appRecognitionVerdict"`
			PackageName             string   `json:"packageName"`
			CertificateSha256Digest []string `json:"certificateSha256Digest"`
		} `json:"appIntegrity"`
		DeviceIntegrity struct {
			DeviceRecognitionVerdict []string `json:"deviceRecognitionVerdict"`
			RecentDeviceActivity     *struct {
				DeviceActivityLevel string `json:"deviceActivityLevel"`
			} `json:"recentDeviceActivity"`
			DeviceRecall *struct {
				// An unevaluated recall has no bits at all ("values": {}).
				Values struct {
					BitFirst  *bool `json:"bitFirst"`
					BitSecond *bool `json:"bitSecond"`
					BitThird  *bool `json:"bitThird"`
				} `json:"values"`
				WriteDates struct {
					First  int `json:"yyyymmFirst"`
					Second int `json:"yyyymmSecond"`
					Third  int `json:"yyyymmThird"`
				} `json:"writeDates"`
			} `json:"deviceRecall"`
		} `json:"deviceIntegrity"`
		AccountDetails struct {
			AppLicensingVerdict string `json:"appLicensingVerdict"`
		} `json:"accountDetails"`
	} `json:"tokenPayloadExternal"`
}

func (p *PlayIntegrity) base() string {
	if p.BaseURL != "" {
		return strings.TrimRight(p.BaseURL, "/")
	}
	return playBaseURL
}

func (p *PlayIntegrity) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return &http.Client{Timeout: fetchTimeout}
}

// Verify decodes token with Google and checks that it comes from our app,
// signed with our certificate, on a genuine Android device, recently, and
// for this request: requestHash (standard requests) or nonce (classic
// requests) must equal requestHash.
func (p *PlayIntegrity) Verify(ctx context.Context, token, requestHash string) (PlayVerdict, error) {
	if token == "" || len(token) > maxJWTSize {
		return PlayVerdict{}, invalid("bad integrity token")
	}
	body, err := json.Marshal(map[string]string{"integrity_token": token})
	if err != nil {
		return PlayVerdict{}, invalid("bad integrity token")
	}
	raw, err := p.call(ctx, url.PathEscape(p.Package)+":decodeIntegrityToken", body)
	if err != nil {
		return PlayVerdict{}, err
	}
	var v playPayload
	if err := json.Unmarshal(raw, &v); err != nil {
		return PlayVerdict{}, unavailable("bad verdict", err)
	}
	return p.check(&v, requestHash)
}

func (p *PlayIntegrity) check(v *playPayload, requestHash string) (PlayVerdict, error) {
	t := &v.TokenPayloadExternal
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	maxAge := p.MaxAge
	if maxAge <= 0 {
		maxAge = 10 * time.Minute
	}
	rd := t.RequestDetails
	if rd.RequestPackageName != p.Package {
		return PlayVerdict{}, invalid("integrity token for another app")
	}
	got := rd.RequestHash
	if got == "" {
		got = rd.Nonce
	}
	if !sameNonce(got, requestHash) {
		return PlayVerdict{}, invalid("integrity token for another request")
	}
	ms, err := strconv.ParseInt(rd.TimestampMillis, 10, 64)
	if err != nil {
		return PlayVerdict{}, invalid("integrity verdict without time")
	}
	at := time.UnixMilli(ms)
	if now().Sub(at) > maxAge || at.Sub(now()) > 2*time.Minute {
		return PlayVerdict{}, invalid("integrity verdict is not fresh")
	}
	ai := t.AppIntegrity
	if ai.AppRecognitionVerdict != "PLAY_RECOGNIZED" {
		return PlayVerdict{}, invalid("app not recognized by Google Play")
	}
	if ai.PackageName != p.Package {
		return PlayVerdict{}, invalid("integrity verdict for another app")
	}
	if !p.certOK(ai.CertificateSha256Digest) {
		return PlayVerdict{}, invalid("app signed with another certificate")
	}
	di := t.DeviceIntegrity
	// MEETS_DEVICE_INTEGRITY: a genuine, certified Android device. On
	// Android 13 and higher MEETS_STRONG_INTEGRITY includes it; on older
	// versions it does not, so it is not enough on its own.
	if !slices.Contains(di.DeviceRecognitionVerdict, "MEETS_DEVICE_INTEGRITY") {
		return PlayVerdict{}, invalid("device integrity not met")
	}
	// LEVEL_4 means more than 50 standard integrity requests by the app on
	// this device in the last hour. The app asks for a token only to
	// register or rebind an address, so that is automation, not a person.
	if a := di.RecentDeviceActivity; a != nil && a.DeviceActivityLevel == "LEVEL_4" {
		return PlayVerdict{}, invalid("device makes too many requests")
	}
	if p.RequireLicensed && t.AccountDetails.AppLicensingVerdict != "LICENSED" {
		return PlayVerdict{}, invalid("app not installed from Google Play")
	}
	var out PlayVerdict
	if r := di.DeviceRecall; r != nil {
		v := r.Values
		if v.BitFirst == nil && v.BitSecond == nil && v.BitThird == nil {
			out.RecallUnevaluated = true
			return out, nil
		}
		bit := func(b *bool) bool { return b != nil && *b }
		w := r.WriteDates
		out.Recall = &DeviceRecall{
			Bits:    [3]bool{bit(v.BitFirst), bit(v.BitSecond), bit(v.BitThird)},
			Written: latestMonth(w.First, w.Second, w.Third),
		}
	}
	return out, nil
}

// WriteRecall stores new device recall bits for the device that produced
// token (Play Integrity "deviceRecall:write"; the token stays usable for
// this for 14 days). Google refuses tokens whose recall was not evaluated:
// call it only when the verdict had Recall. A bit set to false loses its
// write date.
func (p *PlayIntegrity) WriteRecall(ctx context.Context, token string, bits [3]bool) error {
	body, err := json.Marshal(map[string]any{
		"integrityToken": token,
		"newValues":      map[string]bool{"bitFirst": bits[0], "bitSecond": bits[1], "bitThird": bits[2]},
	})
	if err != nil {
		return invalid("bad integrity token")
	}
	_, err = p.call(ctx, url.PathEscape(p.Package)+"/deviceRecall:write", body)
	return err
}

func (p *PlayIntegrity) call(ctx context.Context, method string, body []byte) ([]byte, error) {
	if p.Tokens == nil {
		return nil, unavailable("Play Integrity has no credentials", nil)
	}
	access, err := p.Tokens.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base()+"/v1/"+method, bytes.NewReader(body))
	if err != nil {
		return nil, unavailable("Play Integrity request", err)
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client().Do(req)
	if err != nil {
		return nil, unavailable("Play Integrity request", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, unavailable("Play Integrity response", err)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return raw, nil
	case resp.StatusCode == http.StatusBadRequest:
		// INVALID_ARGUMENT: the token is malformed, expired or not ours.
		return nil, invalid("integrity token refused by Google Play")
	default:
		return nil, unavailable(fmt.Sprintf("Play Integrity: HTTP %d", resp.StatusCode), nil)
	}
}

func (p *PlayIntegrity) certOK(digests []string) bool {
	if len(digests) == 0 {
		return false
	}
	for _, d := range digests {
		b, ok := decodeDigest(d)
		if !ok {
			return false
		}
		found := false
		for _, want := range p.CertDigests {
			if bytes.Equal(b, want) {
				found = true
			}
		}
		// Every signing certificate of the app must be ours.
		if !found {
			return false
		}
	}
	return true
}

// ParseCertDigest reads a SHA-256 certificate digest as Play Console shows
// it (hex, with or without colons) or as the verdict carries it (base64).
func ParseCertDigest(s string) ([]byte, error) {
	if b, ok := decodeDigest(s); ok {
		return b, nil
	}
	return nil, fmt.Errorf("attest: %q is not a SHA-256 certificate digest", s)
}

func decodeDigest(s string) ([]byte, bool) {
	if h := strings.ReplaceAll(s, ":", ""); len(h) == 64 {
		if b, err := hex.DecodeString(h); err == nil {
			return b, true
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, true
		}
	}
	return nil, false
}

// sameNonce compares the request hash an app passed with the one we expect.
// Both are base64url of the binding; padding is ignored.
func sameNonce(got, want string) bool {
	g, w := strings.TrimRight(got, "="), strings.TrimRight(want, "=")
	return w != "" && subtle.ConstantTimeCompare([]byte(g), []byte(w)) == 1
}

// latestMonth returns the start of the latest yyyymm month among dates, or
// the zero time.
func latestMonth(dates ...int) time.Time {
	var out time.Time
	for _, d := range dates {
		y, m := d/100, d%100
		if y < 2000 || y > 9999 || m < 1 || m > 12 {
			continue
		}
		t := time.Date(y, time.Month(m), 1, 0, 0, 0, 0, time.UTC)
		if t.After(out) {
			out = t
		}
	}
	return out
}
