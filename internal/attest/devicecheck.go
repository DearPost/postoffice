package attest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// DeviceCheck reads and writes the two per-device bits Apple keeps for an
// app ("Accessing and modifying per-device data" in the DeviceCheck
// documentation). The bits survive app reinstalls and tell nothing about
// the person.
type DeviceCheck struct {
	TeamID      string
	KeyID       string
	Key         *ecdsa.PrivateKey // the DeviceCheck key (.p8) from the developer account
	Development bool              // use Apple's development server
	BaseURL     string            // overrides the server, for tests
	Client      *http.Client
	Now         func() time.Time

	mu      sync.Mutex
	jwt     string
	jwtTime time.Time
}

// DeviceBits is the state of a device's bits.
type DeviceBits struct {
	Bits    []bool    // two bits for DeviceCheck, three for Play device recall
	Written time.Time // month of the last write, zero if never written
}

// LoadDeviceCheckKey reads a .p8 key file.
func LoadDeviceCheckKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, errors.New("attest: DeviceCheck key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("attest: DeviceCheck key: %w", err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("attest: DeviceCheck key is not an EC key")
	}
	return ek, nil
}

func (d *DeviceCheck) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *DeviceCheck) base() string {
	switch {
	case d.BaseURL != "":
		return strings.TrimRight(d.BaseURL, "/")
	case d.Development:
		return "https://api.development.devicecheck.apple.com"
	default:
		return "https://api.devicecheck.apple.com"
	}
}

// authorization returns the ES256 provider token, renewed every 30 minutes
// (Apple accepts tokens up to an hour old).
func (d *DeviceCheck) authorization() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if d.jwt != "" && now.Sub(d.jwtTime) < 30*time.Minute && !now.Before(d.jwtTime) {
		return d.jwt, nil
	}
	t, err := signJWT(d.Key, d.KeyID, map[string]any{"iss": d.TeamID, "iat": now.Unix()})
	if err != nil {
		return "", unavailable("sign DeviceCheck token", err)
	}
	d.jwt, d.jwtTime = t, now
	return t, nil
}

// Query reads the device's bits. deviceToken is what DCDevice generated on
// the device.
func (d *DeviceCheck) Query(ctx context.Context, deviceToken []byte) (DeviceBits, error) {
	raw, err := d.call(ctx, "/v1/query_two_bits", deviceToken, nil)
	if err != nil {
		return DeviceBits{}, err
	}
	// A device whose bits were never set gets a plain-text answer.
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return DeviceBits{Bits: make([]bool, 2)}, nil
	}
	var r struct {
		Bit0           bool   `json:"bit0"`
		Bit1           bool   `json:"bit1"`
		LastUpdateTime string `json:"last_update_time"`
	}
	if err := json.Unmarshal(trimmed, &r); err != nil {
		return DeviceBits{}, unavailable("bad DeviceCheck answer", err)
	}
	out := DeviceBits{Bits: []bool{r.Bit0, r.Bit1}}
	if t, err := time.Parse("2006-01", r.LastUpdateTime); err == nil {
		out.Written = t
	}
	return out, nil
}

// Update writes the device's two bits.
func (d *DeviceCheck) Update(ctx context.Context, deviceToken []byte, bits []bool) error {
	if len(bits) != 2 {
		return invalid("DeviceCheck keeps two bits")
	}
	_, err := d.call(ctx, "/v1/update_two_bits", deviceToken, map[string]any{"bit0": bits[0], "bit1": bits[1]})
	return err
}

func (d *DeviceCheck) call(ctx context.Context, path string, deviceToken []byte, extra map[string]any) ([]byte, error) {
	if len(deviceToken) == 0 || len(deviceToken) > 8<<10 {
		return nil, invalid("bad device token")
	}
	auth, err := d.authorization()
	if err != nil {
		return nil, err
	}
	tid := make([]byte, 16)
	if _, err := rand.Read(tid); err != nil {
		return nil, unavailable("random", err)
	}
	body := map[string]any{
		"device_token":   base64.StdEncoding.EncodeToString(deviceToken),
		"transaction_id": hex.EncodeToString(tid),
		"timestamp":      d.now().UnixMilli(),
	}
	for k, v := range extra {
		body[k] = v
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, invalid("bad DeviceCheck request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.base()+path, bytes.NewReader(b))
	if err != nil {
		return nil, unavailable("DeviceCheck request", err)
	}
	req.Header.Set("Authorization", "Bearer "+auth)
	req.Header.Set("Content-Type", "application/json")
	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: fetchTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, unavailable("DeviceCheck request", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return nil, unavailable("DeviceCheck response", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return raw, nil
	case http.StatusBadRequest:
		// A malformed or foreign device token.
		return nil, invalid("device token refused by DeviceCheck")
	default:
		// 401 and 403 mean our key is wrong; 429 and 5xx are temporary.
		return nil, unavailable(fmt.Sprintf("DeviceCheck: HTTP %d", resp.StatusCode), nil)
	}
}

// DeviceCountEnds returns when a counter written in a month counts as zero.
// Apple and Google tell only the month (UTC), and it is read as its first
// day, so window from then is over sooner than window after the write: with
// 30 days, a device waits from the day of its last registration to the end
// of that month, at most. A counter counts at least until the next month
// starts, whatever the window: otherwise it would count for nothing on the
// last day of a month of 31 days, and a device could register without limit
// then. So with 30 days the longest wait is 31 days, for a registration on
// the first of a month of 31.
func DeviceCountEnds(written time.Time, window time.Duration) time.Time {
	written = written.UTC()
	end := written.Add(window)
	if next := time.Date(written.Year(), written.Month()+1, 1, 0, 0, 0, 0, time.UTC); next.After(end) {
		return next
	}
	return end
}

// DeviceCount reads a registration counter kept in a device's bits, most
// significant bit first. Past DeviceCountEnds it is zero, so nobody is
// locked out for good, nor whoever has the device next.
func DeviceCount(b DeviceBits, now time.Time, window time.Duration) int {
	if b.Written.IsZero() || !now.Before(DeviceCountEnds(b.Written, window)) {
		return 0
	}
	n := 0
	for _, bit := range b.Bits {
		n <<= 1
		if bit {
			n |= 1
		}
	}
	return n
}

// CountBits encodes n in width bits, most significant bit first, saturating
// at the largest value width bits hold.
func CountBits(n, width int) []bool {
	n = min(max(n, 0), 1<<width-1)
	out := make([]bool, width)
	for i := width - 1; i >= 0; i-- {
		out[i] = n&1 == 1
		n >>= 1
	}
	return out
}
