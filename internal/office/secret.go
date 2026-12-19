package office

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
)

// The office secret is 32 random bytes in the data directory. It never
// leaves the post office. Keys derived from it make tags and identifiers
// that only this post office can produce or check, so it keeps no record
// of deliveries.
const officeSecretSize = 32

// Purposes of keys derived from the office secret.
const (
	purposeReportTag  = "DearPost office report tag v1"      // tags on inbox items (section 13.3)
	purposeFedTag     = "DearPost office federation tag v1"  // tags on deliveries to other offices
	purposeReportSeen = "DearPost office report seen v1"     // hashes of reported envelopes
	purposeOldEmailID = "DearPost office old email id v1"    // envelope ids of old email (section 12.5)
	purposeStanding   = "DearPost office standing v1"        // keys of sender standing (section 13.2)
	purposeDelivered  = "DearPost office delivered v1"       // hashes of delivered old email (section 12.6)
	purposeAcceptance = "DearPost office acceptance wrap v1" // wraps the stored keys of acceptance tags (section 13.2)
)

type officeSecrets struct {
	reportTag, fedTag, reportSeen, oldEmailID, standing, delivered, acceptance []byte
	// memory keys hashes held only in memory. It is random on every start,
	// so they cannot be matched across restarts.
	memory []byte
}

// loadOfficeSecrets reads the office secret at path, creating it on the
// first start, and derives its keys.
func loadOfficeSecrets(path string) (*officeSecrets, error) {
	secret, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		secret = make([]byte, officeSecretSize)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(secret); err != nil {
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
	if len(secret) != officeSecretSize {
		return nil, fmt.Errorf("office: %s must hold %d bytes", path, officeSecretSize)
	}
	derive := func(purpose string) []byte {
		k, err := hkdf.Key(sha256.New, secret, nil, purpose, 32)
		if err != nil {
			panic(err) // only for impossible lengths
		}
		return k
	}
	s := &officeSecrets{
		reportTag:  derive(purposeReportTag),
		fedTag:     derive(purposeFedTag),
		reportSeen: derive(purposeReportSeen),
		oldEmailID: derive(purposeOldEmailID),
		standing:   derive(purposeStanding),
		delivered:  derive(purposeDelivered),
		acceptance: derive(purposeAcceptance),
	}
	s.memory = make([]byte, 32)
	if _, err := rand.Read(s.memory); err != nil {
		return nil, err
	}
	clear(secret)
	return s, nil
}
