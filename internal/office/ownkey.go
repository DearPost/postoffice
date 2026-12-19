package office

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/DearPost/protocol/go/dearpost"
)

// The office's own domain key (PROTOCOL.md, section 5.1): domain.key holds
// its seed, and domain.key.change the statement of the key before it that
// it was replaced, which the descriptors carry as key_change.
const (
	domainKeyFile = "domain.key"
	keyChangeFile = "domain.key.change"
	databaseFile  = "postoffice.db"
)

// loadDomainKey reads the domain key of the office in dir and the statement
// of the key before it, if any. It makes a key only for an office that has
// no database yet: a new key in place of a lost one changes the office for
// everyone who remembers the old one, which only its operator decides
// (NewDomainKey).
func loadDomainKey(dir string, log *slog.Logger) (*dearpost.SigningKey, *dearpost.KeyChange, error) {
	key, err := readDomainKey(dir)
	if errors.Is(err, os.ErrNotExist) {
		if _, serr := os.Stat(filepath.Join(dir, databaseFile)); serr == nil {
			return nil, nil, fmt.Errorf("office: %s holds a database but no %s: put the key back from the backup; only if it is lost, run postoffice new-domain-key -lost", dir, domainKeyFile)
		}
		if key, err = dearpost.NewSigningKey(); err == nil {
			err = writeDurably(dir, domainKeyFile, key.Seed())
		}
	}
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, keyChangeFile))
	if errors.Is(err, os.ErrNotExist) {
		return key, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var c dearpost.KeyChange
	if dearpost.Unmarshal(data, &c) != nil || c.Verify(key.Public()) != nil {
		// Left by a change that did not end, or beside a key put back.
		if log != nil {
			log.Warn("the statement about a change of the domain key is not about the key in use and is left out", "file", keyChangeFile)
		}
		return key, nil, nil
	}
	return key, &c, nil
}

func readDomainKey(dir string) (*dearpost.SigningKey, error) {
	seed, err := os.ReadFile(filepath.Join(dir, domainKeyFile))
	if err != nil {
		return nil, err
	}
	return dearpost.SigningKeyFromSeed(seed)
}

// NewDomainKey replaces the domain key of the post office in dir, which
// uses it from its next start. The old key signs the change, so others take
// the new one at once; with lost, for an office whose key is gone, nothing
// signs it, and others take it once they have seen it for 72 hours.
// previous is nil with lost. An interrupted change leaves the old key in
// use.
func NewDomainKey(dir string, lost bool) (previous, next *dearpost.HybridPublicKey, err error) {
	old, err := readDomainKey(dir)
	switch {
	case lost && err == nil:
		return nil, nil, fmt.Errorf("%s is there: without -lost it signs the change, and nobody has to wait", domainKeyFile)
	case lost && !errors.Is(err, os.ErrNotExist), !lost && err != nil && !errors.Is(err, os.ErrNotExist):
		return nil, nil, err
	case !lost && err != nil:
		return nil, nil, fmt.Errorf("no %s in %s: put it back from the backup; only if it is lost, use -lost", domainKeyFile, dir)
	}
	if _, err := os.Stat(filepath.Join(dir, databaseFile)); err != nil {
		return nil, nil, fmt.Errorf("no post office in %s: %w", dir, err)
	}
	key, err := dearpost.NewSigningKey()
	if err != nil {
		return nil, nil, err
	}
	pub := key.Public()
	if lost {
		if err := os.Remove(filepath.Join(dir, keyChangeFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		return nil, &pub, writeDurably(dir, domainKeyFile, key.Seed())
	}
	c, err := dearpost.NewKeyChange(old, pub)
	if err != nil {
		return nil, nil, err
	}
	// The statement first: without the new key beside it, it is left out.
	if err := writeDurably(dir, keyChangeFile, dearpost.MustMarshal(c)); err != nil {
		return nil, nil, err
	}
	was := old.Public()
	return &was, &pub, writeDurably(dir, domainKeyFile, key.Seed())
}

// ownFingerprints are the fingerprints of the domain key and, after a change
// the old key signed, of the key before it: the owners of hosted domains
// published it in their records (PROTOCOL.md, section 5.3).
func (o *Office) ownFingerprints() [][]byte {
	fps := [][]byte{o.key.Public().Fingerprint()}
	if o.keyChange != nil {
		fps = append(fps, o.keyChange.Previous.Fingerprint())
	}
	return fps
}
