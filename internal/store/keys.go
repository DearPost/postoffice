package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
)

// Keyed names (PROTOCOL.md, section 14).
//
// What the store must recognise again without keeping it is named by
// HMAC-SHA256 under one key of its own: the parties of the fair shares
// and of the repeat tags (a sender address, a bucket of the senders of
// another post office, a sending domain), the repeat tags themselves, and
// the uploads that finished. A row names none of them in clear.
//
// The key is kept in a file of its own next to the database (hash.key,
// mode 0600), never in the database, so a copy of the database alone
// cannot even confirm a guessed sender. Backups should leave the key out.
// Losing it resets only what it names: the shares start empty, a retry of
// an envelope accepted before is taken as a new envelope (the recipient's
// devices discard the duplicate), and a device that asks about an upload
// that finished before is told the upload is gone and sends the envelope
// again.

// HashKeyFile is the name of the key file in the database's directory.
const HashKeyFile = "hash.key"

const hashKeyLen = 32

// Kinds of keyed names: the first byte hashed, and the first byte of a
// party key.
const (
	partySender  = 's' // a sender address of this post office
	partyBucket  = 'b' // a bucket of senders of another post office
	partyDomain  = 'd' // a sending domain (registrable), for its envelopes
	partyNotices = 'n' // another post office, for its return notices
	partyLegacy  = 'L' // repeat tags kept from before tags had parties
	hashRepeat   = 'r' // a repeat tag
	hashBucket   = 'k' // the bucket of a sender of another post office
	hashUpload   = 'u' // a finished upload
	hashOverflow = 'g' // the overflow group of a party of another post office
)

// partyKeyLen is the length of the keyed hash in a party key.
const partyKeyLen = 16

// remoteBuckets is how many buckets the senders of one other post office
// are charged in (section 13.4 of the protocol): each bucket has the share
// of one sender, so the rows of the charges grow with the post offices
// that send, not with the addresses they name.
const remoteBuckets = 64

// keyed returns HMAC-SHA256 under the store's key of kind and the parts,
// each followed by a zero byte. No part holds a zero byte where it is
// written (addresses and domains have none; hashes are of fixed length
// and come last), so no two lists of parts give the same input.
func (s *Store) keyed(kind byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, s.hashKey)
	m.Write([]byte{kind, 0})
	for i, p := range parts {
		if i > 0 {
			m.Write([]byte{0})
		}
		m.Write(p)
	}
	return m.Sum(nil)
}

// party returns the key of a party: its kind and a keyed hash of its name.
func (s *Store) party(kind byte, name string) []byte {
	return append([]byte{kind}, s.keyed(kind, []byte(name))[:partyKeyLen]...)
}

// bucketOf names the bucket a sender of another post office is charged in.
func (s *Store) bucketOf(domain, sender string) string {
	n := binary.BigEndian.Uint64(s.keyed(hashBucket, []byte(sender))) % remoteBuckets
	return domain + "#" + strconv.FormatUint(n, 10)
}

// shareOf names what the sender share of an upload counts: the sender
// itself, or for a sender on another post office its bucket. It returns
// the name of its party (of class partySender or partyBucket) and the key
// of its reservations. The charges of a bucket go under that name while it
// is live, else under its overflow group (liveName).
func (s *Store) shareOf(sender, domain string, remote bool) (name, resKey string) {
	if remote {
		b := s.bucketOf(domain, sender)
		return b, "b:" + b
	}
	return sender, "s:" + sender
}

// overflowGroups is how many groups of each class the parties of other
// post offices are charged in when their class has no room for them
// (charges.go, liveName).
const overflowGroups = 64

// overflowOf names the group of a party of another post office: "~" and a
// keyed hash of its class and name, modulo overflowGroups. No domain name
// holds "~".
func (s *Store) overflowOf(class byte, name string) string {
	n := binary.BigEndian.Uint64(s.keyed(hashOverflow, []byte{class}, []byte(name))) % overflowGroups
	return "~" + strconv.FormatUint(n, 10)
}

// uploadTag names a finished upload of a sender.
func (s *Store) uploadTag(sender string, id []byte) []byte {
	return s.keyed(hashUpload, []byte(sender), id)
}

// loadHashKey reads the key file, or makes it: from the key that
// migration 0504 kept in the database, or new. The database keeps no copy.
func (s *Store) loadHashKey(ctx context.Context) error {
	path := s.opt.KeyPath
	key, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(key) != hashKeyLen {
			return fmt.Errorf("store: %s holds %d bytes, not a key of %d", path, len(key), hashKeyLen)
		}
	case errors.Is(err, os.ErrNotExist):
		err := s.db.QueryRowContext(ctx, `SELECT value FROM cache_meta WHERE key = 'charge_key'`).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && len(key) != hashKeyLen) {
			key = make([]byte, hashKeyLen)
			if _, err := rand.Read(key); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if err := writeKeyFile(path, key); err != nil {
			return err
		}
	default:
		return err
	}
	s.hashKey = key
	// The file is durable; the copy in the database goes (overwritten,
	// since the database deletes securely).
	_, err = s.db.ExecContext(ctx, `DELETE FROM cache_meta WHERE key = 'charge_key'`)
	return err
}

// writeKeyFile writes a key so that a crash leaves either no file or the
// whole key: a temporary file, synced, renamed, and the directory synced.
func writeKeyFile(path string, key []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".hash-key-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op after the rename
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// syncDir makes a rename in dir durable. Windows cannot sync a directory
// and makes the rename durable on its own terms.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
