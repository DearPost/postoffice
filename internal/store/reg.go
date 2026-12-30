package store

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Registration errors.
var (
	ErrAccountLimit   = errors.New("store: the account reached its address limit")
	ErrChallengeUsed  = errors.New("store: challenge already used")
	ErrKeyUsed        = errors.New("store: App Attest key already attested")
	ErrCounter        = errors.New("store: App Attest counter did not grow")
	ErrGrant          = errors.New("store: no valid grant for this address")
	ErrDomainFull     = errors.New("store: limit reached")
	ErrDomainInUse    = errors.New("store: domain has addresses or is served for another owner")
	ErrTooManyPending = errors.New("store: too many unverified domain claims")
	ErrTooManyAdds    = errors.New("store: too many domain claims added lately")
	ErrTakeoverWait   = errors.New("store: the domain passes to another owner only after more checks")
	ErrStale          = errors.New("store: changed since it was read")
	ErrNotClosed      = errors.New("store: the address is not closed")
	ErrClosed         = errors.New("store: the address was closed with its domain")
	ErrMoveWindow     = errors.New("store: the address was closed too long ago")
)

// Alert item kinds: a rebind for the old devices of an address, a change
// of a hosted domain for the devices of its owner, and a device added to
// an address for its other devices.
const (
	KindRebind = "rebind"
	KindDomain = "domain"
	KindDevice = "device"
)

// Alert is an alert item for the devices of an address, stored in the
// same transaction as the change it tells about.
type Alert struct {
	Item    Item // ID, Address, Expires and Data; Kind and Size are filled in
	Devices [][]byte
}

// putAlert stores an alert as an inline item. Alerts are not capped: they
// are a few hundred bytes and rare, and the alert that lets an owner stop
// a stolen address or domain never waits for room (PROTOCOL.md, section
// 8.4). With none of the devices left there is no one to alert.
func (w *wtx) putAlert(it Item, devices [][]byte) error {
	if len(devices) == 0 {
		return nil
	}
	err := w.putInline(it, devices, InlineQuota{})
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// rebindAlertItem is the alert of a rebind as an item for the old devices.
// It has no sender.
func rebindAlertItem(r RebindStart) Item {
	a := r.Alert
	a.Kind, a.Address, a.Sender, a.Size = KindRebind, r.Address, "", int64(len(a.Data))
	a.Warns = true
	return a
}

// AppAttestUse is an App Attest key used by a request: a new key (from an
// attestation) or a known key with the counter of its latest assertion.
type AppAttestUse struct {
	KeyID     []byte
	PublicKey []byte // new keys only
	Counter   uint32
	New       bool
}

// Proof is what a registration or a rebind consumes: its challenge and,
// on iOS, its App Attest key use.
type Proof struct {
	ChallengeID      []byte
	ChallengeExpires int64
	AppAttest        *AppAttestUse
}

// ChallengeUsed reports whether a challenge already served a request.
func (s *Store) ChallengeUsed(ctx context.Context, id []byte) (bool, error) {
	var n int
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_challenges WHERE id = ?`, id).Scan(&n)
	return n > 0, err
}

func useProofTx(ctx context.Context, tx *sql.Tx, p Proof, now time.Time) error {
	if p.ChallengeID != nil {
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO reg_challenges(id, expires) VALUES (?, ?)`, p.ChallengeID, p.ChallengeExpires)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrChallengeUsed
		}
	}
	if a := p.AppAttest; a != nil {
		var res sql.Result
		var err error
		if a.New {
			res, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO reg_appattest_keys(key_id, public_key, counter, last_used) VALUES (?, ?, 0, ?)`, a.KeyID, a.PublicKey, now.Unix())
		} else {
			res, err = tx.ExecContext(ctx, `UPDATE reg_appattest_keys SET counter = ?, last_used = ? WHERE key_id = ? AND counter < ?`, a.Counter, now.Unix(), a.KeyID, a.Counter)
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			if a.New {
				return ErrKeyUsed
			}
			return ErrCounter
		}
	}
	return nil
}

// ConsumeProof marks a challenge used and records an App Attest key use.
func (s *Store) ConsumeProof(ctx context.Context, p Proof, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return useProofTx(ctx, tx, p, now) })
}

// AppAttestKey returns a known App Attest key and its last counter.
func (s *Store) AppAttestKey(ctx context.Context, keyID []byte) ([]byte, uint32, error) {
	var pub []byte
	var c uint32
	err := s.rdb.QueryRowContext(ctx, `SELECT public_key, counter FROM reg_appattest_keys WHERE key_id = ?`, keyID).Scan(&pub, &c)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	return pub, c, err
}

// Registration is a new address with everything that is stored with it.
type Registration struct {
	Address  string
	NameHash []byte // SHA-256 of the address, kept forever (4.3)
	Skeleton []byte // look-alike skeleton hash, kept forever
	Record   []byte
	DeviceID []byte
	Proof    Proof

	Account []byte // keyed hash of the sign-in account; nil on open offices
	Places  PlaceLimits

	GrantHash          []byte // hosted domains only
	HostedDomain       string
	MaxHostedAddresses int

	// NameGrant, if set, uses up the operator's grant of the name
	// (GrantName): the registration fails as a taken name if the grant is
	// gone or its code is another.
	NameGrant *NameGrant

	// The first prekeys of the device, stored with the address so a
	// repeated request never needs to add them again.
	Prekeys    []Prekey
	MaxOneTime int
}

// hostedOwnerTx returns the owner whose claim of domain is active.
func hostedOwnerTx(ctx context.Context, tx *sql.Tx, domain string) (string, error) {
	var owner string
	err := tx.QueryRowContext(ctx, `SELECT owner FROM reg_domains WHERE domain = ? AND state = ?`, domain, DomainActive).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrGrant
	}
	return owner, err
}

// checkGrantTx checks that a grant is valid now for address and that the
// domain's current owner gave it and has room for one more address. It
// returns that owner.
func checkGrantTx(ctx context.Context, tx *sql.Tx, hash []byte, domain, address string, maxAddresses int, now time.Time) (string, error) {
	var gDomain, gAddress, gOwner string
	var expires int64
	err := tx.QueryRowContext(ctx, `SELECT domain, address, owner, expires FROM reg_grants WHERE hash = ?`, hash).Scan(&gDomain, &gAddress, &gOwner, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrGrant
	}
	if err != nil {
		return "", err
	}
	if gDomain != domain || gAddress != address || expires <= now.Unix() {
		return "", ErrGrant
	}
	owner, err := hostedOwnerTx(ctx, tx, domain)
	if err != nil {
		return "", err
	}
	if owner != gOwner {
		return "", ErrGrant // given by a previous owner of the domain
	}
	n, err := openHosted(ctx, tx, domain, owner)
	if err != nil {
		return "", err
	}
	if n >= maxAddresses {
		return "", ErrDomainFull
	}
	return owner, nil
}

// CheckGrant checks a grant and the room on its domain without using it,
// so a registration can be refused before any call to Apple or Google.
func (s *Store) CheckGrant(ctx context.Context, hash []byte, domain, address string, maxAddresses int, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := checkGrantTx(ctx, tx, hash, domain, address, maxAddresses, now)
		return err
	})
}

// Register stores a new address in one transaction: it uses the proof,
// counts the address against its account and hosted domain, reserves the
// name and its skeleton forever, and stores the first record and device.
func (s *Store) Register(ctx context.Context, r Registration, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := useProofTx(ctx, tx, r.Proof, now); err != nil {
			return err
		}
		place := placeAccount
		if r.HostedDomain != "" {
			owner, err := checkGrantTx(ctx, tx, r.GrantHash, r.HostedDomain, r.Address, r.MaxHostedAddresses, now)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM reg_grants WHERE hash = ?`, r.GrantHash); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO reg_hosted_addresses(address, domain, owner) VALUES (?, ?, ?)`, r.Address, r.HostedDomain, owner); err != nil {
				return err
			}
			if own, err := ownedBy(ctx, tx, owner, r.Account); err != nil {
				return err
			} else if own {
				place = placeOwnDomain
			}
		}
		if beyond, err := useNameGrant(ctx, tx, r.NameGrant, now); err != nil {
			return err
		} else if beyond {
			place = placeNone
		}
		if r.Account != nil {
			if err := usePlace(ctx, tx, r.Address, r.Account, place, r.Places, now); err != nil {
				return err
			}
		}
		for _, q := range []struct {
			sql  string
			hash []byte
		}{
			{`INSERT OR IGNORE INTO issued_names(hash) VALUES (?)`, r.NameHash},
			{`INSERT OR IGNORE INTO reg_skeletons(hash) VALUES (?)`, r.Skeleton},
		} {
			res, err := tx.ExecContext(ctx, q.sql, q.hash)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNameTaken
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO addresses(address, version, record, created) VALUES (?, 1, ?, ?)`, r.Address, r.Record, now.Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO record_history(address, version, record, stored) VALUES (?, 1, ?, ?)`, r.Address, r.Record, now.Unix()); err != nil {
			return err
		}
		if err := s.ktRecordAdded(ctx, tx, r.Address, 1, r.Record, RecordChanged, now); err != nil {
			return err
		}
		if err := registerDevice(ctx, tx, r.DeviceID, r.Address); err != nil {
			return err
		}
		return addPrekeysTx(ctx, tx, r.Prekeys, r.MaxOneTime)
	})
}

// SkeletonTaken reports whether an address with the same look-alike
// skeleton was ever issued.
func (s *Store) SkeletonTaken(ctx context.Context, skeleton []byte) (bool, error) {
	var x int
	err := s.rdb.QueryRowContext(ctx, `SELECT 1 FROM reg_skeletons WHERE hash = ?`, skeleton).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// NameGrant is the operator's grant of a name (postoffice grant-name):
// keyed hashes of the address and of its one-time code with the address,
// so the database alone tells neither.
type NameGrant struct {
	Name []byte
	Code []byte
	// Beyond lets the registration in beyond the limits of its account and
	// its device: it holds no place (placeNone).
	Beyond bool
}

// opens reports whether a stored grant is there and has this code.
func (g NameGrant) opens(code []byte) bool { return g.Code != nil && hmac.Equal(g.Code, code) }

// useNameGrant uses up the operator's grant g of a name, if there is one,
// and reports whether it lets the registration in beyond the limits. It
// fails with ErrNameTaken if the grant is not open any more.
func useNameGrant(ctx context.Context, tx *sql.Tx, g *NameGrant, now time.Time) (beyond bool, err error) {
	if g == nil {
		return false, nil
	}
	cur, err := nameGrantTx(ctx, tx, g.Name, now)
	if err != nil {
		return false, err
	}
	if !cur.opens(g.Code) {
		return false, ErrNameTaken
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM reg_name_grants WHERE name = ?`, g.Name)
	return cur.Beyond, err
}

// GrantNameAt stores a grant of address (as GrantName does) in the database
// at path, of a post office that may be running. It takes neither the
// office's lock nor its cache area and runs no migration: in one
// transaction, which SQLite serialises with the office's own writer, it
// checks issued_names and writes one row of reg_name_grants. An address
// issued before gets ErrNameTaken, unless its person left it for another
// post office: the grant lets them come back (ComeBack), and nobody else,
// as the name stays issued.
func GrantNameAt(ctx context.Context, path, address string, g NameGrant, expires time.Time) error {
	if _, err := os.Stat(path); err != nil {
		return err // opening a missing path would make an empty database
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=synchronous(FULL)")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var known int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('reg_name_grants') WHERE name = 'beyond'`).Scan(&known); err != nil {
		return err
	}
	if known == 0 {
		return errors.New("the database is of an older version: start this version of the post office once, then grant the name")
	}
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM issued_names WHERE hash = ?) AND NOT EXISTS (
			SELECT 1 FROM addresses a WHERE a.address = ? AND a.left_at != 0
				AND NOT EXISTS (SELECT 1 FROM addresses b WHERE b.person = a.person AND b.person != '' AND b.left_at = 0))`,
		dearpost.AddressHash(address), address).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return ErrNameTaken
	}
	if _, err := tx.ExecContext(ctx, putNameGrantSQL, g.Name, g.Code, expires.Unix(), g.Beyond); err != nil {
		return err
	}
	return tx.Commit()
}

// GrantName lets the next registration of an address that carries the
// grant's code pass the reserved file, once, until expires. A new grant of
// the same name replaces the one before, whose code no longer works.
func (s *Store) GrantName(ctx context.Context, g NameGrant, expires time.Time) error {
	_, err := s.execW(ctx, putNameGrantSQL, g.Name, g.Code, expires.Unix(), g.Beyond)
	return err
}

const putNameGrantSQL = `INSERT INTO reg_name_grants(name, code, expires, beyond) VALUES (?, ?, ?, ?)
	ON CONFLICT(name) DO UPDATE SET code = excluded.code, expires = excluded.expires, beyond = excluded.beyond`

// OpenNameGrant returns the operator's open grant of a name; without one,
// its code is nil.
func (s *Store) OpenNameGrant(ctx context.Context, name []byte, now time.Time) (NameGrant, error) {
	return nameGrantTx(ctx, s.db, name, now)
}

func nameGrantTx(ctx context.Context, q rowQuerier, name []byte, now time.Time) (NameGrant, error) {
	g := NameGrant{Name: name}
	err := q.QueryRowContext(ctx, `SELECT code, beyond FROM reg_name_grants WHERE name = ? AND expires > ?`, name, now.Unix()).Scan(&g.Code, &g.Beyond)
	if errors.Is(err, sql.ErrNoRows) {
		return NameGrant{Name: name}, nil
	}
	return g, err
}

// NameRefusals returns how many names an account was refused within its
// current window, and when that window ends. It only reads: the slot a
// refusal uses is taken by TakeNameRefusal.
func (s *Store) NameRefusals(ctx context.Context, account []byte, now time.Time) (int, time.Time, error) {
	var n int
	var until int64
	err := s.rdb.QueryRowContext(ctx, `SELECT count, until FROM reg_name_refusals WHERE account = ? AND until > ?`, account, now.Unix()).Scan(&n, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, time.Time{}, nil
	}
	return n, time.Unix(until, 0), err
}

// RefusalSlot is a slot of an account's refusals taken by TakeNameRefusal.
type RefusalSlot struct {
	account []byte
	until   int64
}

// TakeNameRefusal takes one of the max refusals an account may have within
// a window, before its name is checked, so requests of one account that
// arrive together cannot all pass the limit: the count goes up in the same
// statement that checks it. A window starts with the first slot taken
// after the last one ended and lasts window. ok is false when none is
// left; until is when the window ends. A slot whose name turned out free
// is given back (ReturnNameRefusal).
func (s *Store) TakeNameRefusal(ctx context.Context, account []byte, max int, now time.Time, window time.Duration) (slot RefusalSlot, ok bool, until time.Time, err error) {
	var end int64
	err = s.wtx(ctx, func(w *wtx) error {
		return w.tx.QueryRowContext(ctx, `INSERT INTO reg_name_refusals(account, until, count) VALUES (?, ?, 1)
		ON CONFLICT(account) DO UPDATE SET
			count = CASE WHEN until <= ? THEN 1 ELSE count + 1 END,
			until = CASE WHEN until <= ? THEN excluded.until ELSE until END
		WHERE until <= ? OR count < ?
		RETURNING until`,
			account, now.Add(window).Unix(), now.Unix(), now.Unix(), now.Unix(), max).Scan(&end)
	})
	if errors.Is(err, sql.ErrNoRows) {
		// Every slot of the window is taken.
		err = s.rdb.QueryRowContext(ctx, `SELECT until FROM reg_name_refusals WHERE account = ?`, account).Scan(&end)
		return RefusalSlot{}, false, time.Unix(end, 0), err
	}
	if err != nil {
		return RefusalSlot{}, false, time.Time{}, err
	}
	return RefusalSlot{account, end}, true, time.Unix(end, 0), nil
}

// ReturnNameRefusal gives back a slot taken by TakeNameRefusal, in the
// window it was taken in.
func (s *Store) ReturnNameRefusal(ctx context.Context, slot RefusalSlot) error {
	if slot.account == nil {
		return nil
	}
	_, err := s.execW(ctx, `UPDATE reg_name_refusals SET count = count - 1 WHERE account = ? AND until = ? AND count > 0`, slot.account, slot.until)
	return err
}

// AddressAccount returns the account hash an address was registered with,
// or for an address of a later change, the one its person registered with.
func (s *Store) AddressAccount(ctx context.Context, address string) ([]byte, error) {
	person, err := s.PersonOf(ctx, address)
	if err != nil {
		return nil, err
	}
	var a []byte
	err = s.rdb.QueryRowContext(ctx, `SELECT account FROM reg_address_accounts WHERE address = ?`, person).Scan(&a)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// DeviceExists reports whether a device id is in use.
func (s *Store) DeviceExists(ctx context.Context, deviceID []byte) (bool, error) {
	_, err := s.DeviceAddress(ctx, deviceID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// ----- Rebind (PROTOCOL.md, section 6.7) -----

// Rebind states.
const (
	RebindPending   = "pending"
	RebindDone      = "done"
	RebindCancelled = "cancelled"
)

// RebindRow is the state of the latest rebind of an address.
type RebindRow struct {
	Address     string
	Version     uint64
	Requested   int64
	ActiveFrom  int64
	State       string
	CancelledAt int64
}

// RebindState returns the latest rebind of an address.
func (s *Store) RebindState(ctx context.Context, address string) (RebindRow, error) {
	r := RebindRow{Address: address}
	err := s.rdb.QueryRowContext(ctx, `SELECT version, requested, active_from, state, cancelled_at FROM reg_rebinds WHERE address = ?`, address).
		Scan(&r.Version, &r.Requested, &r.ActiveFrom, &r.State, &r.CancelledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

// RebindStart is a rebind to store: the record that carries it, the new
// devices, and the alert for each device of the old identity.
type RebindStart struct {
	Address      string
	PrevVersion  uint64
	Version      uint64
	Record       []byte
	NewDevices   [][]byte
	ActiveFrom   int64
	Alert        Item // Kind, Address and Size are filled in
	AlertDevices [][]byte
	Prekeys      []Prekey // of the new device
	MaxOneTime   int
}

// StartRebind stores a rebind on hold in one transaction. The devices of
// the old identity stay; the new devices are added; the old devices get
// the alert. It fails with ErrClosed for an address that was closed with
// its domain, also since the rebind was asked for.
func (s *Store) StartRebind(ctx context.Context, r RebindStart, now time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		tx := w.tx
		var closed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM reg_hosted_addresses WHERE address = ? AND closed != 0)`, r.Address).Scan(&closed); err != nil {
			return err
		}
		if closed {
			return ErrClosed
		}
		res, err := tx.ExecContext(ctx, `UPDATE addresses SET version = ?, record = ? WHERE address = ? AND version = ? AND left_at = 0`, r.Version, r.Record, r.Address, r.PrevVersion)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO record_history(address, version, record, stored) VALUES (?, ?, ?, ?)`, r.Address, r.Version, r.Record, now.Unix()); err != nil {
			return err
		}
		if err := s.ktRecordAdded(ctx, tx, r.Address, r.Version, r.Record, RecordSecured, now); err != nil {
			return err
		}
		for _, d := range r.NewDevices {
			res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO devices(device_id, address) VALUES (?, ?)`, d, r.Address)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrConflict
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO reg_rebinds(address, version, requested, active_from, state, cancelled_at) VALUES (?, ?, ?, ?, ?, 0)`,
			r.Address, r.Version, now.Unix(), r.ActiveFrom, RebindPending); err != nil {
			return err
		}
		if err := w.putAlert(rebindAlertItem(r), r.AlertDevices); err != nil {
			return err
		}
		return addPrekeysTx(ctx, tx, r.Prekeys, r.MaxOneTime)
	})
}

// removeDevices deletes devices with their prekeys and push handles.
// Items no other device waits for are marked lost, so the next expiry
// returns unpicked envelopes to their senders instead of dropping them.
func (w *wtx) removeDevices(ids [][]byte) error {
	ctx, tx := w.ctx, w.tx
	for _, id := range ids {
		if err := w.dropDevice(id); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM devices WHERE device_id = ?`,
			`DELETE FROM prekeys WHERE device_id = ?`,
			`DELETE FROM push_handles WHERE device_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return err
			}
		}
	}
	return nil
}

// CancelRebind stores the record that cancels a rebind on hold and removes
// the devices of the new identity.
func (s *Store) CancelRebind(ctx context.Context, address string, prevVersion, version uint64, record []byte, remove [][]byte, now time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		tx := w.tx
		res, err := tx.ExecContext(ctx, `UPDATE addresses SET version = ?, record = ? WHERE address = ? AND version = ? AND left_at = 0`, version, record, address, prevVersion)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO record_history(address, version, record, stored) VALUES (?, ?, ?, ?)`, address, version, record, now.Unix()); err != nil {
			return err
		}
		if err := s.ktRecordAdded(ctx, tx, address, version, record, RecordSecured, now); err != nil {
			return err
		}
		if err := w.removeDevices(remove); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE reg_rebinds SET state = ?, cancelled_at = ? WHERE address = ?`, RebindCancelled, now.Unix(), address); err != nil {
			return err
		}
		return w.warnedInTime(KindRebind, address)
	})
}

// DueRebinds lists addresses whose rebind hold has ended.
func (s *Store) DueRebinds(ctx context.Context, now time.Time, limit int) ([]RebindRow, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT address, version, requested, active_from, state, cancelled_at FROM reg_rebinds
		WHERE state = ? AND active_from <= ? ORDER BY active_from LIMIT ?`, RebindPending, now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RebindRow
	for rows.Next() {
		var r RebindRow
		if err := rows.Scan(&r.Address, &r.Version, &r.Requested, &r.ActiveFrom, &r.State, &r.CancelledAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FinishRebind ends the hold of a rebind: the devices of the old identity
// are removed and letters still waiting for them go back to their senders.
// It does nothing if the rebind is no longer pending.
func (s *Store) FinishRebind(ctx context.Context, address string, version uint64, remove [][]byte, now time.Time) error {
	return s.wtx(ctx, func(w *wtx) error {
		res, err := w.tx.ExecContext(ctx, `UPDATE reg_rebinds SET state = ? WHERE address = ? AND version = ? AND state = ?`, RebindDone, address, version, RebindPending)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		// Whoever asked to delete the address does not hold it any more.
		if _, err := w.tx.ExecContext(ctx, `DELETE FROM address_deletions WHERE person = COALESCE((SELECT NULLIF(person, '') FROM addresses WHERE address = ?1), ?1)`, address); err != nil {
			return err
		}
		return w.removeDevices(remove)
	})
}

// ----- Hosted domains (PROTOCOL.md, section 5.3) -----

// Hosted domain states.
const (
	DomainPending   = "pending"
	DomainActive    = "active"
	DomainSuspended = "suspended"
)

// HostedDomain is a domain hosted for its owner.
type HostedDomain struct {
	Domain       string
	Owner        string
	Token        []byte
	State        string
	Created      int64
	LastVerified int64
	Failures     int
	Problem      string
	NextCheck    int64
	// StreakChecks counts the validated successful checks in a row made
	// while another owner's claim of the domain is suspended; StreakFirst
	// is the time of the first of them (PROTOCOL.md, section 5.3).
	StreakChecks int
	StreakFirst  int64
	Rev          int64    // revision the claim was read at
	Others       []string // TXT records of other claims seen at the owner name
	Alerted      int64    // when this claim last alerted the owner of the suspended domain
	// Alive is when a pending claim last checked out while the domain was
	// free or suspended; the claim lives 7 days from it. It is never shown,
	// so a claimant cannot learn when the office checks.
	Alive int64
	// SlotAnchor is where the takeover slots of a claim waiting for a
	// suspended domain start: a random time picked when it starts waiting,
	// never shown, so neither the claimant nor the owner of the domain
	// learns the slots from when a check ran or a run began.
	SlotAnchor int64
	// ProblemUntil, if not 0, is when Problem, the problem of a check
	// that failed, gives way to the problem of the checks that passed
	// since: a random time, so a claimant does not learn when a check
	// passed and her run toward a takeover began.
	ProblemUntil int64
	// Neutral counts the checks in a row that decided nothing because of
	// the zone's servers: an answer not shown fresh, a walk to them that
	// failed, a lookup that failed for now. The next check backs off.
	Neutral int
}

const domainColumns = `domain, owner, token, state, created, last_verified, failures, problem, next_check, streak_checks, streak_first, rev, others, alerted, alive, slot_anchor, neutral, problem_until`

func scanDomain(sc interface{ Scan(...any) error }) (HostedDomain, error) {
	var d HostedDomain
	var others string
	err := sc.Scan(&d.Domain, &d.Owner, &d.Token, &d.State, &d.Created, &d.LastVerified, &d.Failures, &d.Problem, &d.NextCheck,
		&d.StreakChecks, &d.StreakFirst, &d.Rev, &others, &d.Alerted, &d.Alive, &d.SlotAnchor, &d.Neutral, &d.ProblemUntil)
	if others != "" {
		d.Others = strings.Split(others, "\n")
	}
	return d, err
}

func (s *Store) queryDomains(ctx context.Context, q string, args ...any) ([]HostedDomain, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT `+domainColumns+` FROM reg_domains `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostedDomain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ClaimLimits bound the domain claims of an owner.
type ClaimLimits struct {
	PerOwner int // domains an owner holds or claims
	Pending  int // of them, not yet verified
	// Adds is how many claims the owner's registration account (or the
	// address, if it has none) may add within Window, counted from the
	// first of them. 0 means no limit.
	Adds   int
	Window time.Duration
}

// AddsError is ErrTooManyAdds with the end of the window.
type AddsError struct{ Until time.Time }

func (e *AddsError) Error() string        { return ErrTooManyAdds.Error() }
func (e *AddsError) Is(target error) bool { return target == ErrTooManyAdds }

// AddDomain stores a new claim, or returns the owner's existing claim for
// the domain, within lim.
func (s *Store) AddDomain(ctx context.Context, d HostedDomain, lim ClaimLimits, now time.Time) (HostedDomain, error) {
	out := d
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if known, err := knownTx(ctx, tx, d.Owner); err != nil {
			return err
		} else if !known {
			return ErrNotFound // the owner's address was deleted meanwhile
		}
		existing, err := scanDomain(tx.QueryRowContext(ctx, `SELECT `+domainColumns+` FROM reg_domains WHERE domain = ? AND owner = ?`, d.Domain, d.Owner))
		if err == nil {
			out = existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var n, pending int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE state = ?) FROM reg_domains WHERE owner = ?`, DomainPending, d.Owner).Scan(&n, &pending); err != nil {
			return err
		}
		if n >= lim.PerOwner {
			return ErrDomainFull
		}
		if pending >= lim.Pending {
			return ErrTooManyPending
		}
		if lim.Adds > 0 {
			key, err := accountOf(ctx, tx, d.Owner)
			if err != nil {
				return err
			}
			var adds int
			var until int64
			err = tx.QueryRowContext(ctx, `SELECT count, until FROM reg_claim_adds WHERE account = ? AND until > ?`, key, now.Unix()).Scan(&adds, &until)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if adds >= lim.Adds {
				return &AddsError{Until: time.Unix(until, 0)}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO reg_claim_adds(account, until, count) VALUES (?, ?, 1)
				ON CONFLICT(account) DO UPDATE SET
					count = CASE WHEN until <= ? THEN 1 ELSE count + 1 END,
					until = CASE WHEN until <= ? THEN excluded.until ELSE until END`,
				key, now.Add(lim.Window).Unix(), now.Unix(), now.Unix()); err != nil {
				return err
			}
		}
		out.StreakChecks, out.StreakFirst, out.Rev = 0, 0, 0
		_, err = tx.ExecContext(ctx, `INSERT INTO reg_domains(`+domainColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, '', 0, 0, ?, 0, 0)`,
			d.Domain, d.Owner, d.Token, d.State, d.Created, d.LastVerified, d.Failures, d.Problem, d.NextCheck, d.SlotAnchor)
		return err
	})
	return out, err
}

// Domain returns an owner's claim for a domain.
func (s *Store) Domain(ctx context.Context, domain, owner string) (HostedDomain, error) {
	d, err := scanDomain(s.rdb.QueryRowContext(ctx, `SELECT `+domainColumns+` FROM reg_domains WHERE domain = ? AND owner = ?`, domain, owner))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// OwnerDomains lists the domains of an owner.
func (s *Store) OwnerDomains(ctx context.Context, owner string) ([]HostedDomain, error) {
	return s.queryDomains(ctx, `WHERE owner = ? ORDER BY domain`, owner)
}

// ServedDomains lists the active hosted domains.
func (s *Store) ServedDomains(ctx context.Context) ([]string, error) {
	ds, err := s.queryDomains(ctx, `WHERE state = ?`, DomainActive)
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.Domain)
	}
	return out, err
}

// DueDomain is a claim whose check is due, with the key its owner's
// checks are shared out by: the registration account of the owner's
// address, or the address if it has none (open registration).
type DueDomain struct {
	HostedDomain
	Account string
	Kind    int // DueRestore to DueLookup
	// Counting: a check that may count, of a held domain or of a claim
	// waiting for a suspended or an ownerless one (Kind before DueLookup).
	// The others go to the lookup resolver.
	Counting bool
}

// Kinds of due checks, in the order they are made. The first two may be
// the last check before a domain changes hands, and their zones answer:
// a run toward a takeover needs checks that found the records.
const (
	// DueRestore: the check of a suspended domain while another owner's
	// claim of it is in a run toward a takeover. It brings the domain back
	// if its owner's records are in place, so a takeover never beats it.
	DueRestore = iota
	// DueRun: a check of a claim in a run toward a takeover.
	DueRun
	// DueWaiting: a check of a claim waiting for a suspended or an
	// ownerless domain that would start a run.
	DueWaiting
	// DueHeld: a check of a domain served or suspended for its owner.
	DueHeld
	// DueLookup: a check that counts for nothing.
	DueLookup
)

// DueDomains lists claims whose next check is due, by kind (DueRestore
// first), then each account's (DueDomain.Account) oldest before any
// account's second, and so on, at most perAccount of each. So every check
// of a kind before the next, and within a kind every account with a claim
// due, is among them unless more than limit are.
func (s *Store) DueDomains(ctx context.Context, now time.Time, limit, perAccount int) ([]DueDomain, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT `+domainColumns+`, account, kind FROM (
			SELECT *, ROW_NUMBER() OVER (PARTITION BY account, CASE WHEN account IS NULL THEN owner END ORDER BY kind, next_check) AS n FROM (
				SELECT *, (SELECT account FROM reg_address_accounts WHERE address = owner) AS account,
					CASE
						WHEN state = ? AND EXISTS (SELECT 1 FROM reg_domains x WHERE x.domain = d.domain AND x.owner != d.owner AND x.streak_checks > 0) THEN ?
						WHEN state = ? AND NOT EXISTS (SELECT 1 FROM reg_domains x WHERE x.domain = d.domain AND x.owner != d.owner AND (x.state = ? OR `+heirSQL("d.owner")+`)) THEN ?
						WHEN state != ? THEN ?
						WHEN streak_checks > 0 THEN ?
						ELSE ?
					END AS kind
				FROM reg_domains d WHERE next_check <= ?))
		WHERE n <= ? ORDER BY kind, n, next_check LIMIT ?`,
		DomainSuspended, DueRestore,
		DomainPending, DomainSuspended, DueLookup,
		DomainPending, DueHeld,
		DueRun, DueWaiting,
		now.Unix(), perAccount, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DueDomain
	for rows.Next() {
		var account []byte
		var kind int
		d, err := scanDomain(scanFunc(func(dest ...any) error { return rows.Scan(append(dest, &account, &kind)...) }))
		if err != nil {
			return nil, err
		}
		key := "address:" + d.Owner
		if len(account) > 0 {
			key = "account:" + string(account)
		}
		out = append(out, DueDomain{d, key, kind, kind < DueLookup})
	}
	return out, rows.Err()
}

type scanFunc func(dest ...any) error

func (f scanFunc) Scan(dest ...any) error { return f(dest...) }

// OtherClaim is another owner's active or suspended claim of a domain;
// the zero value means there is none. There is at most one.
type OtherClaim struct {
	State string // DomainActive, DomainSuspended, or DomainOwnerless for somebody who may inherit the domain
	Owner string
}

func otherClaimTx(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, domain, owner string) (OtherClaim, error) {
	var c OtherClaim
	err := q.QueryRowContext(ctx, `SELECT CASE WHEN `+heirSQL("?2")+` THEN ?4 ELSE x.state END, x.owner FROM reg_domains x WHERE x.domain = ?1 AND x.owner != ?2 AND x.state != ?3`,
		domain, owner, DomainPending, DomainOwnerless).Scan(&c.State, &c.Owner)
	if errors.Is(err, sql.ErrNoRows) {
		return OtherClaim{}, nil
	}
	return c, err
}

// OtherClaim returns another owner's active or suspended claim of domain.
func (s *Store) OtherClaim(ctx context.Context, domain, owner string) (OtherClaim, error) {
	return otherClaimTx(ctx, s.db, domain, owner)
}

// TakeoverSince returns when the earliest run of checks toward taking
// domain from owner started, or 0 if no other claim is in one.
func (s *Store) TakeoverSince(ctx context.Context, domain, owner string) (int64, error) {
	var t sql.NullInt64
	err := s.rdb.QueryRowContext(ctx, `SELECT MIN(streak_first) FROM reg_domains WHERE domain = ? AND owner != ? AND streak_checks > 0`, domain, owner).Scan(&t)
	return t.Int64, err
}

// TakeoverRule is when a claim may take a domain from another owner whose
// claim is suspended, or an ownerless one (PROTOCOL.md, section 5.3).
type TakeoverRule struct {
	Checks int           // validated successful checks in a row, at least
	Span   time.Duration // from the first of them to now, at least
}

// Allows reports whether claim d has met the rule at now.
func (r TakeoverRule) Allows(d HostedDomain, now time.Time) bool {
	return d.StreakChecks >= r.Checks && d.StreakFirst > 0 && now.Sub(time.Unix(d.StreakFirst, 0)) >= r.Span
}

// DomainChange is what saving a claim changed for the addresses on the
// domain.
type DomainChange struct {
	// Closed are the previous owner's addresses, closed because the domain
	// passed to this owner, without those whose people left them for
	// another address before: they have no devices there.
	Closed   []string
	Restored []string // this owner's addresses served again
}

// DomainSave is what SaveDomain needs besides the claim.
type DomainSave struct {
	Other  OtherClaim   // another owner's active or suspended claim, as read with the claim (OtherClaim)
	Rule   TakeoverRule // when the claim may take the domain from another owner's suspended claim
	Alerts []Alert      // stored with the change
	// FastRestore marks a claim going from suspended back to active on an
	// answer that does not count. It is refused (ErrTakeoverWait) while
	// anyone else claims the domain: then the office's own checks decide,
	// so an answer that does not count drops no one's claim.
	FastRestore bool
	// Waiting, if set, is applied to the other claims of the domain when
	// the claim goes from active to suspended, as from then on their
	// checks count toward taking it over: it returns the problem each
	// shows, when it is checked next and where its takeover slots start.
	// They change in the same transaction, so no claimant sees its problem
	// change at a check.
	Waiting func() (problem string, next, anchor int64)
}

// SaveDomain stores the result of a check of claim d, which was read at
// revision d.Rev while another owner's claim was opt.Other (see
// OtherClaim), with the alerts it causes. If either changed meanwhile it
// stores nothing and returns ErrStale, so a check made from an old
// snapshot is dropped; ErrNotFound means the claim was removed. A claim
// becomes active only if no other owner's claim is active
// (ErrDomainInUse) and, if another owner's claim is suspended or this owner
// inherits the domain, only once opt.Rule allows it (ErrTakeoverWait). When
// it becomes active, the other claims are dropped, the addresses and grants
// other owners gave out on the domain are closed or void, this owner's
// closed addresses are served again, and the items waiting for the closed
// addresses expire now, so their senders get returns. The addresses on a
// domain that is inherited stay open, and are the new owner's.
func (s *Store) SaveDomain(ctx context.Context, d HostedDomain, opt DomainSave, now time.Time) (DomainChange, error) {
	other := opt.Other
	var ch DomainChange
	err := s.wtx(ctx, func(w *wtx) error {
		tx := w.tx
		ch = DomainChange{}
		var prev string
		var rev int64
		err := tx.QueryRowContext(ctx, `SELECT state, rev FROM reg_domains WHERE domain = ? AND owner = ?`, d.Domain, d.Owner).Scan(&prev, &rev)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		cur, err := otherClaimTx(ctx, tx, d.Domain, d.Owner)
		if err != nil {
			return err
		}
		if rev != d.Rev || cur != other {
			return ErrStale
		}
		if d.State == DomainActive && prev != DomainActive {
			switch other.State {
			case DomainActive:
				return ErrDomainInUse
			case DomainSuspended, DomainOwnerless:
				if !opt.Rule.Allows(d, now) {
					return ErrTakeoverWait
				}
			}
			if opt.FastRestore {
				var n int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_domains WHERE domain = ? AND owner != ?`, d.Domain, d.Owner).Scan(&n); err != nil {
					return err
				}
				if n > 0 {
					return ErrTakeoverWait
				}
			}
			if other.State == DomainOwnerless {
				if _, err := tx.ExecContext(ctx, `UPDATE reg_hosted_addresses SET owner = ? WHERE domain = ? AND owner = ?`, d.Owner, d.Domain, other.Owner); err != nil {
					return err
				}
			}
			if ch, err = w.takeOverDomain(d.Domain, d.Owner, now); err != nil {
				return err
			}
			d.StreakChecks, d.StreakFirst, d.SlotAnchor = 0, 0, 0
		}
		_, err = tx.ExecContext(ctx, `UPDATE reg_domains SET state = ?, last_verified = ?, failures = ?, problem = ?, next_check = ?,
			streak_checks = ?, streak_first = ?, others = ?, alerted = ?, alive = ?, slot_anchor = ?, neutral = ?, problem_until = ?, rev = rev + 1 WHERE domain = ? AND owner = ?`,
			d.State, d.LastVerified, d.Failures, d.Problem, d.NextCheck, d.StreakChecks, d.StreakFirst, strings.Join(d.Others, "\n"), d.Alerted,
			d.Alive, d.SlotAnchor, d.Neutral, d.ProblemUntil, d.Domain, d.Owner)
		if err != nil {
			return err
		}
		if prev == DomainActive && d.State == DomainSuspended && opt.Waiting != nil {
			owners, err := addressesTx(ctx, tx, `SELECT owner FROM reg_domains WHERE domain = ? AND owner != ?`, d.Domain, d.Owner)
			if err != nil {
				return err
			}
			for _, o := range owners {
				// The checks of whoever may inherit the domain counted
				// already, and go on.
				if c, err := otherClaimTx(ctx, tx, d.Domain, o); err != nil {
					return err
				} else if c.State == DomainOwnerless {
					continue
				}
				problem, next, anchor := opt.Waiting()
				if _, err := tx.ExecContext(ctx, `UPDATE reg_domains SET problem = ?, next_check = ?, streak_checks = 0, streak_first = 0, slot_anchor = ?, neutral = 0,
					problem_until = 0, rev = rev + 1 WHERE domain = ? AND owner = ?`, problem, next, anchor, d.Domain, o); err != nil {
					return err
				}
			}
		}
		return w.putDomainAlerts(opt.Alerts)
	})
	if err != nil {
		return DomainChange{}, err
	}
	return ch, nil
}

func addressesTx(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// takeOverDomain makes domain owner's: other claims go, the addresses
// other owners gave out on it are closed and their grants void, and
// owner's own closed addresses are served again. Routine rechecks of an
// active claim do not call it, so they leave other people's claims alone; a
// claim without an owner that is served again leaves them too, as somebody
// may be about to inherit the domain.
func (w *wtx) takeOverDomain(domain, owner string, now time.Time) (DomainChange, error) {
	ctx, tx := w.ctx, w.tx
	var ch DomainChange
	var err error
	if ch.Closed, err = addressesTx(ctx, tx, `SELECT h.address FROM reg_hosted_addresses h WHERE h.domain = ? AND h.owner != ? AND h.closed = 0
		AND NOT EXISTS (SELECT 1 FROM addresses a WHERE a.address = h.address AND a.left_at != 0
			AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.address = a.address))`, domain, owner); err != nil {
		return ch, err
	}
	if ch.Restored, err = w.reopenHosted(domain, owner); err != nil {
		return ch, err
	}
	// What waits for the addresses about to close goes now: their devices
	// may no longer fetch it, and the senders of unpicked envelopes get
	// returns with the reason closed, queued in this transaction.
	for _, a := range ch.Closed {
		if err := w.closeItems(a, now); err != nil {
			return ch, err
		}
	}
	if !isOwnerless(owner) {
		if _, err := tx.ExecContext(ctx, `DELETE FROM reg_domains WHERE domain = ? AND owner != ?`, domain, owner); err != nil {
			return ch, err
		}
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM reg_grants WHERE domain = ? AND owner != ?`, []any{domain, owner}},
		{`UPDATE reg_hosted_addresses SET closed = ? WHERE domain = ? AND owner != ? AND closed = 0`, []any{now.Unix(), domain, owner}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return ch, err
		}
	}
	return ch, nil
}

// reopenHosted serves the addresses again that owner gave out on a domain
// and that were closed while somebody else had it, and returns them. Their
// move pointers go: those answer only for closed addresses.
func (w *wtx) reopenHosted(domain, owner string) ([]string, error) {
	const closed = ` FROM reg_hosted_addresses WHERE domain = ? AND owner = ? AND closed != 0`
	addresses, err := addressesTx(w.ctx, w.tx, `SELECT address`+closed, domain, owner)
	if err != nil {
		return nil, err
	}
	for _, q := range []string{
		`DELETE FROM reg_moves WHERE address IN (SELECT address` + closed + `)`,
		`UPDATE reg_hosted_addresses SET closed = 0 WHERE domain = ? AND owner = ? AND closed != 0`,
	} {
		if _, err := w.tx.ExecContext(w.ctx, q, domain, owner); err != nil {
			return nil, err
		}
	}
	return addresses, nil
}

// DomainServed reports whether some owner's claim of domain is active.
func (s *Store) DomainServed(ctx context.Context, domain string) (bool, error) {
	var n int
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_domains WHERE domain = ? AND state = ?`, domain, DomainActive).Scan(&n)
	return n > 0, err
}

// AddressClosed returns when address was closed because its hosted domain
// passed to another owner, or the zero time if it is open or not hosted.
func (s *Store) AddressClosed(ctx context.Context, address string) (time.Time, error) {
	var closed int64
	err := s.rdb.QueryRowContext(ctx, `SELECT closed FROM reg_hosted_addresses WHERE address = ?`, address).Scan(&closed)
	if errors.Is(err, sql.ErrNoRows) || closed == 0 {
		return time.Time{}, nil
	}
	return time.Unix(closed, 0), err
}

// SaveMovePointer keeps the move pointer of a closed address, unless a
// later one is kept already. It fails with ErrNotClosed if the address is
// open, and with ErrMoveWindow if it was closed longer than window ago.
func (s *Store) SaveMovePointer(ctx context.Context, address string, pointer []byte, issued int64, window time.Duration, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var closed int64
		err := tx.QueryRowContext(ctx, `SELECT closed FROM reg_hosted_addresses WHERE address = ?`, address).Scan(&closed)
		if errors.Is(err, sql.ErrNoRows) || err == nil && closed == 0 {
			return ErrNotClosed
		}
		if err != nil {
			return err
		}
		if now.Sub(time.Unix(closed, 0)) > window {
			return ErrMoveWindow
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO reg_moves(address, pointer, issued) VALUES (?, ?, ?)
			ON CONFLICT(address) DO UPDATE SET pointer = excluded.pointer, issued = excluded.issued WHERE excluded.issued >= reg_moves.issued`,
			address, pointer, issued)
		return err
	})
}

// MovePointer returns the move pointer kept for an address closed at or
// after closedSince, or nil. For an address its person left before it was
// closed, that is the pointer they show for it.
func (s *Store) MovePointer(ctx context.Context, address string, closedSince time.Time) ([]byte, error) {
	var p []byte
	err := s.rdb.QueryRowContext(ctx, `SELECT COALESCE(
			(SELECT m.pointer FROM reg_moves m WHERE m.address = h.address),
			(SELECT l.pointer FROM address_left l WHERE l.address = h.address AND l.show != 0)
		) FROM reg_hosted_addresses h WHERE h.address = ? AND h.closed != 0 AND h.closed >= ?`, address, closedSince.Unix()).Scan(&p)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

// DeleteDomainClaim removes an owner's claim. A claim that is served or
// suspended and still has open addresses cannot be removed.
func (s *Store) DeleteDomainClaim(ctx context.Context, domain, owner string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var state string
		err := tx.QueryRowContext(ctx, `SELECT state FROM reg_domains WHERE domain = ? AND owner = ?`, domain, owner).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != DomainPending {
			n, err := openHosted(ctx, tx, domain, owner)
			if err != nil {
				return err
			}
			if n > 0 {
				return ErrDomainInUse
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM reg_grants WHERE domain = ? AND owner = ?`, domain, owner); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM reg_domains WHERE domain = ? AND owner = ?`, domain, owner)
		return err
	})
}

// HostedAddresses returns how many addresses owner gave out on a hosted
// domain and still holds. One its person left for another address does not
// count.
func (s *Store) HostedAddresses(ctx context.Context, domain, owner string) (int, error) {
	return openHosted(ctx, s.rdb, domain, owner)
}

// AddGrant stores a one-time grant for an address on a hosted domain. A
// new grant for the same address replaces the old one. At most
// maxOutstanding unexpired grants exist per domain.
func (s *Store) AddGrant(ctx context.Context, hash []byte, domain, owner, address string, expires int64, maxOutstanding int, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM reg_grants WHERE domain = ? AND (address = ? OR expires <= ?)`, domain, address, now.Unix()); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM reg_grants WHERE domain = ?`, domain).Scan(&n); err != nil {
			return err
		}
		if n >= maxOutstanding {
			return ErrDomainFull
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO reg_grants(hash, domain, address, owner, expires) VALUES (?, ?, ?, ?, ?)`, hash, domain, address, owner, expires)
		return err
	})
}

// PruneRegistration drops used challenges, grants, the operator's grants
// of names and counts of refused names past their expiry, App Attest keys
// unused for keyAge, finished rebinds older than rebindAge, the changes of
// address and places given up that count for nothing any more, and the claims
// without an owner of domains nobody has an address on.
func (s *Store) PruneRegistration(ctx context.Context, now time.Time, keyAge, rebindAge, moveAge time.Duration) error {
	for _, q := range []struct {
		sql string
		arg int64
	}{
		{`DELETE FROM reg_challenges WHERE expires <= ?`, now.Unix()},
		{`DELETE FROM reg_grants WHERE expires <= ?`, now.Unix()},
		{`DELETE FROM reg_name_refusals WHERE until <= ?`, now.Unix()},
		{`DELETE FROM reg_claim_adds WHERE until <= ?`, now.Unix()},
		{`DELETE FROM reg_name_grants WHERE expires <= ?`, now.Unix()},
		{`DELETE FROM address_changes WHERE at <= ?`, now.Add(-limitYear).Unix()},
		{`DELETE FROM reg_places_freed WHERE at <= ?1 AND back <= ?1 + 365 * 86400`, now.Add(-limitYear).Unix()},
		{`DELETE FROM reg_appattest_keys WHERE last_used < ?`, now.Add(-keyAge).Unix()},
		{`DELETE FROM reg_rebinds WHERE state != 'pending' AND MAX(active_from, cancelled_at) < ?`, now.Add(-rebindAge).Unix()},
		{`DELETE FROM reg_moves WHERE address IN (SELECT address FROM reg_hosted_addresses WHERE closed != 0 AND closed < ?)`, now.Add(-moveAge).Unix()},
	} {
		if _, err := s.execW(ctx, q.sql, q.arg); err != nil {
			return err
		}
	}
	return s.dropOwnerless(ctx)
}

// AddressDevices lists the device ids stored for an address.
func (s *Store) AddressDevices(ctx context.Context, address string) ([][]byte, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT device_id FROM devices WHERE address = ?`, address)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// AddAppAttestKey stores a newly attested App Attest key. A key is
// attested once; it fails with ErrKeyUsed if the key is known. The key is
// kept even if the request that attested it fails later, so the app can
// go on with assertions instead of attesting another key.
func (s *Store) AddAppAttestKey(ctx context.Context, keyID, publicKey []byte, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		return useProofTx(ctx, tx, Proof{AppAttest: &AppAttestUse{KeyID: keyID, PublicKey: publicKey, New: true}}, now)
	})
}

// closeItems removes the items waiting for a closed address and queues a
// return with the reason closed for each envelope no device picked up.
func (w *wtx) closeItems(address string, now time.Time) error {
	// Every kind is named, so the lookup uses the key (kind, address, id).
	rows, err := w.tx.QueryContext(w.ctx, `SELECT `+itemCols+` FROM items WHERE kind IN (?, ?, ?, ?, ?, ?, ?) AND address = ?`,
		KindEnvelope, KindReturn, KindRebind, KindDomain, KindAddress, KindDevice, KindUpload, address)
	if err != nil {
		return err
	}
	var items []itemMeta
	for rows.Next() {
		var m itemMeta
		if err := scanMeta(rows, &m); err != nil {
			rows.Close()
			return err
		}
		items = append(items, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, m := range items {
		if m.state == stateUploading {
			continue // its upload fails on commit: the address takes no new items
		}
		if err := w.drop(m); err != nil {
			return err
		}
		if m.kind == KindEnvelope && !m.acked && m.sender != "" {
			if err := w.queueReturn(m, ReasonClosed, now); err != nil {
				return err
			}
		}
	}
	return nil
}
