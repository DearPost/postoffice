package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// Key transparency state (PROTOCOL.md, section 16). The office package holds
// the logic; this file holds the SQL.

// Errors of key transparency storage.
var (
	ErrKTNotStarted = errors.New("store: key transparency log not started")
	// ErrKTHistory refuses a record version that does not continue what the
	// log holds for its address. It means the log and the records disagree,
	// which only a bug or a damaged database can cause.
	ErrKTHistory = errors.New("store: record version does not continue the log")
	// ErrKTBusy refuses a change while too many versions of the address
	// wait for the tree (section 16.6): retry after the next epoch closes.
	ErrKTBusy = errors.New("store: too many versions of this address wait for the log")
	// ErrKTFull refuses a change while every epoch the log may assign is
	// full (section 16.6): retry after the next epoch closes.
	ErrKTFull = errors.New("store: the key transparency log is full for now")
)

// querier is what both *sql.DB and *sql.Tx offer.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// KTMeta is the state of the office's log.
type KTMeta struct {
	Log        string
	VRFKey     []byte
	Generation uint64
	GenStart   int64
	Open       uint64
	Published  uint64
	Sealed     uint64
	SealedTime int64
}

// KTHead is a stored tree head.
type KTHead struct {
	Epoch  uint64
	Time   int64
	Size   uint64
	Root   []byte
	Prev   []byte
	Chain  []byte
	Sig    []byte // CBOR hybrid signature; nil after 30 days
	Cosigs []byte // CBOR array of cosignatures
}

// CosigCount returns the number of cosignatures of the head. The office
// verifies every cosignature before it stores it.
func (h KTHead) CosigCount() int {
	if h.Sig == nil || len(h.Cosigs) == 0 {
		return 0
	}
	var cs []dearpost.Cosignature
	if dearpost.Unmarshal(h.Cosigs, &cs) != nil {
		return 0
	}
	return len(cs)
}

// KTVersion is one stored leaf version.
type KTVersion struct {
	Idx        []byte
	Version    uint64
	Epoch      uint64
	RecordHash []byte
	Prev       []byte
}

// Leaf converts the version to a kt leaf.
func (v KTVersion) Leaf() kt.Leaf {
	var l kt.Leaf
	l.Version, l.Epoch = v.Version, v.Epoch
	copy(l.RecordHash[:], v.RecordHash)
	copy(l.Prev[:], v.Prev)
	return l
}

// KTInboxItem is a record version stored without admission.
type KTInboxItem struct {
	Seq     int64
	Address string
	Version uint64
}

func ktMeta(ctx context.Context, q querier) (KTMeta, error) {
	var m KTMeta
	err := q.QueryRowContext(ctx, `SELECT log, vrf_key, generation, gen_start, open, published, sealed, sealed_time FROM kt_meta WHERE id = 1`).
		Scan(&m.Log, &m.VRFKey, &m.Generation, &m.GenStart, &m.Open, &m.Published, &m.Sealed, &m.SealedTime)
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrKTNotStarted
	}
	return m, err
}

// ----- reads -----

// KTReader reads the log inside one read transaction, so that everything
// read together is consistent. Every read of the log goes through it.
type KTReader struct {
	q   querier
	mem *ktMem // the tree in memory, if any (kt_tree.go)
}

// KTRead runs fn with a reader over one read transaction.
func (s *Store) KTRead(ctx context.Context, fn func(KTReader) error) error {
	return s.readTx(ctx, func(tx *sql.Tx) error { return fn(KTReader{tx, s.kt.tree.Load()}) })
}

func (s *Store) readTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.rdb.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(tx)
}

// Meta returns the state of the log.
func (r KTReader) Meta(ctx context.Context) (KTMeta, error) { return ktMeta(ctx, r.q) }

// Head returns the stored head of an epoch, published or built.
func (r KTReader) Head(ctx context.Context, epoch uint64) (KTHead, error) {
	return ktHead(ctx, r.q, epoch)
}

// Heads returns the heads of epochs from to to.
func (r KTReader) Heads(ctx context.Context, from, to uint64) ([]KTHead, error) {
	rows, err := r.q.QueryContext(ctx, `SELECT epoch, time, size, root, prev, chain, sig, cosigs FROM kt_heads WHERE epoch >= ? AND epoch <= ? ORDER BY epoch`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KTHead
	for rows.Next() {
		var h KTHead
		if err := rows.Scan(&h.Epoch, &h.Time, &h.Size, &h.Root, &h.Prev, &h.Chain, &h.Sig, &h.Cosigs); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Update returns the stored update of an epoch.
func (r KTReader) Update(ctx context.Context, epoch uint64) ([]byte, error) {
	var data []byte
	err := r.q.QueryRowContext(ctx, `SELECT data FROM kt_updates WHERE epoch = ?`, epoch).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return data, err
}

// Tree returns the tree for package kt.
func (r KTReader) Tree() kt.Store { return ktTree{r.q} }

func ktHead(ctx context.Context, q querier, epoch uint64) (KTHead, error) {
	h := KTHead{Epoch: epoch}
	err := q.QueryRowContext(ctx, `SELECT time, size, root, prev, chain, sig, cosigs FROM kt_heads WHERE epoch = ?`, epoch).
		Scan(&h.Time, &h.Size, &h.Root, &h.Prev, &h.Chain, &h.Sig, &h.Cosigs)
	if errors.Is(err, sql.ErrNoRows) {
		return h, ErrNotFound
	}
	return h, err
}

// KTProofData is what a proof for one address is made of.
type KTProofData struct {
	Meta     KTMeta
	Head     KTHead // the head the proof is for
	Record   []byte // nil if the address does not exist
	Version  uint64 // of Record
	Leaf     *kt.Leaf
	Path     dearpost.KTPath
	Versions []KTVersion // kept versions from since or the leaf, whichever is lower, oldest first
	Sizes    []int64     // with the history: the size of the record of each of Versions, 0 where pruned
}

// Proof reads the data for a proof of address at index idx, with the kept
// versions from the leaf's or from since, whichever is lower (since 0
// means from the leaf's for a lookup). For the owner's history (history true) it also
// reads the sizes of the stored records of those versions; the records
// themselves are for RecordAt.
//
// The proof is for the latest published head, unless quorum is above 0,
// that head has fewer cosignatures and the one before has enough: then it
// is for the head before, as long as the tree still holds it, that is
// until the next build starts.
func (r KTReader) Proof(ctx context.Context, address string, idx kt.Index, since uint64, history bool, quorum int) (KTProofData, error) {
	var d KTProofData
	m, err := ktMeta(ctx, r.q)
	if err != nil {
		return d, err
	}
	d.Meta = m
	e := m.Published
	if d.Head, err = ktHead(ctx, r.q, e); err != nil {
		return d, err
	}
	if quorum > 0 && e > 0 && m.Sealed == m.Published && d.Head.CosigCount() < quorum {
		if prev, err := ktHead(ctx, r.q, e-1); err == nil && prev.CosigCount() >= quorum {
			e, d.Head = e-1, prev
		} else if err != nil && !errors.Is(err, ErrNotFound) {
			return d, err
		}
	}
	err = r.q.QueryRowContext(ctx, `SELECT record, version FROM addresses WHERE address = ?`, address).Scan(&d.Record, &d.Version)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return d, err
	}
	leaf, path, err := kt.Prove(ctx, r.treeOf(d.Head.Root), e, idx)
	if err != nil {
		return d, err
	}
	d.Leaf, d.Path = leaf, path
	var l uint64
	if leaf != nil {
		l = leaf.Version
	}
	// Version since itself gives the base of the steps back.
	from := min(since, l)
	if !history && since == 0 {
		from = l
	}
	rows, err := r.q.QueryContext(ctx, `SELECT version, epoch, record_hash, prev FROM kt_versions WHERE idx = ? AND version >= ? ORDER BY version`, idx[:], max(from, 1))
	if err != nil {
		return d, err
	}
	for rows.Next() {
		v := KTVersion{Idx: idx[:]}
		if err := rows.Scan(&v.Version, &v.Epoch, &v.RecordHash, &v.Prev); err != nil {
			rows.Close()
			return d, err
		}
		d.Versions = append(d.Versions, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return d, err
	}
	if !history {
		return d, nil
	}
	d.Sizes = make([]int64, len(d.Versions))
	for i, v := range d.Versions {
		err := r.q.QueryRowContext(ctx, `SELECT LENGTH(record) FROM record_history WHERE address = ? AND version = ?`, address, v.Version).Scan(&d.Sizes[i])
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return d, err
		}
	}
	return d, nil
}

// ----- the tree -----

// KTSealedTree returns the tree outside any transaction, for building an
// epoch: the build reads leaves and nodes of sealed epochs only, which no
// write changes while it runs.
func (s *Store) KTSealedTree() kt.Store { return ktTree{s.rdb} }

// ktTree reads the tree for package kt.
type ktTree struct{ q querier }

func (t ktTree) bound(ctx context.Context, lo, hi kt.Index, e uint64, order string) (kt.Index, bool, error) {
	var b []byte
	err := t.q.QueryRowContext(ctx, `SELECT idx FROM kt_versions WHERE idx >= ? AND idx <= ? AND epoch <= ? ORDER BY idx `+order+` LIMIT 1`, lo[:], hi[:], e).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return kt.Index{}, false, nil
	}
	if err != nil {
		return kt.Index{}, false, err
	}
	x, err := kt.IndexFrom(b)
	return x, err == nil, err
}

func (t ktTree) First(ctx context.Context, lo, hi kt.Index, e uint64) (kt.Index, bool, error) {
	return t.bound(ctx, lo, hi, e, "ASC")
}

func (t ktTree) Last(ctx context.Context, lo, hi kt.Index, e uint64) (kt.Index, bool, error) {
	return t.bound(ctx, lo, hi, e, "DESC")
}

func (t ktTree) Leaf(ctx context.Context, idx kt.Index, e uint64) (kt.Leaf, bool, error) {
	v := KTVersion{Idx: idx[:]}
	err := t.q.QueryRowContext(ctx, `SELECT version, epoch, record_hash, prev FROM kt_versions WHERE idx = ? AND epoch <= ? ORDER BY version DESC LIMIT 1`, idx[:], e).
		Scan(&v.Version, &v.Epoch, &v.RecordHash, &v.Prev)
	if errors.Is(err, sql.ErrNoRows) {
		return kt.Leaf{}, false, nil
	}
	if err != nil {
		return kt.Leaf{}, false, err
	}
	return v.Leaf(), true, nil
}

func (t ktTree) Node(ctx context.Context, key kt.NodeKey, e uint64) (kt.Hash, error) {
	k := key.Bytes()
	var epoch uint64
	var h []byte
	err := t.q.QueryRowContext(ctx, `SELECT epoch, hash FROM kt_nodes WHERE key = ?`, k).Scan(&epoch, &h)
	if err == nil && epoch > e {
		// Replaced by a build in progress or just published: the value
		// before is kept until the next build starts.
		var pe sql.NullInt64
		err = t.q.QueryRowContext(ctx, `SELECT epoch, hash FROM kt_nodes_prev WHERE key = ?`, k).Scan(&pe, &h)
		if err == nil && (!pe.Valid || uint64(pe.Int64) > e) {
			err = sql.ErrNoRows
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return kt.Hash{}, fmt.Errorf("%w: node %d missing", kt.ErrInconsistent, key.Depth)
	}
	if err != nil {
		return kt.Hash{}, err
	}
	return kt.HashFrom(h)
}

// ----- admission -----

// KTAdmission says how record versions enter the log.
type KTAdmission struct {
	// Index returns the index of an address. It runs inside the
	// transaction that stores a record and must not use the store.
	Index func(address string) kt.Index
	// PerEpoch is the most versions an epoch holds, NewPerEpoch the most
	// of them that are new addresses, so that changes of existing
	// addresses always find room.
	PerEpoch, NewPerEpoch int
	// MaxWaiting is the most versions of one address waiting for the tree,
	// for one that secures the address (RecordSecured). Other changes are
	// refused once MaxChanges wait, and devices that add themselves once
	// MaxSelfAdds do, so that a place is left for securing it.
	MaxWaiting, MaxChanges, MaxSelfAdds int
	// Ahead is the furthest epoch beyond the published one a version may
	// be assigned to (kt.AssignAhead).
	Ahead uint64
	// FormerFor is how long a device removed from an address may still
	// read its history, as long as replaced versions of a record are kept.
	FormerFor time.Duration
	// HistoryBytes is how much the replaced versions of one person's
	// records may take (roomForRecord); 0 for no limit.
	HistoryBytes int64
}

// KTSetAdmission makes every stored record version enter the log in the
// transaction that stores it. It is set once, before the store is used
// concurrently.
//
// Versions committed before the process started may not be on disk yet,
// so the first promise syncs too.
func (s *Store) KTSetAdmission(a KTAdmission) {
	s.kt.admission.Store(&a)
	s.kt.admitted.Add(1)
}

// ktState is the key transparency state of a Store.
type ktState struct {
	admission atomic.Pointer[KTAdmission]
	// Admissions counted as they run, and how many of them KTSync made
	// durable: promises of admitted versions are signed only once they
	// are on disk.
	admitted atomic.Uint64
	synced   atomic.Uint64
	tree     atomic.Pointer[ktMem] // the published tree, for proofs (kt_tree.go)
}

// durableTx runs fn in a writer transaction that is on disk when it
// returns, as anything the office or a witness signs and hands out
// afterwards must be: tx commits with synchronous=FULL, and begins only
// once every commit before it is on disk (flush.go).
func (s *Store) durableTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return s.tx(ctx, fn)
}

// KTSync makes every version admitted so far durable, if one was admitted
// since the last sync: call it before signing a promise. Record writes
// admit versions inside transactions this file does not run, so the sync
// is a durable commit after them.
func (s *Store) KTSync(ctx context.Context) error {
	n := s.kt.admitted.Load()
	if s.kt.synced.Load() >= n {
		return nil
	}
	if err := s.durableTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE kt_meta SET open = open`)
		return err
	}); err != nil {
		return err
	}
	for {
		cur := s.kt.synced.Load()
		if cur >= n || s.kt.synced.CompareAndSwap(cur, n) {
			return nil
		}
	}
}

// ktRecordAdded admits a record version stored in tx to the log, and
// remembers the devices it removes. Every write of a record version
// (CreateAddress, Register, UpdateRecord, StartRebind, CancelRebind) calls
// it right after it stores the version. If the version cannot enter the log,
// or finds no room among the versions kept, the record is not stored either.
func (s *Store) ktRecordAdded(ctx context.Context, tx *sql.Tx, address string, version uint64, record []byte, change RecordChange, now time.Time) error {
	a := s.kt.admission.Load()
	if a == nil {
		return nil // no log yet: the version waits in kt_inbox
	}
	idx := a.Index(address)
	rh := kt.RecordHashBytes(record)
	limits := *a
	switch change {
	case RecordChanged:
		limits.MaxWaiting = a.MaxChanges
	case RecordSelfAdd:
		limits.MaxWaiting = a.MaxSelfAdds
	}
	if _, err := s.ktAdmitTx(ctx, tx, address, idx[:], version, rh[:], limits); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM kt_inbox WHERE address = ? AND version = ?`, address, version); err != nil {
		return err
	}
	var next dearpost.AddressRecord
	if version < 2 || dearpost.Unmarshal(record, &next) != nil {
		return nil // the office stores only records it verified
	}
	if change != RecordSecured && a.HistoryBytes > 0 {
		if err := roomForRecord(ctx, tx, address, int64(len(record))*securing(next, now), a.HistoryBytes, a.FormerFor, now); err != nil {
			return err
		}
	}
	return ktRememberFormer(ctx, tx, address, version, next, now.Add(a.FormerFor))
}

// ktRememberFormer records the devices that version removes from the
// previous one, so that they can read the history (section 16.8).
func ktRememberFormer(ctx context.Context, tx *sql.Tx, address string, version uint64, next dearpost.AddressRecord, until time.Time) error {
	var prevData []byte
	err := tx.QueryRowContext(ctx, `SELECT record FROM record_history WHERE address = ? AND version = ?`, address, version-1).Scan(&prevData)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var prev dearpost.AddressRecord
	if dearpost.Unmarshal(prevData, &prev) != nil {
		return nil // as above
	}
	for _, d := range prev.Devices {
		if prev.IsRevoked(d.DeviceID) {
			continue
		}
		if _, ok := next.Device(d.DeviceID); ok && !next.IsRevoked(d.DeviceID) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO kt_former_devices(device_id, address, device_key, until) VALUES (?, ?, ?, ?)
			ON CONFLICT(device_id, address) DO UPDATE SET device_key = excluded.device_key, until = excluded.until`,
			d.DeviceID, address, dearpost.MustMarshal(d.DeviceKey), until.Unix()); err != nil {
			return err
		}
	}
	return nil
}

func lastVersion(ctx context.Context, q querier, idx []byte) (*KTVersion, error) {
	v := KTVersion{Idx: idx}
	err := q.QueryRowContext(ctx, `SELECT version, epoch, record_hash, prev FROM kt_versions WHERE idx = ? ORDER BY version DESC LIMIT 1`, idx).
		Scan(&v.Version, &v.Epoch, &v.RecordHash, &v.Prev)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// ktAdmitTx adds version of the address at idx to the log as its next
// version (section 16.6): to the open epoch or the one after its previous
// version, whichever is later, or to the next with room for it. It never
// assigns beyond the published epoch plus a.Ahead, and it is idempotent
// for a version already admitted with the same record hash.
func (s *Store) ktAdmitTx(ctx context.Context, tx querier, address string, idx []byte, version uint64, recordHash []byte, a KTAdmission) (KTVersion, error) {
	s.kt.admitted.Add(1) // counted before the commit, so a sync after it covers it
	m, err := ktMeta(ctx, tx)
	if err != nil {
		return KTVersion{}, err
	}
	last, err := lastVersion(ctx, tx, idx)
	if err != nil {
		return KTVersion{}, err
	}
	if last != nil && version <= last.Version {
		v := KTVersion{Idx: idx, Version: version}
		err := tx.QueryRowContext(ctx, `SELECT epoch, record_hash, prev FROM kt_versions WHERE idx = ? AND version = ?`, idx, version).Scan(&v.Epoch, &v.RecordHash, &v.Prev)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return v, fmt.Errorf("%w: version %d is below the log's %d", ErrKTHistory, version, last.Version)
		case err != nil:
			return v, err
		case !bytes.Equal(v.RecordHash, recordHash):
			return v, fmt.Errorf("%w: version %d admitted with another record", ErrKTHistory, version)
		}
		return v, nil
	}
	isNew := last == nil
	switch {
	case isNew && version != 1:
		return KTVersion{}, fmt.Errorf("%w: an address enters the log with version 1, not %d", ErrKTHistory, version)
	case !isNew && version != last.Version+1:
		return KTVersion{}, fmt.Errorf("%w: version %d follows %d", ErrKTHistory, version, last.Version)
	}
	epoch := m.Open
	var prev kt.Hash
	if !isNew {
		epoch = max(epoch, last.Epoch+1)
		prev = last.Leaf().History()
		var waiting int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM kt_versions WHERE idx = ? AND epoch > ?`, idx, m.Published).Scan(&waiting); err != nil {
			return KTVersion{}, err
		}
		if waiting >= a.MaxWaiting {
			return KTVersion{}, ErrKTBusy
		}
	}
	for ; ; epoch++ {
		if epoch > m.Published+a.Ahead {
			return KTVersion{}, ErrKTFull
		}
		var n, added int
		err := tx.QueryRowContext(ctx, `SELECT n, added FROM kt_load WHERE epoch = ?`, epoch).Scan(&n, &added)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return KTVersion{}, err
		}
		if n < a.PerEpoch && (!isNew || added < a.NewPerEpoch) {
			break
		}
	}
	newCount := 0
	if isNew {
		newCount = 1
	}
	out := KTVersion{Idx: idx, Version: version, Epoch: epoch, RecordHash: recordHash, Prev: prev[:]}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO kt_versions(idx, version, epoch, record_hash, prev) VALUES (?, ?, ?, ?, ?)`, []any{idx, version, epoch, recordHash, prev[:]}},
		{`INSERT INTO kt_queue(epoch, idx, version, address) VALUES (?, ?, ?, ?)`, []any{epoch, idx, version, address}},
		{`INSERT INTO kt_load(epoch, n, added) VALUES (?, 1, ?) ON CONFLICT(epoch) DO UPDATE SET n = n + 1, added = added + excluded.added`, []any{epoch, newCount}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return KTVersion{}, err
		}
	}
	return out, nil
}

// KTInbox returns the oldest record versions stored without admission.
func (s *Store) KTInbox(ctx context.Context, limit int) ([]KTInboxItem, error) {
	return s.ktInbox(ctx, `SELECT seq, address, version FROM kt_inbox ORDER BY seq LIMIT ?`, limit)
}

// KTInboxOf returns the versions of one address stored without admission.
func (s *Store) KTInboxOf(ctx context.Context, address string, limit int) ([]KTInboxItem, error) {
	return s.ktInbox(ctx, `SELECT seq, address, version FROM kt_inbox WHERE address = ? ORDER BY seq LIMIT ?`, address, limit)
}

func (s *Store) ktInbox(ctx context.Context, q string, args ...any) ([]KTInboxItem, error) {
	rows, err := s.rdb.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KTInboxItem
	for rows.Next() {
		var it KTInboxItem
		if err := rows.Scan(&it.Seq, &it.Address, &it.Version); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// RecordAt returns a stored version of an address record.
func (s *Store) RecordAt(ctx context.Context, address string, version uint64) ([]byte, error) {
	var rec []byte
	err := s.rdb.QueryRowContext(ctx, `SELECT record FROM record_history WHERE address = ? AND version = ?`, address, version).Scan(&rec)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return rec, err
}

// KTAdmitItem admits a version from the inbox, with the index and record
// hash the caller computed, and removes it from the inbox.
func (s *Store) KTAdmitItem(ctx context.Context, it KTInboxItem, idx, recordHash []byte) (KTVersion, error) {
	a := s.kt.admission.Load()
	if a == nil {
		return KTVersion{}, ErrKTNotStarted
	}
	var out KTVersion
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		if out, err = s.ktAdmitTx(ctx, tx, it.Address, idx, it.Version, recordHash, *a); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM kt_inbox WHERE seq = ?`, it.Seq)
		return err
	})
	return out, err
}

// KTStuck moves an inbox item that cannot enter the log to kt_stuck.
func (s *Store) KTStuck(ctx context.Context, it KTInboxItem, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO kt_stuck(address, version, found) VALUES (?, ?, ?)`, it.Address, it.Version, now.Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM kt_inbox WHERE seq = ?`, it.Seq)
		return err
	})
}

// KTStuckCount returns how many record versions could not enter the log.
func (s *Store) KTStuckCount(ctx context.Context) (int64, error) {
	var n int64
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM kt_stuck`).Scan(&n)
	return n, err
}

// KTFormerDevice returns the key of a device removed from an address less
// than the allowed time ago.
func (s *Store) KTFormerDevice(ctx context.Context, deviceID []byte, address string, now time.Time) (dearpost.HybridPublicKey, bool, error) {
	var data []byte
	var k dearpost.HybridPublicKey
	err := s.rdb.QueryRowContext(ctx, `SELECT device_key FROM kt_former_devices WHERE device_id = ? AND address = ? AND until > ?`, deviceID, address, now.Unix()).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return k, false, nil
	}
	if err != nil {
		return k, false, err
	}
	if err := dearpost.Unmarshal(data, &k); err != nil {
		return k, false, err
	}
	return k, true, nil
}

// ----- starting a generation -----

// KTGeneration describes how the log stands: the meta of a complete
// generation, or the number of a generation being seeded.
type KTGeneration struct {
	Meta    *KTMeta
	Seeding *uint64
}

// KTGenerationState returns how the log stands.
func (s *Store) KTGenerationState(ctx context.Context) (KTGeneration, error) {
	var g KTGeneration
	m, err := ktMeta(ctx, s.rdb)
	switch {
	case err == nil:
		g.Meta = &m
		return g, nil
	case !errors.Is(err, ErrKTNotStarted):
		return g, err
	}
	var gen uint64
	err = s.rdb.QueryRowContext(ctx, `SELECT generation FROM kt_seed WHERE id = 1`).Scan(&gen)
	if err == nil {
		g.Seeding = &gen
		return g, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return g, nil
	}
	return g, err
}

// KTBinding names the VRF key that key transparency in the database was
// started with: the SHA-256 of its public key, and the name of the log.
type KTBinding struct {
	VRFKeySHA256 []byte
	Log          string
}

// KTBound returns the binding of the database, and false if it has none.
func (s *Store) KTBound(ctx context.Context) (KTBinding, bool, error) {
	var b KTBinding
	err := s.rdb.QueryRowContext(ctx, `SELECT vrf_key_sha256, log FROM kt_binding WHERE id = 1`).Scan(&b.VRFKeySHA256, &b.Log)
	if errors.Is(err, sql.ErrNoRows) {
		return b, false, nil
	}
	return b, err == nil, err
}

// KTBind binds the database to a VRF key, replacing any binding.
func (s *Store) KTBind(ctx context.Context, b KTBinding) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return ktBind(ctx, tx, b) })
}

func ktBind(ctx context.Context, q querier, b KTBinding) error {
	_, err := q.ExecContext(ctx, `INSERT INTO kt_binding(id, vrf_key_sha256, log) VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET vrf_key_sha256 = excluded.vrf_key_sha256, log = excluded.log`, b.VRFKeySHA256, b.Log)
	return err
}

// KTBeginGeneration wipes the log, keeping the witness role, marks
// generation gen as being seeded, and binds the database to the VRF key
// the generation is seeded with. A crash while seeding leaves the mark,
// and seeding starts again from the wipe.
func (s *Store) KTBeginGeneration(ctx context.Context, gen uint64, b KTBinding) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, t := range []string{"kt_meta", "kt_inbox", "kt_stuck", "kt_versions", "kt_load", "kt_queue", "kt_expire", "kt_nodes", "kt_nodes_prev", "kt_heads", "kt_updates", "kt_seed"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+t); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO kt_seed(id, generation) VALUES (1, ?)`, gen); err != nil {
			return err
		}
		return ktBind(ctx, tx, b)
	})
}

// KTSeedRecord is an address that enters the tree of epoch 0.
type KTSeedRecord struct {
	Address string
	Version uint64
	Record  []byte
}

// KTSeedRecords returns up to limit addresses after the given one, in
// order.
func (s *Store) KTSeedRecords(ctx context.Context, after string, limit int) ([]KTSeedRecord, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT address, version, record FROM addresses WHERE address > ? ORDER BY address LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KTSeedRecord
	for rows.Next() {
		var r KTSeedRecord
		if err := rows.Scan(&r.Address, &r.Version, &r.Record); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// KTSeedVersions stores leaves of epoch 0.
func (s *Store) KTSeedVersions(ctx context.Context, vs []KTVersion) error {
	zero := make([]byte, 32)
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, v := range vs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO kt_versions(idx, version, epoch, record_hash, prev) VALUES (?, ?, 0, ?, ?)`, v.Idx, v.Version, v.RecordHash, zero); err != nil {
				return err
			}
		}
		return nil
	})
}

// KTSeedLeaves returns up to limit leaves of epoch 0 with indexes above
// after (nil for the first), in index order.
func (s *Store) KTSeedLeaves(ctx context.Context, after []byte, limit int) ([]KTVersion, error) {
	if after == nil {
		after = []byte{}
	}
	rows, err := s.rdb.QueryContext(ctx, `SELECT idx, version, epoch, record_hash, prev FROM kt_versions WHERE idx > ? ORDER BY idx LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KTVersion
	for rows.Next() {
		var v KTVersion
		if err := rows.Scan(&v.Idx, &v.Version, &v.Epoch, &v.RecordHash, &v.Prev); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// KTSeedNodes stores branching nodes of the tree of epoch 0.
func (s *Store) KTSeedNodes(ctx context.Context, nodes []kt.NodeWrite) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, w := range nodes {
			if _, err := tx.ExecContext(ctx, `INSERT INTO kt_nodes(key, epoch, hash) VALUES (?, 0, ?)`, w.Key.Bytes(), w.Hash[:]); err != nil {
				return err
			}
		}
		return nil
	})
}

// KTStart completes generation m.Generation with its signed head of epoch
// 0, after its leaves and nodes are stored.
func (s *Store) KTStart(ctx context.Context, m KTMeta, genesis KTHead) error {
	return s.durableTx(ctx, func(tx *sql.Tx) error {
		if _, err := ktMeta(ctx, tx); err == nil {
			return errors.New("store: key transparency log already started")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO kt_meta(id, log, vrf_key, generation, gen_start, open, published, sealed, sealed_time) VALUES (1, ?, ?, ?, ?, 1, 0, 0, ?)`,
			m.Log, m.VRFKey, m.Generation, genesis.Time, genesis.Time); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM kt_seed`); err != nil {
			return err
		}
		return insertHead(ctx, tx, genesis)
	})
}

// KTResign replaces the log's own signatures that are kept, after a change
// of the domain key that the old one signed (PROTOCOL.md, section 16.12):
// head signs a stored head again, and update one in its encoded update.
// Nothing else of the log changes.
func (s *Store) KTResign(ctx context.Context, head func(KTMeta, KTHead) ([]byte, error), update func([]byte) ([]byte, error)) error {
	return s.durableTx(ctx, func(tx *sql.Tx) error {
		m, err := ktMeta(ctx, tx)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT epoch, time, size, root, prev, chain FROM kt_heads WHERE sig IS NOT NULL`)
		if err != nil {
			return err
		}
		var heads []KTHead
		for rows.Next() {
			var h KTHead
			if err := rows.Scan(&h.Epoch, &h.Time, &h.Size, &h.Root, &h.Prev, &h.Chain); err != nil {
				rows.Close()
				return err
			}
			heads = append(heads, h)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, h := range heads {
			sig, err := head(m, h)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE kt_heads SET sig = ? WHERE epoch = ?`, sig, h.Epoch); err != nil {
				return err
			}
		}
		// One at a time: an update may take megabytes.
		for epoch := int64(-1); ; {
			var data []byte
			err := tx.QueryRowContext(ctx, `SELECT epoch, data FROM kt_updates WHERE epoch > ? ORDER BY epoch LIMIT 1`, epoch).Scan(&epoch, &data)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if data, err = update(data); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE kt_updates SET data = ? WHERE epoch = ?`, data, epoch); err != nil {
				return err
			}
		}
	})
}

func insertHead(ctx context.Context, q querier, h KTHead) error {
	_, err := q.ExecContext(ctx, `INSERT INTO kt_heads(epoch, time, size, root, prev, chain, sig, cosigs) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		h.Epoch, h.Time, h.Size, h.Root, h.Prev, h.Chain, h.Sig, h.Cosigs)
	return err
}

// ----- closing an epoch -----

// KTSeal closes epoch e for new versions, fixing the time of its head. It
// does nothing if e is already sealed.
func (s *Store) KTSeal(ctx context.Context, e uint64, now int64) (KTMeta, error) {
	var m KTMeta
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		if m, err = ktMeta(ctx, tx); err != nil {
			return err
		}
		if m.Sealed >= e {
			return nil
		}
		if m.Published+1 != e || m.Sealed+1 != e {
			return fmt.Errorf("store: cannot seal epoch %d after %d", e, m.Published)
		}
		m.Sealed, m.SealedTime, m.Open = e, now, max(m.Open, e+1)
		_, err = tx.ExecContext(ctx, `UPDATE kt_meta SET sealed = ?, sealed_time = ?, open = ? WHERE id = 1`, m.Sealed, m.SealedTime, m.Open)
		return err
	})
	return m, err
}

// KTResetBuild undoes the node writes of an interrupted build of epoch e
// and forgets the values that earlier, published builds replaced.
func (s *Store) KTResetBuild(ctx context.Context, e uint64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM kt_nodes WHERE key IN (SELECT key FROM kt_nodes_prev WHERE build = ? AND hash IS NULL)`,
			`UPDATE kt_nodes SET epoch = p.epoch, hash = p.hash FROM (SELECT key, epoch, hash FROM kt_nodes_prev WHERE build = ? AND hash IS NOT NULL) AS p WHERE kt_nodes.key = p.key`,
		} {
			if _, err := tx.ExecContext(ctx, q, e); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM kt_nodes_prev`)
		return err
	})
}

// KTChanges returns the versions assigned to epoch e, sorted by index.
func (s *Store) KTChanges(ctx context.Context, e uint64) ([]KTVersion, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT v.idx, v.version, v.epoch, v.record_hash, v.prev FROM kt_queue q JOIN kt_versions v ON v.idx = q.idx AND v.version = q.version WHERE q.epoch = ? ORDER BY q.idx`, e)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KTVersion
	for rows.Next() {
		var v KTVersion
		if err := rows.Scan(&v.Idx, &v.Version, &v.Epoch, &v.RecordHash, &v.Prev); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// KTWriteNodes stores the branching nodes of a build of epoch e, in
// transactions of at most chunk nodes, keeping the values they replace.
func (s *Store) KTWriteNodes(ctx context.Context, e uint64, nodes []kt.NodeWrite, chunk int) error {
	for len(nodes) > 0 {
		n := min(chunk, len(nodes))
		part := nodes[:n]
		nodes = nodes[n:]
		err := s.tx(ctx, func(tx *sql.Tx) error {
			for _, w := range part {
				k := w.Key.Bytes()
				res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO kt_nodes_prev(key, build, epoch, hash) SELECT key, ?, epoch, hash FROM kt_nodes WHERE key = ?`, e, k)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO kt_nodes_prev(key, build) VALUES (?, ?)`, k, e); err != nil {
						return err
					}
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO kt_nodes(key, epoch, hash) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET epoch = excluded.epoch, hash = excluded.hash`, k, e, w.Hash[:]); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// KTStoreHead stores the signed head of a built epoch with its update,
// durably: the head goes to witnesses and clients next, and the seal and
// tree it rests on were committed before it.
func (s *Store) KTStoreHead(ctx context.Context, h KTHead, update []byte) error {
	return s.durableTx(ctx, func(tx *sql.Tx) error {
		if err := insertHead(ctx, tx, h); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO kt_updates(epoch, data) VALUES (?, ?)`, h.Epoch, update)
		return err
	})
}

// KTSetCosigs replaces the cosignatures of a head.
func (s *Store) KTSetCosigs(ctx context.Context, epoch uint64, cosigs []byte) error {
	_, err := s.execW(ctx, `UPDATE kt_heads SET cosigs = ? WHERE epoch = ? AND sig IS NOT NULL`, cosigs, epoch)
	return err
}

// KTPublish publishes epoch e. superseded are the versions its changes
// replaced; they are deleted once epoch e + keep is published. Their
// records are kept 30 days from the time of the head of epoch e, when the
// versions that replaced them entered the tree (PROTOCOL.md 16.8): a
// device that was away judges by that time what the office may drop.
func (s *Store) KTPublish(ctx context.Context, e uint64, superseded []KTVersion, keep uint64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE kt_meta SET published = ? WHERE id = 1 AND published = ? AND sealed = ?`, e, e-1, e)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("store: epoch %d is not the one being closed", e)
		}
		for _, v := range superseded {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO kt_expire(due, idx, version) VALUES (?, ?, ?)`, e+keep, v.Idx, v.Version); err != nil {
				return err
			}
		}
		var t int64
		if err := tx.QueryRowContext(ctx, `SELECT time FROM kt_heads WHERE epoch = ?`, e).Scan(&t); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE record_history SET superseded = MAX(COALESCE(superseded, ?1), ?1)
			WHERE rowid IN (SELECT h.rowid FROM kt_queue q JOIN record_history h ON h.address = q.address AND h.version = q.version - 1
			WHERE q.epoch = ?2)`, t, e); err != nil {
			return err
		}
		for _, q := range []string{`DELETE FROM kt_queue WHERE epoch = ?`, `DELETE FROM kt_load WHERE epoch = ?`} {
			if _, err := tx.ExecContext(ctx, q, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// KTPrune deletes, in one transaction, up to limit superseded versions due
// by epoch published, and once there are none left, updates older than
// keepUpdates epochs, head signatures older than keepSigs epochs and former
// devices whose time is over. It reports whether superseded versions are
// left, so that the caller prunes again.
func (s *Store) KTPrune(ctx context.Context, published, keepUpdates, keepSigs uint64, limit int, now time.Time) (more bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT due, idx, version FROM kt_expire WHERE due <= ? ORDER BY due LIMIT ?`, published, limit+1)
		if err != nil {
			return err
		}
		type exp struct {
			due     uint64
			idx     []byte
			version uint64
		}
		var gone []exp
		for rows.Next() {
			var x exp
			if err := rows.Scan(&x.due, &x.idx, &x.version); err != nil {
				rows.Close()
				return err
			}
			gone = append(gone, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(gone) > limit {
			gone, more = gone[:limit], true
		}
		for _, x := range gone {
			if _, err := tx.ExecContext(ctx, `DELETE FROM kt_versions WHERE idx = ? AND version = ?`, x.idx, x.version); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM kt_expire WHERE due = ? AND idx = ? AND version = ?`, x.due, x.idx, x.version); err != nil {
				return err
			}
		}
		if more {
			return nil
		}
		if published > keepUpdates {
			if _, err := tx.ExecContext(ctx, `DELETE FROM kt_updates WHERE epoch < ?`, published-keepUpdates); err != nil {
				return err
			}
		}
		if published > keepSigs {
			if _, err := tx.ExecContext(ctx, `UPDATE kt_heads SET sig = NULL, cosigs = NULL WHERE epoch < ? AND sig IS NOT NULL`, published-keepSigs); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM kt_former_devices WHERE until <= ?`, now.Unix())
		return err
	})
	return more, err
}

// ----- witness role -----

// KTWitnessState is what a witness keeps about one log.
type KTWitnessState struct {
	Head         []byte // CBOR signed head: the last accepted, maybe unsigned across a gap
	Signed       []byte // CBOR signed head: the last accepted that the log signed
	StalledEpoch *uint64
	StalledSince int64
	// StalledLast and StalledAhead are the heads around the stall, CBOR
	// signed heads as the log signed them, or nil.
	StalledLast, StalledAhead []byte
}

// KTWitnessed returns the state of a log this office witnesses.
func (s *Store) KTWitnessed(ctx context.Context, log string) (KTWitnessState, error) {
	var st KTWitnessState
	var se, ss sql.NullInt64
	err := s.rdb.QueryRowContext(ctx, `SELECT head, signed, stalled_epoch, stalled_since, stalled_last, stalled_ahead FROM kt_witnessed WHERE log = ?`, log).
		Scan(&st.Head, &st.Signed, &se, &ss, &st.StalledLast, &st.StalledAhead)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrNotFound
	}
	if se.Valid {
		e := uint64(se.Int64)
		st.StalledEpoch, st.StalledSince = &e, ss.Int64
	}
	return st, err
}

// KTWitnessAccept records a head accepted for a log and clears a stall.
// signed is the head as the log signed it, nil for a head accepted across
// a gap: such a head is never cosigned. Chains older than keep epochs are
// dropped. With anew, the log's history is forgotten first, which its first
// head of a new generation replaces.
func (s *Store) KTWitnessAccept(ctx context.Context, log string, epoch, headTime uint64, head, signed, chain, sig []byte, keep uint64, now int64, anew *KTWitnessAnew) error {
	// Durable before the witness cosigns: a witness that forgot a head it
	// cosigned could cosign another one of the same epoch.
	return s.durableTx(ctx, func(tx *sql.Tx) error {
		if anew != nil {
			if err := anew.forget(ctx, tx, log); err != nil {
				return err
			}
		}
		if signed != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO kt_witnessed(log, head, signed, updated) VALUES (?, ?, ?, ?)
				ON CONFLICT(log) DO UPDATE SET head = excluded.head, signed = excluded.signed, updated = excluded.updated,
					stalled_epoch = NULL, stalled_since = NULL, stalled_last = NULL, stalled_ahead = NULL`,
				log, head, signed, now); err != nil {
				return err
			}
		} else {
			res, err := tx.ExecContext(ctx, `UPDATE kt_witnessed SET head = ?, updated = ? WHERE log = ?`, head, now, log)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errors.New("store: a log is first accepted with a signed head")
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO kt_witness_chains(log, epoch, chain, time, sig, audited) VALUES (?, ?, ?, ?, ?, ?)`, log, epoch, chain, headTime, sig, signed != nil); err != nil {
			return err
		}
		if epoch > keep {
			if _, err := tx.ExecContext(ctx, `DELETE FROM kt_witness_chains WHERE log = ? AND epoch < ?`, log, epoch-keep); err != nil {
				return err
			}
		}
		return nil
	})
}

// KTWitnessStall records that a log withheld the update of an epoch, with
// the heads around it as the log signed them (CBOR signed heads, or nil).
func (s *Store) KTWitnessStall(ctx context.Context, log string, epoch uint64, now int64, last, ahead []byte) error {
	_, err := s.execW(ctx, `UPDATE kt_witnessed SET stalled_epoch = ?, stalled_since = ?, stalled_last = ?, stalled_ahead = ? WHERE log = ? AND stalled_epoch IS NULL`,
		epoch, now, last, ahead, log)
	return err
}

// KTWitnessRestart is a generation a log started while the witness held
// it stalled.
type KTWitnessRestart struct {
	Gen                       uint64
	StalledEpoch              uint64
	StalledSince              int64
	StalledLast, StalledAhead []byte // as in KTWitnessState
	Started                   int64
}

// KTWitnessAnew is a log's start of a new generation. If the log was
// stalled, Restart records that, and is kept for KeepFor seconds.
type KTWitnessAnew struct {
	Restart *KTWitnessRestart
	KeepFor int64
}

// forget deletes a log's history of the generation before.
func (a *KTWitnessAnew) forget(ctx context.Context, tx *sql.Tx, log string) error {
	for _, q := range []string{`DELETE FROM kt_witnessed WHERE log = ?`, `DELETE FROM kt_witness_chains WHERE log = ?`} {
		if _, err := tx.ExecContext(ctx, q, log); err != nil {
			return err
		}
	}
	r := a.Restart
	if r == nil {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO kt_witness_restarts(log, gen, stalled_epoch, stalled_since, stalled_last, stalled_ahead, started) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		log, r.Gen, r.StalledEpoch, r.StalledSince, r.StalledLast, r.StalledAhead, r.Started); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM kt_witness_restarts WHERE started < ?`, r.Started-a.KeepFor)
	return err
}

// KTWitnessRestarts returns the newest restarts of a log, at most limit.
func (s *Store) KTWitnessRestarts(ctx context.Context, log string, limit int) ([]KTWitnessRestart, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT gen, stalled_epoch, stalled_since, stalled_last, stalled_ahead, started FROM kt_witness_restarts WHERE log = ? ORDER BY gen DESC LIMIT ?`, log, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KTWitnessRestart
	for rows.Next() {
		var r KTWitnessRestart
		if err := rows.Scan(&r.Gen, &r.StalledEpoch, &r.StalledSince, &r.StalledLast, &r.StalledAhead, &r.Started); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// KTWitnessPruneRestarts deletes restarts recorded before a time.
func (s *Store) KTWitnessPruneRestarts(ctx context.Context, before int64) error {
	_, err := s.execW(ctx, `DELETE FROM kt_witness_restarts WHERE started < ?`, before)
	return err
}

// KTWitnessRestartCount returns how many restarts of stalled logs are on
// record.
func (s *Store) KTWitnessRestartCount(ctx context.Context) (int64, error) {
	var n int64
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM kt_witness_restarts`).Scan(&n)
	return n, err
}

// KTWitnessStalledCount returns how many witnessed logs are stalled.
func (s *Store) KTWitnessStalledCount(ctx context.Context) (int64, error) {
	var n int64
	err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM kt_witnessed WHERE stalled_epoch IS NOT NULL`).Scan(&n)
	return n, err
}

// KTWitnessedHead is what a witness keeps of a head it accepted.
type KTWitnessedHead struct {
	Chain   []byte
	Time    uint64
	Sig     []byte // the log's signature; nil for a head accepted across a gap
	Audited bool   // false for a head accepted across a gap, never cosigned
}

// KTWitnessChain returns what the witness keeps of an accepted head.
func (s *Store) KTWitnessChain(ctx context.Context, log string, epoch uint64) (KTWitnessedHead, error) {
	var h KTWitnessedHead
	err := s.rdb.QueryRowContext(ctx, `SELECT chain, time, sig, audited FROM kt_witness_chains WHERE log = ? AND epoch = ?`, log, epoch).Scan(&h.Chain, &h.Time, &h.Sig, &h.Audited)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return h, err
}

// KTWitnessEvidence keeps evidence of misbehaviour of a log at an epoch.
// Evidence older than keepFor seconds is dropped.
func (s *Store) KTWitnessEvidence(ctx context.Context, log string, epoch uint64, evidence []byte, now, keepFor int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO kt_witness_evidence(log, epoch, evidence, found) VALUES (?, ?, ?, ?)`, log, epoch, evidence, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM kt_witness_evidence WHERE found < ?`, now-keepFor)
		return err
	})
}

// KTWitnessEvidenceOf returns the evidence on record for a log, newest
// first, at most limit.
func (s *Store) KTWitnessEvidenceOf(ctx context.Context, log string, limit int) ([][]byte, error) {
	rows, err := s.rdb.QueryContext(ctx, `SELECT evidence FROM kt_witness_evidence WHERE log = ? ORDER BY found DESC, epoch DESC LIMIT ?`, log, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var e []byte
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
