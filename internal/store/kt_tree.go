package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"

	"github.com/DearPost/protocol/go/kt"
)

// ktMem holds the shape of a published tree in memory: the indexes of its
// leaves and its branching nodes. A proof looks at a few dozen of them, and
// in the database each is a query, which with many new addresses waiting
// for their epoch walks past all of them. It takes about 130 bytes an
// address and never changes once it is loaded.
type ktMem struct {
	root  kt.Hash // names the tree: another tree has another root
	idx   []kt.Index
	nodes map[kt.NodeKey]kt.Hash
}

// ktMemTree is the tree of m for package kt. Its leaves are read from the
// database.
type ktMemTree struct {
	m  *ktMem
	db ktTree
}

func (t ktMemTree) First(_ context.Context, lo, hi kt.Index, _ uint64) (kt.Index, bool, error) {
	x := t.m.idx
	i := sort.Search(len(x), func(i int) bool { return bytes.Compare(x[i][:], lo[:]) >= 0 })
	if i == len(x) || bytes.Compare(x[i][:], hi[:]) > 0 {
		return kt.Index{}, false, nil
	}
	return x[i], true, nil
}

func (t ktMemTree) Last(_ context.Context, lo, hi kt.Index, _ uint64) (kt.Index, bool, error) {
	x := t.m.idx
	i := sort.Search(len(x), func(i int) bool { return bytes.Compare(x[i][:], hi[:]) > 0 })
	if i == 0 || bytes.Compare(x[i-1][:], lo[:]) < 0 {
		return kt.Index{}, false, nil
	}
	return x[i-1], true, nil
}

func (t ktMemTree) Leaf(ctx context.Context, idx kt.Index, e uint64) (kt.Leaf, bool, error) {
	return t.db.Leaf(ctx, idx, e)
}

func (t ktMemTree) Node(_ context.Context, key kt.NodeKey, _ uint64) (kt.Hash, error) {
	h, ok := t.m.nodes[key]
	if !ok {
		return kt.Hash{}, fmt.Errorf("%w: node %d missing in memory", kt.ErrInconsistent, key.Depth)
	}
	return h, nil
}

// treeOf returns the tree with the given root: the one in memory if it has
// that root, else the database.
func (r KTReader) treeOf(root []byte) kt.Store {
	db := ktTree{r.q}
	if m := r.mem; m != nil && bytes.Equal(m.root[:], root) {
		return ktMemTree{m, db}
	}
	return db
}

// KTLoadTree reads the published tree into memory, for proofs, unless it is
// there. Until it is, and while an epoch that was sealed waits to be
// published, proofs of a newer tree than the one in memory read the
// database: slower, but the same.
func (s *Store) KTLoadTree(ctx context.Context) error {
	return s.readTx(ctx, func(tx *sql.Tx) error {
		meta, err := ktMeta(ctx, tx)
		if errors.Is(err, ErrKTNotStarted) || err == nil && meta.Sealed != meta.Published {
			return nil // no tree, or its nodes may be partly those of the next
		}
		if err != nil {
			return err
		}
		head, err := ktHead(ctx, tx, meta.Published)
		if err != nil {
			return err
		}
		if m := s.kt.tree.Load(); m != nil && bytes.Equal(m.root[:], head.Root) {
			return nil
		}
		s.kt.tree.Store(nil) // not two of them at once
		m := &ktMem{idx: make([]kt.Index, 0, head.Size), nodes: make(map[kt.NodeKey]kt.Hash, head.Size)}
		if m.root, err = kt.HashFrom(head.Root); err != nil {
			return err
		}
		if err := scanPairs(ctx, tx, func(idx, _ []byte) error {
			x, err := kt.IndexFrom(idx)
			if n := len(m.idx); n == 0 || m.idx[n-1] != x { // not its older versions
				m.idx = append(m.idx, x)
			}
			return err
		}, `SELECT idx, NULL FROM kt_versions WHERE epoch <= ? ORDER BY idx`, meta.Published); err != nil {
			return err
		}
		if err := scanPairs(ctx, tx, func(key, hash []byte) error {
			h, err := kt.HashFrom(hash)
			if err != nil || len(key) == 0 || len(key) > 1+len(kt.Index{}) {
				return errors.Join(err, fmt.Errorf("%w: node", kt.ErrInconsistent))
			}
			k := kt.NodeKey{Depth: key[0]}
			copy(k.Prefix[:], key[1:])
			m.nodes[k] = h
			return nil
		}, `SELECT key, hash FROM kt_nodes`); err != nil {
			return err
		}
		root, err := kt.Root(ctx, ktMemTree{m, ktTree{tx}}, meta.Published)
		if err != nil {
			return err
		}
		if root != m.root || uint64(len(m.idx)) != head.Size {
			return fmt.Errorf("%w: the stored tree does not give the published root", kt.ErrInconsistent)
		}
		s.kt.tree.Store(m)
		return nil
	})
}

// scanPairs calls fn with the two blobs of each row; they are valid only
// during the call.
func scanPairs(ctx context.Context, q querier, fn func(a, b []byte) error, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a, b sql.RawBytes
		if err := rows.Scan(&a, &b); err != nil {
			return err
		}
		if err := fn(a, b); err != nil {
			return err
		}
	}
	return rows.Err()
}
