package office

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// TestKTTreeInMemory checks that proofs from the tree in memory are those
// of the database: for old, new, changed, waiting and missing addresses,
// while many new addresses wait, during a build, after epochs without
// changes and after a restart. At last the nodes in the database are
// deleted, which only a proof from the database notices.
func TestKTTreeInMemory(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	name := func(i int) string { return fmt.Sprintf("user%05d@a.test", i) }
	versions := map[int]uint64{}
	add := func(from, to int) {
		t.Helper()
		for i := from; i < to; i++ {
			if err := w.offices["a.test"].store.CreateAddress(ctx, name(i), dearpost.RandomBytes(32), dearpost.RandomBytes(100), dearpost.RandomBytes(dearpost.DeviceIDSize), w.clk.Now()); err != nil {
				t.Fatal(err)
			}
			versions[i] = 1
		}
	}
	proof := func(i int) (store.KTProofData, error) {
		o := w.offices["a.test"]
		idx, _ := kt.ProveIndex(o.kt.vrf, name(i))
		var d store.KTProofData
		err := o.store.KTRead(ctx, func(r store.KTReader) error {
			var err error
			d, err = r.Proof(ctx, name(i), idx, 0, false, 0)
			return err
		})
		return d, err
	}
	// check compares the proofs of the first n addresses, of which the
	// first published are in the tree.
	check := func(what string, published, n int) {
		t.Helper()
		o := w.offices["a.test"]
		for i := 0; i < n; i++ {
			d, err := proof(i)
			if err != nil {
				t.Fatalf("%s: proof of %s: %v", what, name(i), err)
			}
			if (d.Leaf != nil) != (i < published) {
				t.Fatalf("%s: %s in the tree: %v", what, name(i), d.Leaf != nil)
			}
			idx, _ := kt.ProveIndex(o.kt.vrf, name(i))
			leaf, path, err := kt.Prove(ctx, o.store.KTSealedTree(), d.Head.Epoch, idx)
			if err != nil {
				t.Fatalf("%s: from the database: %v", what, err)
			}
			if !reflect.DeepEqual(leaf, d.Leaf) || !reflect.DeepEqual(path, d.Path) {
				t.Fatalf("%s: another proof of %s from memory", what, name(i))
			}
			var h kt.Hash
			if leaf != nil {
				h = leaf.Hash(idx)
			}
			if root, err := kt.PathRoot(idx, h, d.Path); err != nil || string(root[:]) != string(d.Head.Root) {
				t.Fatalf("%s: the proof of %s does not lead to the root: %v", what, name(i), err)
			}
		}
	}
	closeEpoch := func() {
		t.Helper()
		if err := w.offices["a.test"].kt.closeEpoch(ctx); err != nil {
			t.Fatal(err)
		}
	}

	check("empty tree", 0, 3)
	for _, n := range []int{1, 2, 3, 40, 300} {
		from := len(versions)
		add(from, n)
		check(fmt.Sprintf("%d waiting", n-from), from, n+3)
		closeEpoch()
		check(fmt.Sprintf("%d published", n), n, n+3)
	}
	for i := 0; i < 300; i += 7 {
		if err := w.offices["a.test"].store.UpdateRecord(ctx, name(i), versions[i], versions[i]+1, dearpost.RandomBytes(100), nil, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		versions[i]++
	}
	check("changes waiting", 300, 303)
	closeEpoch()
	check("changes published", 300, 303)
	closeEpoch()
	check("an epoch without changes", 300, 303)

	// A build that was interrupted after its nodes were written.
	add(300, 600)
	o := w.offices["a.test"]
	m := w.meta("a.test")
	m, err := o.store.KTSeal(ctx, m.Published+1, w.clk.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.kt.build(ctx, m, m.Sealed); err != nil {
		t.Fatal(err)
	}
	check("during a build", 300, 603)
	if err := w.restart("a.test", "", nil); err != nil {
		t.Fatal(err)
	}
	o = w.offices["a.test"]
	if err := o.store.KTLoadTree(ctx); err != nil {
		t.Fatal(err)
	}
	check("after a restart during a build", 300, 603)
	closeEpoch()
	check("after the build", 600, 603)
	if err := w.restart("a.test", "", nil); err != nil {
		t.Fatal(err)
	}
	o = w.offices["a.test"]

	db := w.db("a.test")
	if _, err := db.Exec(`CREATE TABLE kept AS SELECT * FROM kt_nodes`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM kt_nodes`); err != nil {
		t.Fatal(err)
	}
	if _, err := proof(1); err == nil {
		t.Fatal("a proof from the database without its nodes")
	}
	// A tree that does not give the published root never serves.
	if err := o.store.KTLoadTree(ctx); err == nil {
		t.Fatal("loaded a tree without its nodes")
	}
	if _, err := db.Exec(`INSERT INTO kt_nodes SELECT * FROM kept`); err != nil {
		t.Fatal(err)
	}
	if err := o.store.KTLoadTree(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM kt_nodes`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 603; i++ {
		if _, err := proof(i); err != nil {
			t.Fatalf("a proof from memory needs the nodes of the database: %v", err)
		}
	}
}
