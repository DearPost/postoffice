package office

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestKTStorage measures what the log keeps per address (section 16.13):
// it starts a generation over N addresses, then changes a share of them
// in one epoch, and reports the bytes of each key transparency table as
// SQLite stores them. N is 5000, or DEARPOST_KT_STORAGE_N.
func TestKTStorage(t *testing.T) {
	n := 5000
	if testing.Short() {
		n = 1000
	}
	if v, err := strconv.Atoi(os.Getenv("DEARPOST_KT_STORAGE_N")); err == nil && v > 0 {
		n = v
	}
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	db := w.db("a.test")
	// Addresses as an older office kept them, before its log started.
	rec := make([]byte, 3000) // about the size of a record with one device
	start := time.Now()
	for i := 0; i < n; {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 10000 && i < n; j, i = j+1, i+1 {
			if _, err := tx.Exec(`INSERT INTO addresses(address, version, record, created) VALUES (?, 1, ?, 0)`, fmt.Sprintf("user%08d@a.test", i), rec); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	seeded := time.Since(start)
	o := w.offices["a.test"]
	if h := w.head("a.test", 0); h.Size != uint64(n) {
		t.Fatalf("generation 1 holds %d addresses", h.Size)
	}
	sizes := func() map[string]int64 {
		db, err := sql.Open("sqlite", "file:"+w.dirs["a.test"]+"/postoffice.db?mode=ro&_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		rows, err := db.Query(`SELECT name, SUM(pgsize) FROM dbstat WHERE name LIKE 'kt%' OR name LIKE 'sqlite_autoindex_kt%' GROUP BY name`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]int64{}
		for rows.Next() {
			var name string
			var size int64
			if err := rows.Scan(&name, &size); err != nil {
				t.Fatal(err)
			}
			out[name] = size
		}
		return out
	}
	s0 := sizes()
	t.Logf("%d addresses seeded in %s", n, seeded.Round(time.Millisecond))
	t.Logf("per address: kt_versions %d B, kt_nodes %d B", s0["kt_versions"]/int64(n), s0["kt_nodes"]/int64(n))

	// One epoch in which 1% of the addresses change.
	changed := max(1, n/100)
	w.clk.Advance(time.Minute)
	for i := 0; i < changed; i++ {
		a := fmt.Sprintf("user%08d@a.test", i*(n/changed))
		if err := o.store.UpdateRecord(ctx, a, 1, 2, rec, nil, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	w.epoch("a.test")
	s1 := sizes()
	t.Logf("%d changes in one epoch: update %d B per change, kt_versions +%d B per change, kt_nodes_prev %d B",
		changed, s1["kt_updates"]/int64(changed), (s1["kt_versions"]-s0["kt_versions"])/int64(changed), s1["kt_nodes_prev"])
	var head int64
	for _, name := range []string{"kt_heads", "kt_heads_signed"} {
		head += s1[name]
	}
	t.Logf("heads: %d B for 2 epochs (pages of at least 4 KiB)", head)
}
