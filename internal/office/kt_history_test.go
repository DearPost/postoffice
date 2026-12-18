package office

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
)

// A record version replaced while the log did not publish is kept 30 days
// from the time its successor entered the tree, not from when the
// successor was stored, so a device away that long can still check it
// (section 16.8).
func TestKTSupersededAtTreeTime(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	addDevice(t, alice, w.clk.Now()) // version 2, stored now
	stored := w.clk.Now()
	w.clk.Advance(72 * time.Hour) // the log does not publish meanwhile
	w.epoch()
	m := w.meta("a.test")
	entered := time.Unix(w.head("a.test", m.Published).Time, 0)
	if entered.Sub(stored) < 72*time.Hour {
		t.Fatalf("version 2 entered the tree at %s, stored at %s", entered, stored)
	}
	superseded := func() int64 {
		t.Helper()
		var s int64
		if err := w.db("a.test").QueryRow(`SELECT superseded FROM record_history WHERE address = 'alice@a.test' AND version = 1`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := superseded(); s != entered.Unix() {
		t.Fatalf("version 1 superseded at %d, version 2 entered the tree at %d", s, entered.Unix())
	}
	o := w.offices["a.test"]
	if err := o.store.PruneHistory(ctx, stored.Add(31*24*time.Hour).Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.store.RecordAt(ctx, "alice@a.test", 1); err != nil {
		t.Fatalf("version 1 pruned 31 days after version 2 was stored: %v", err)
	}
	if err := o.store.PruneHistory(ctx, entered.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := o.store.RecordAt(ctx, "alice@a.test", 1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("version 1 kept 30 days after version 2 entered the tree: %v", err)
	}
}
