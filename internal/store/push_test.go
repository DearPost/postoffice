package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func openPushTest(t *testing.T) *Store {
	t.Helper()
	s, _, _ := openTest(t)
	return s
}

var t0 = time.Unix(1_800_000_000, 0)

func addDevice(t *testing.T, s *Store, address string, id []byte) {
	t.Helper()
	if err := s.CreateAddress(context.Background(), address, []byte("hash:"+address), []byte("record"), id, t0); err != nil {
		t.Fatal(err)
	}
}

func putItem(t *testing.T, s *Store, id string, address string, devices ...[]byte) {
	t.Helper()
	// The body names the envelope (repeats.go): one body per item.
	err := s.PutItem(context.Background(), Item{Kind: "envelope", ID: []byte(id), Address: address, Sender: "a@x.test", Expires: t0.Add(time.Hour).Unix(), Data: []byte(address + "/" + id)},
		devices, Quota{Total: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
}

func outbox(t *testing.T, s *Store) int {
	t.Helper()
	n, err := s.PushOutboxSize(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func due(t *testing.T, s *Store, now time.Time) []PushTarget {
	t.Helper()
	r, err := s.DuePushes(context.Background(), now, 20, 100)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPushOutboxFollowsItems(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	dev, other := []byte("dev-1"), []byte("dev-2")
	addDevice(t, s, "bob@x.test", dev)
	addDevice(t, s, "eve@x.test", other)

	// No handle: storing an item queues nothing.
	putItem(t, s, "i0", "bob@x.test", dev)
	if outbox(t, s) != 0 {
		t.Fatal("wake-up queued for a device without a handle")
	}
	exp := t0.Add(30 * 24 * time.Hour)
	if err := s.SetPushHandle(ctx, dev, "https://push.test", []byte("h1"), exp); err != nil {
		t.Fatal(err)
	}
	putItem(t, s, "i1", "bob@x.test", dev)
	putItem(t, s, "i1", "bob@x.test", dev) // the same item again: ignored
	putItem(t, s, "e1", "eve@x.test", other)
	r := due(t, s, t0)
	if len(r) != 1 || string(r[0].DeviceID) != "dev-1" || r[0].Gen != 1 || !r[0].Pending || r[0].Refill ||
		r[0].Address != "bob@x.test" || r[0].Gateway != "https://push.test" || string(r[0].Handle) != "h1" || !r[0].Expires.Equal(exp) || !r[0].Since.IsZero() {
		t.Fatalf("%+v", r)
	}

	// A new item while the signal is in flight: the row survives.
	putItem(t, s, "i2", "bob@x.test", dev)
	if err := s.UpdatePushes(ctx, []PushUpdate{{DeviceID: dev, Gen: r[0].Gen, Action: PushDone}}); err != nil {
		t.Fatal(err)
	}
	r = due(t, s, t0)
	if len(r) != 1 || r[0].Gen != 2 {
		t.Fatalf("row lost after a racing item: %+v", r)
	}
	if err := s.UpdatePushes(ctx, []PushUpdate{{DeviceID: dev, Gen: 2, Action: PushDone}}); err != nil {
		t.Fatal(err)
	}
	if outbox(t, s) != 0 {
		t.Fatal("row kept after the signal")
	}

	// Re-registering keeps a waiting wake-up; removing the handle drops it.
	putItem(t, s, "i3", "bob@x.test", dev)
	if err := s.SetPushHandle(ctx, dev, "https://push.test", []byte("h2"), exp); err != nil {
		t.Fatal(err)
	}
	if r := due(t, s, t0); len(r) != 1 || string(r[0].Handle) != "h2" {
		t.Fatalf("after re-registration: %+v", r)
	}
	if err := s.RemovePushHandle(ctx, dev); err != nil {
		t.Fatal(err)
	}
	if outbox(t, s) != 0 {
		t.Fatal("row kept without a handle")
	}
	if _, _, _, err := s.PushHandle(ctx, dev); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestPushOutboxRetries(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	dev := []byte("dev-1")
	addDevice(t, s, "bob@x.test", dev)
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("h1"), t0.Add(time.Hour))
	putItem(t, s, "i1", "bob@x.test", dev)

	upd := func(u PushUpdate) {
		t.Helper()
		u.DeviceID = dev
		if err := s.UpdatePushes(ctx, []PushUpdate{u}); err != nil {
			t.Fatal(err)
		}
	}
	upd(PushUpdate{Gen: 1, Action: PushAt, Due: t0.Add(time.Minute), Since: t0, Attempt: true})
	if r := due(t, s, t0); len(r) != 0 {
		t.Fatal("row due before its time")
	}
	if next, ok, _ := s.NextPushDue(ctx); !ok || !next.Equal(t0.Add(time.Minute)) {
		t.Fatalf("next due %v %v", next, ok)
	}
	upd(PushUpdate{Gen: 1, Action: PushAt, Due: t0.Add(2 * time.Minute), Since: t0.Add(time.Minute), Attempt: true})
	r := due(t, s, t0.Add(2*time.Minute))
	if len(r) != 1 || r[0].Attempts != 2 || !r[0].Since.Equal(t0) {
		t.Fatalf("attempts and first sight: %+v", r)
	}
	// A wait that was no attempt (an open stream) resets the count.
	upd(PushUpdate{Gen: 1, Action: PushAt, Due: t0.Add(3 * time.Minute), Since: t0})
	if r := due(t, s, t0.Add(3*time.Minute)); r[0].Attempts != 0 {
		t.Fatalf("attempts not reset: %+v", r)
	}

	// Undeliverable for too long: dropped.
	if err := s.PrunePush(ctx, t0.Add(25*time.Hour), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if outbox(t, s) != 0 {
		t.Fatal("old row kept")
	}
	// The handle expired an hour after t0 and went too.
	if _, _, _, err := s.PushHandle(ctx, dev); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired handle kept")
	}
	if _, ok, _ := s.NextPushDue(ctx); ok {
		t.Fatal("next due in an empty outbox")
	}
}

// Due times are stored in whole seconds, rounded up: a retry is never due
// before the time it was given, however much of a second that has.
func TestPushDueIsNeverEarly(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	dev := []byte("dev-1")
	addDevice(t, s, "bob@x.test", dev)
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("h1"), t0.Add(time.Hour))
	putItem(t, s, "i1", "bob@x.test", dev)
	at := t0.Add(7*time.Second + 900*time.Millisecond)
	if err := s.UpdatePushes(ctx, []PushUpdate{{DeviceID: dev, Gen: 1, Action: PushAt, Due: at, Since: t0, Attempt: true}}); err != nil {
		t.Fatal(err)
	}
	if next, ok, _ := s.NextPushDue(ctx); !ok || next.Before(at) {
		t.Fatalf("next due %v, before %v", next, at)
	}
	if r := due(t, s, at.Add(-time.Millisecond)); len(r) != 0 {
		t.Fatal("due before its time")
	}
	if r := due(t, s, t0.Add(8*time.Second)); len(r) != 1 {
		t.Fatal("not due at the next whole second")
	}
}

// The since of a wake-up is rounded up too: a later round measures the
// stream grace from it, and pruning the age it is given up at, so both
// must not end early (the review found it truncated).
func TestPushSinceIsNeverEarly(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	dev := []byte("dev-1")
	addDevice(t, s, "bob@x.test", dev)
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("h1"), t0.Add(30*24*time.Hour))
	putItem(t, s, "i1", "bob@x.test", dev)
	since := t0.Add(900 * time.Millisecond)
	if err := s.UpdatePushes(ctx, []PushUpdate{{DeviceID: dev, Gen: 1, Action: PushAt, Due: since.Add(5 * time.Second), Since: since, Attempt: true}}); err != nil {
		t.Fatal(err)
	}
	r := due(t, s, t0.Add(10*time.Second))
	if len(r) != 1 || r[0].Since.Before(since) {
		t.Fatalf("since stored %+v, given %v", r, since)
	}
	const maxAge = 7 * 24 * time.Hour
	if err := s.PrunePush(ctx, t0.Add(maxAge+500*time.Millisecond), maxAge); err != nil {
		t.Fatal(err)
	}
	if r := due(t, s, t0.Add(10*time.Second)); len(r) != 1 {
		t.Fatal("given up before maxAge")
	}
	if err := s.PrunePush(ctx, t0.Add(maxAge+2*time.Second), maxAge); err != nil {
		t.Fatal(err)
	}
	if r := due(t, s, t0.Add(10*time.Second)); len(r) != 0 {
		t.Fatal("not given up after maxAge")
	}
}

func TestPushGoneKeepsNewHandle(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	dev := []byte("dev-1")
	addDevice(t, s, "bob@x.test", dev)
	exp := t0.Add(time.Hour)
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("old"), exp)
	putItem(t, s, "i1", "bob@x.test", dev)
	// The device registered a new handle while the old one was signalled.
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("new"), exp)
	if err := s.UpdatePushes(ctx, []PushUpdate{{DeviceID: dev, Gen: 1, Action: PushGone, Handle: []byte("old")}}); err != nil {
		t.Fatal(err)
	}
	r := due(t, s, t0)
	if len(r) != 1 || string(r[0].Handle) != "new" {
		t.Fatalf("new handle or its wake-up lost: %+v", r)
	}
	if err := s.UpdatePushes(ctx, []PushUpdate{{DeviceID: dev, Gen: 1, Action: PushGone, Handle: []byte("new")}}); err != nil {
		t.Fatal(err)
	}
	if outbox(t, s) != 0 {
		t.Fatal("row kept after its handle died")
	}
	if _, _, _, err := s.PushHandle(ctx, dev); !errors.Is(err, ErrNotFound) {
		t.Fatal("dead handle kept")
	}
}

func TestPushRefill(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	dev, bare := []byte("dev-1"), []byte("dev-2")
	addDevice(t, s, "bob@x.test", dev)
	addDevice(t, s, "eve@x.test", bare)
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("h1"), t0.Add(time.Hour))
	if err := s.QueueRefill(ctx, [][]byte{dev, bare}); err != nil {
		t.Fatal(err)
	}
	r := due(t, s, t0)
	if len(r) != 1 || !r[0].Refill || r[0].Pending {
		t.Fatalf("%+v", r)
	}
	// Prekeys arrived: nothing left to wake the device for.
	var keys []Prekey
	for i := range 25 {
		keys = append(keys, Prekey{DeviceID: dev, PrekeyID: uint64(i + 1), Kind: "one-time", Expires: t0.Add(time.Hour).Unix(), Data: []byte{byte(i)}})
	}
	if err := s.AddPrekeys(ctx, keys, 200); err != nil {
		t.Fatal(err)
	}
	if r := due(t, s, t0); len(r) != 1 || r[0].Refill || r[0].Pending {
		t.Fatalf("after upload: %+v", r)
	}
}

func TestPushRowsGoWithDevice(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	dev := []byte("dev-1")
	addDevice(t, s, "bob@x.test", dev)
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("h1"), t0.Add(time.Hour))
	putItem(t, s, "i1", "bob@x.test", dev)
	// The device leaves the address record.
	if err := s.UpdateRecord(ctx, "bob@x.test", 1, 2, []byte("record 2"), [][]byte{[]byte("dev-9")}, t0); err != nil {
		t.Fatal(err)
	}
	if outbox(t, s) != 0 {
		t.Fatal("wake-up kept for a removed device")
	}
}

func TestSetPushHandleNeedsDevice(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	// The device left its address record while the gateway was asked.
	if err := s.SetPushHandle(ctx, []byte("gone"), "https://push.test", []byte("h"), t0.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("handle for an unknown device: %v", err)
	}
	if _, _, _, err := s.PushHandle(ctx, []byte("gone")); !errors.Is(err, ErrNotFound) {
		t.Fatal("handle stored for an unknown device")
	}
	dev := []byte("dev-1")
	addDevice(t, s, "bob@x.test", dev)
	for _, h := range []string{"h1", "h2"} {
		if err := s.SetPushHandle(ctx, dev, "https://push.test", []byte(h), t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, h, _, err := s.PushHandle(ctx, dev); err != nil || string(h) != "h2" {
		t.Fatalf("handle %q %v", h, err)
	}
}

func TestPushRowsGoWithAnyDeviceDelete(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	dev := []byte("dev-1")
	addDevice(t, s, "bob@x.test", dev)
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("h1"), t0.Add(time.Hour))
	putItem(t, s, "i1", "bob@x.test", dev)
	if outbox(t, s) != 1 {
		t.Fatal("no wake-up")
	}
	// Whatever code path deletes the device.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE device_id = ?`, dev); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.PushHandle(ctx, dev); !errors.Is(err, ErrNotFound) {
		t.Fatal("handle kept without its device")
	}
	if outbox(t, s) != 0 {
		t.Fatal("wake-up kept without its device")
	}
}

func TestPushMigrationDropsOrphans(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path, Options{AreaBytes: testArea, NoFullFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	dev := []byte("dev-1")
	addDevice(t, s, "bob@x.test", dev)
	s.SetPushHandle(ctx, dev, "https://push.test", []byte("h1"), t0.Add(time.Hour))
	putItem(t, s, "i1", "bob@x.test", dev)
	// A database from before 0401, with rows left behind by device deletes.
	for _, q := range []string{
		`DROP TRIGGER push_forget_with_device`,
		`DROP INDEX push_outbox_since`,
		`DELETE FROM schema_migrations WHERE name = '0401_push_devices'`,
		`INSERT INTO push_handles(device_id, handle, gateway, expires) VALUES (x'aa', x'01', 'https://push.test', 1)`,
		`INSERT INTO push_outbox(device_id, due, gen) VALUES (x'aa', 0, 1)`,
		`INSERT INTO push_outbox(device_id, due, gen) VALUES (x'bb', 0, 1)`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s.Close()
	s, err = Open(path, Options{AreaBytes: testArea, NoFullFsync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var handles int
	s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM push_handles`).Scan(&handles)
	if handles != 1 || outbox(t, s) != 1 {
		t.Fatalf("%d handles, %d wake-ups after the migration", handles, outbox(t, s))
	}
}

func TestPrunePushInBatches(t *testing.T) {
	ctx := context.Background()
	s := openPushTest(t)
	const n = 2*pruneBatch + 500
	tx, _ := s.db.BeginTx(ctx, nil)
	for i := range n {
		id := []byte(fmt.Sprintf("dev-%d", i))
		tx.ExecContext(ctx, `INSERT INTO devices(device_id, address) VALUES (?, 'bob@x.test')`, id)
		tx.ExecContext(ctx, `INSERT INTO push_handles(device_id, handle, gateway, expires) VALUES (?, x'01', 'https://push.test', ?)`, id, t0.Unix())
		tx.ExecContext(ctx, `INSERT INTO push_outbox(device_id, due, gen) VALUES (?, 0, 1)`, id)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	keep := []byte("dev-keep")
	addDevice(t, s, "carol@x.test", keep)
	s.SetPushHandle(ctx, keep, "https://push.test", []byte("h"), t0.Add(48*time.Hour))
	putItem(t, s, "i1", "carol@x.test", keep)
	s.UpdatePushes(ctx, []PushUpdate{{DeviceID: keep, Gen: 1, Action: PushAt, Due: t0, Since: t0.Add(-25 * time.Hour)}})

	if err := s.PrunePush(ctx, t0, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var handles int
	s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM push_handles`).Scan(&handles)
	if handles != 1 {
		t.Fatalf("%d handles left", handles)
	}
	// The expired handles took their wake-ups along; the one that waited
	// too long went by age.
	if outbox(t, s) != 0 {
		t.Fatalf("%d wake-ups left", outbox(t, s))
	}
}
