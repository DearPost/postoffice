package store

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// Changing the address (PROTOCOL.md, section 6.8): what the transaction
// does with the tables. What the office answers is tested there.

func nameOf(address string) []byte { h := sha256.Sum256([]byte(address)); return h[:] }

// devOf is the device a test person registers with.
func devOf(address string) []byte { return sumOf([]byte("device " + address)) }

// person registers an address with one device and some prekeys.
func person(t testing.TB, s *Store, address string, account []byte, now time.Time) []byte {
	t.Helper()
	dev := devOf(address)
	err := s.Register(ctx, Registration{
		Address: address, NameHash: nameOf(address), Skeleton: nameOf("skeleton " + address), Record: []byte("record 1 of " + address),
		DeviceID: dev, Account: account, Places: PlaceLimits{Account: 10, OwnDomain: 10},
		Prekeys: prekeys(dev, "one-time", 1, 5, now.Add(365*24*time.Hour).Unix()), MaxOneTime: 100,
	}, now)
	if err != nil {
		t.Fatalf("register %s: %v", address, err)
	}
	return dev
}

// changeTo is a change of a person's address, with its notice for no other
// device.
func changeTo(from string, fromVersion uint64, to string, version uint64) AddressChange {
	return AddressChange{
		Leaving: Leaving{Address: from, Version: fromVersion, Pointer: []byte(from + " to " + to), Issued: 1, Show: true, Body: sumOf([]byte(from + to + fmt.Sprint(fromVersion)))},
		To:      to, Record: []byte(fmt.Sprintf("record %d of %s", version, to)), Version: version, Limits: ChangeLimits{Others: 3, OwnDomain: 10},
		NameHash: nameOf(to), Skeleton: nameOf("skeleton " + to),
	}
}

// changes returns how many changes a person has made of the current set of
// 3, or of 10 on a domain they host here.
func changes(t testing.TB, s *Store, person string, ownDomain bool, now time.Time) int {
	t.Helper()
	l := ChangeLimits{Others: 3, OwnDomain: 10}
	r, err := s.ChangesLeft(ctx, person, ownDomain, l, now)
	if err != nil {
		t.Fatal(err)
	}
	return l.of(ownDomain) - r.Left
}

// freeing frees places by the limits of the tests here.
func freeing(standing ...[]byte) Freeing {
	return Freeing{Limits: PlaceLimits{Account: 3, OwnDomain: 10}, Standing: standing}
}

func mustChange(t testing.TB, s *Store, c AddressChange, now time.Time) {
	t.Helper()
	if err := s.ChangeAddress(ctx, c, now); err != nil {
		t.Fatalf("change %s to %s: %v", c.Address, c.To, err)
	}
}

func count(t testing.TB, s *Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.rdb.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func TestChangeTakesEverythingAlong(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	dev := person(t, s, "anna@b.test", []byte("account"), now)
	week := now.Add(7 * 24 * time.Hour)
	env := envelope("carl@c.test", 5000, week)
	env.Address = "anna@b.test"
	put(t, s, env, Quota{}, dev)
	if err := s.Block(ctx, "anna@b.test", nameOf("mallory@c.test")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPushHandle(ctx, dev, "https://push.test", []byte("handle"), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.PutAddressSettings(ctx, "anna@b.test", Settings{Version: 1, Language: "de", Data: []byte("signed")}); err != nil {
		t.Fatal(err)
	}
	// A letter of hers waits for somebody else, and an upload is not finished.
	sent := envelope("anna@b.test", 4096, week)
	put(t, s, sent, Quota{SenderShare: 1 << 30, DomainShare: 1 << 30})
	up, err := s.BeginUpload(ctx, UploadSpec{Sender: "anna@b.test", Size: 10000, Resumable: true, ID: randBytes(16), Expires: week})
	if err != nil {
		t.Fatal(err)
	}
	if err := up.Close(); err != nil {
		t.Fatal(err)
	}
	charged := count(t, s, `SELECT COUNT(*) FROM cache_charges`)

	c := changeTo("anna@b.test", 1, "anna@new.test", 1)
	c.Settings = &Settings{Version: 1, OldEmail: true, Language: "de", Data: []byte("signed again")}
	mustChange(t, s, c, now)

	if rec, v, err := s.Record(ctx, "anna@new.test"); err != nil || v != 1 || string(rec) != "record 1 of anna@new.test" {
		t.Fatalf("record of the new address: %q %d %v", rec, v, err)
	}
	// The old address keeps its last record, for proofs, and is no
	// address of anybody now.
	row, err := s.Address(ctx, "anna@b.test")
	if err != nil || !row.Left() || row.Person != "anna@b.test" || string(row.Record) != "record 1 of anna@b.test" {
		t.Fatalf("the address left: %+v %v", row, err)
	}
	if a, err := s.DeviceAddress(ctx, dev); err != nil || a != "anna@new.test" {
		t.Fatalf("device at %q, %v", a, err)
	}
	if got := pending(t, s, dev); len(got) != 1 || got[0].Address != "anna@new.test" || !bytes.Equal(got[0].Data, env.Data) {
		t.Fatalf("waiting letter: %d items", len(got))
	}
	if n, err := s.OneTimeCount(ctx, dev); err != nil || n != 5 {
		t.Fatalf("prekeys: %d %v", n, err)
	}
	if st, err := s.AddressSettings(ctx, "anna@new.test"); err != nil || string(st.Data) != "signed again" || !st.OldEmail {
		t.Fatalf("settings: %+v %v", st, err)
	}
	if _, err := s.AddressSettings(ctx, "anna@b.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("settings of the address left: %v", err)
	}
	// What is kept for the person stays under their first address.
	if p, err := s.PersonOf(ctx, "anna@new.test"); err != nil || p != "anna@b.test" {
		t.Fatalf("person %q %v", p, err)
	}
	if on, err := s.IsBlocked(ctx, "anna@b.test", nameOf("mallory@c.test")); err != nil || !on {
		t.Fatalf("the block: %v %v", on, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM cache_charges`); n != charged {
		t.Fatalf("charges %d, had %d", n, charged)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM items WHERE sender = 'anna@b.test'`); n != 1 {
		t.Fatal("the letter she sent is not charged to her any more")
	}
	if n := count(t, s, `SELECT COUNT(*) FROM items WHERE kind = ?`, KindUpload); n != 0 {
		t.Fatalf("%d unfinished uploads stayed", n)
	}
	// The handle goes on working for the domain it was issued to.
	if n := count(t, s, `SELECT COUNT(*) FROM push_handles WHERE device_id = ? AND domain = 'b.test'`, dev); n != 1 {
		t.Fatal("the push handle lost its domain")
	}
	checkInvariants(t, s)

	// What was on its way to the old address reaches the devices.
	late := envelope("carl@c.test", 100, week)
	late.Address = "anna@b.test"
	put(t, s, late, Quota{}, dev)
	if got := pending(t, s, dev); len(got) != 2 || got[1].Address != "anna@new.test" {
		t.Fatalf("a late letter: %d items", len(got))
	}
	checkInvariants(t, s)
}

func TestChangeLimitCountsPerAccount(t *testing.T) {
	s, clk, dir := openTest(t)
	now := clk.Now()
	account := []byte("one person")
	person(t, s, "anna@b.test", account, now)
	person(t, s, "second@b.test", account, now)
	person(t, s, "carl@b.test", nil, now) // registered without an account
	mustChange(t, s, changeTo("anna@b.test", 1, "anna1@b.test", 1), now)
	mustChange(t, s, changeTo("anna1@b.test", 1, "anna@b.test", 2), now) // back: no new name, not counted
	if n := changes(t, s, "anna@b.test", false, now); n != 1 {
		t.Fatalf("changes after taking an address back: %d", n)
	}
	mustChange(t, s, changeTo("second@b.test", 1, "third@b.test", 1), now)
	mustChange(t, s, changeTo("anna@b.test", 2, "anna3@b.test", 1), now)
	mustChange(t, s, changeTo("carl@b.test", 1, "carl1@b.test", 1), now)

	s.Close()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	if n := changes(t, s, "anna@b.test", false, now); n != 3 {
		t.Fatalf("changes of the account: %d", n)
	}
	for _, c := range []AddressChange{changeTo("anna3@b.test", 1, "anna2@b.test", 1), changeTo("third@b.test", 1, "fourth@b.test", 1)} {
		if err := s.ChangeAddress(ctx, c, now); !errors.Is(err, ErrChangeLimit) {
			t.Fatalf("the fourth change of an account: %v", err)
		}
		// A refused change uses up no name and leaves nothing.
		if used, _ := s.NameIssued(ctx, nameOf(c.To)); used {
			t.Fatal("a refused change used up the name")
		}
		if row, err := s.Address(ctx, c.Address); err != nil || row.Left() {
			t.Fatalf("a refused change left %s: %v", c.Address, err)
		}
	}
	if n := changes(t, s, "carl@b.test", false, now); n != 1 {
		t.Fatalf("changes without an account: %d", n)
	}
	// No limit, and leaving for another post office always works.
	// Above the limit the person still takes an address back.
	mustChange(t, s, changeTo("anna3@b.test", 1, "anna1@b.test", 2), now)
	if n := changes(t, s, "anna@b.test", false, now); n != 3 {
		t.Fatalf("changes after taking back above the limit: %d", n)
	}
	free := changeTo("anna1@b.test", 2, "anna2@b.test", 1)
	free.Limits.Others = -1
	mustChange(t, s, free, now)
	if err := s.MoveAway(ctx, changeTo("anna2@b.test", 1, "anna@else.test", 1).Leaving, freeing(), now.Add(time.Hour), now); err != nil {
		t.Fatalf("move away above the limit: %v", err)
	}
	// Changes are not addresses of the account: one is in use, and the
	// place of the one left has not come back yet.
	if r, err := s.AccountPlaces(ctx, account, false, freeing().Limits, now); err != nil || r.Left != 1 || !r.Next.Equal(now.Add(7*24*time.Hour).Truncate(time.Second)) {
		t.Fatalf("places of the account: %+v %v", r, err)
	}
}

func TestChangeRefusesWhatChangedMeanwhile(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	dev := person(t, s, "anna@b.test", nil, now)
	person(t, s, "carl@b.test", nil, now)

	if err := s.ChangeAddress(ctx, changeTo("anna@b.test", 2, "anna1@b.test", 1), now); !errors.Is(err, ErrConflict) {
		t.Fatalf("another version of the record: %v", err)
	}
	if err := s.ChangeAddress(ctx, changeTo("anna@b.test", 1, "carl@b.test", 1), now); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("somebody's address: %v", err)
	}
	if err := s.ChangeAddress(ctx, changeTo("nobody@b.test", 1, "anna1@b.test", 1), now); !errors.Is(err, ErrConflict) {
		t.Fatalf("an address that does not exist: %v", err)
	}
	// While a deletion waits, and while a rebind is on hold.
	if _, err := s.AskDeletion(ctx, "anna@b.test", now.Add(time.Hour), freeing(), Item{ID: randBytes(16)}, "anna@b.test", nil, now); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeAddress(ctx, changeTo("anna@b.test", 1, "anna1@b.test", 1), now); !errors.Is(err, ErrConflict) {
		t.Fatalf("with a deletion waiting: %v", err)
	}
	if was, err := s.CancelDeletion(ctx, "anna@b.test", Item{ID: randBytes(16)}, "anna@b.test", nil); err != nil || !was {
		t.Fatalf("cancel: %v %v", was, err)
	}
	if err := s.StartRebind(ctx, RebindStart{Address: "anna@b.test", PrevVersion: 1, Version: 2, Record: []byte("rebound"), NewDevices: [][]byte{randBytes(32)},
		ActiveFrom: now.Add(time.Hour).Unix(), Alert: Item{ID: randBytes(16), Expires: now.Add(time.Hour).Unix(), Data: []byte("alert")}, AlertDevices: [][]byte{dev}}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangeAddress(ctx, changeTo("anna@b.test", 2, "anna1@b.test", 1), now); !errors.Is(err, ErrConflict) {
		t.Fatalf("with a rebind on hold: %v", err)
	}
	// An address somebody left is nobody else's.
	mustChange(t, s, changeTo("carl@b.test", 1, "carl1@b.test", 1), now)
	person(t, s, "eve@b.test", nil, now)
	if err := s.ChangeAddress(ctx, changeTo("eve@b.test", 1, "carl@b.test", 2), now); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("an address somebody else left: %v", err)
	}
	if err := s.Register(ctx, Registration{Address: "carl@b.test", NameHash: nameOf("carl@b.test"), Skeleton: randBytes(32), Record: []byte("r"), DeviceID: randBytes(32)}, now); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("registration of an address somebody left: %v", err)
	}
	// Taken back, its versions go on.
	for _, v := range []uint64{1, 3} {
		if err := s.ChangeAddress(ctx, changeTo("carl1@b.test", 1, "carl@b.test", v), now); !errors.Is(err, ErrConflict) {
			t.Fatalf("taken back with version %d: %v", v, err)
		}
	}
	mustChange(t, s, changeTo("carl1@b.test", 1, "carl@b.test", 2), now)
	if n := count(t, s, `SELECT COUNT(*) FROM record_history WHERE address = 'carl@b.test'`); n != 2 {
		t.Fatalf("%d versions of the address taken back", n)
	}
	rows, err := s.AddressesOf(ctx, "carl@b.test")
	if err != nil || len(rows) != 2 || rows[0].Address != "carl@b.test" || rows[0].Left() || !rows[1].Left() {
		t.Fatalf("addresses: %+v %v", rows, err)
	}
}

// TestOneNameForOneOfMany: a change and registrations that ask for one name
// at the same time, and changes of one person sent at the same time.
func TestOneNameForOneOfMany(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	const n = 8
	for i := range n {
		person(t, s, fmt.Sprintf("p%d@b.test", i), nil, now)
	}
	run := func(f func(i int) error) (ok int) {
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { errs[i] = f(i) })
		}
		wg.Wait()
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, ErrNameTaken) && !errors.Is(err, ErrConflict):
				t.Errorf("refused as %v", err)
			}
		}
		return ok
	}
	if ok := run(func(i int) error {
		if i%2 == 0 {
			return s.Register(ctx, Registration{Address: "wanted@b.test", NameHash: nameOf("wanted@b.test"), Skeleton: nameOf("w"), Record: []byte("r"), DeviceID: randBytes(32)}, now)
		}
		c := changeTo(fmt.Sprintf("p%d@b.test", i), 1, "wanted@b.test", 1)
		c.Skeleton = nameOf("w")
		return s.ChangeAddress(ctx, c, now)
	}); ok != 1 {
		t.Fatalf("%d got the same name", ok)
	}
	if ok := run(func(i int) error {
		return s.ChangeAddress(ctx, changeTo("p0@b.test", 1, fmt.Sprintf("q%d@b.test", i), 1), now)
	}); ok != 1 {
		t.Fatalf("%d changes of one address at once", ok)
	}
	if n := changes(t, s, "p0@b.test", false, now); n != 1 {
		t.Fatalf("%d changes counted", n)
	}
}

func TestMovedAwayDevicesAreForgottenLater(t *testing.T) {
	s, clk, dir := openTest(t)
	now := clk.Now()
	dev := person(t, s, "anna@b.test", nil, now)
	env := envelope("carl@b.test", 300, now.Add(7*24*time.Hour))
	env.Address = "anna@b.test"
	put(t, s, env, Quota{}, dev)
	if err := s.Block(ctx, "anna@b.test", nameOf("mallory@c.test")); err != nil {
		t.Fatal(err)
	}
	l := changeTo("anna@b.test", 1, "anna@else.test", 1).Leaving
	other := randBytes(32)
	if err := s.UpdateRecord(ctx, "anna@b.test", 1, 2, []byte("record 2"), [][]byte{dev, other}, now); err != nil {
		t.Fatal(err)
	}
	l.Version, l.Devices = 2, [][]byte{other}
	l.Notice = Item{ID: randBytes(16), Expires: now.Add(time.Hour).Unix(), Data: []byte("moved")}
	if err := s.MoveAway(ctx, l, freeing(), now.Add(7*24*time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, s, other); len(got) != 1 || got[0].Kind != KindAddress || string(got[0].Data) != "moved" {
		t.Fatalf("notice for the other device: %+v", got)
	}
	if _, err := s.CurrentAddress(ctx, "anna@b.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an address at this post office: %v", err)
	}
	if due, err := s.DueForget(ctx, now.Add(6*24*time.Hour), 10); err != nil || len(due) != 0 {
		t.Fatalf("due too early: %v %v", due, err)
	}
	// A restart does not lose the time.
	s.Close()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	clk.Advance(7*24*time.Hour - time.Minute)
	if a, err := s.ForgetDevices(ctx, "anna@b.test", clk.Now()); err != nil || a != "" {
		t.Fatalf("forgotten too early: %q %v", a, err)
	}
	clk.Advance(time.Minute)
	due, err := s.DueForget(ctx, clk.Now(), 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("due: %v %v", due, err)
	}
	if a, err := s.ForgetDevices(ctx, due[0], clk.Now()); err != nil || a != "anna@b.test" {
		t.Fatalf("forget: %q %v", a, err)
	}
	if n := count(t, s, `SELECT (SELECT COUNT(*) FROM devices) + (SELECT COUNT(*) FROM prekeys) + (SELECT COUNT(*) FROM blocks)`); n != 0 {
		t.Fatalf("%d rows of the devices stayed", n)
	}
	// The address itself stays, with the pointer.
	if p, show, err := s.LeftPointer(ctx, "anna@b.test"); err != nil || !show || !bytes.Equal(p, l.Pointer) {
		t.Fatalf("pointer %q %v %v", p, show, err)
	}
	checkInvariants(t, s)
}

func TestSetMove(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	person(t, s, "anna@b.test", nil, now)
	if err := s.SetMove(ctx, "anna@b.test", "x@b.test", []byte("p"), 5, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the address in use: %v", err)
	}
	mustChange(t, s, changeTo("anna@b.test", 1, "anna1@b.test", 1), now)
	mustChange(t, s, changeTo("anna1@b.test", 1, "anna2@b.test", 1), now)
	if err := s.SetMove(ctx, "anna@b.test", "anna1@b.test", []byte("stale"), 5, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("a pointer to an address in between: %v", err)
	}
	if err := s.SetMove(ctx, "anna@b.test", "anna2@b.test", []byte("new"), 5, false); err != nil {
		t.Fatal(err)
	}
	if p, show, err := s.LeftPointer(ctx, "anna@b.test"); err != nil || show || string(p) != "new" {
		t.Fatalf("%q %v %v", p, show, err)
	}
	// An older pointer turns the showing on or off, and changes nothing else.
	if err := s.SetMove(ctx, "anna@b.test", "anna2@b.test", []byte("older"), 4, true); err != nil {
		t.Fatal(err)
	}
	if p, show, err := s.LeftPointer(ctx, "anna@b.test"); err != nil || !show || string(p) != "new" {
		t.Fatalf("%q %v %v", p, show, err)
	}
	// The order of two changes within one second is kept.
	rows, err := s.AddressesOf(ctx, "anna@b.test")
	if err != nil || len(rows) != 3 || rows[0].Address != "anna2@b.test" || rows[1].Address != "anna1@b.test" || rows[2].Address != "anna@b.test" {
		t.Fatalf("addresses %+v %v", rows, err)
	}
}
