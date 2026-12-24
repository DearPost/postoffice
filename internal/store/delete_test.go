package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Deleting an address (PROTOCOL.md, section 6.9).

func ask(t testing.TB, s *Store, person, address string, at time.Time, devices ...[]byte) time.Time {
	t.Helper()
	got, err := s.AskDeletion(ctx, person, at, freeing(), Item{ID: randBytes(16), Expires: at.Unix(), Data: []byte("deletes")}, address, devices, at.Add(-7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return got.At
}

func TestDeletionWaitsAndIsCancelled(t *testing.T) {
	s, clk, dir := openTest(t)
	now := clk.Now()
	person(t, s, "anna@b.test", nil, now)
	other := randBytes(32)
	if err := s.UpdateRecord(ctx, "anna@b.test", 1, 2, []byte("two devices"), [][]byte{devOf("anna@b.test"), other}, now); err != nil {
		t.Fatal(err)
	}
	week := now.Add(7 * 24 * time.Hour)
	if at := ask(t, s, "anna@b.test", "anna@b.test", week, other); !at.Equal(week) {
		t.Fatalf("at %v", at)
	}
	// Asked again, also after a restart, the time stays and nobody hears
	// of it twice.
	s.Close()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	if at := ask(t, s, "anna@b.test", "anna@b.test", week.Add(time.Hour), other); !at.Equal(week) {
		t.Fatalf("asked again: %v", at)
	}
	if got := pending(t, s, other); len(got) != 1 || got[0].Kind != KindAddress {
		t.Fatalf("notices: %+v", got)
	}
	if d, err := s.DeletePerson(ctx, "anna@b.test", freeing(), week.Add(-time.Second)); err != nil || len(d.Addresses) != 0 {
		t.Fatalf("deleted early: %+v %v", d, err)
	}
	if due, _ := s.DueDeletions(ctx, week, 10); len(due) != 1 {
		t.Fatalf("due: %v", due)
	}
	if was, err := s.CancelDeletion(ctx, "anna@b.test", Item{ID: randBytes(16), Expires: week.Unix(), Data: []byte("kept")}, "anna@b.test", [][]byte{other}); err != nil || !was {
		t.Fatalf("cancel: %v %v", was, err)
	}
	if was, err := s.CancelDeletion(ctx, "anna@b.test", Item{ID: randBytes(16)}, "anna@b.test", [][]byte{other}); err != nil || was {
		t.Fatalf("cancel again: %v %v", was, err)
	}
	if got := pending(t, s, other); len(got) != 2 || string(got[1].Data) != "kept" {
		t.Fatalf("notices after the cancel: %d", len(got))
	}
	// A cancel between the list of due deletions and the deletion wins.
	if d, err := s.DeletePerson(ctx, "anna@b.test", freeing(), week.Add(time.Hour)); err != nil || len(d.Addresses) != 0 {
		t.Fatalf("deleted after the cancel: %+v %v", d, err)
	}
	if _, err := s.AskDeletion(ctx, "nobody@b.test", week, freeing(), Item{ID: randBytes(16)}, "nobody@b.test", nil, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an address nobody has: %v", err)
	}
}

func TestRebindAndDeletion(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	dev := person(t, s, "anna@b.test", nil, now)
	week := now.Add(7 * 24 * time.Hour)
	ask(t, s, "anna@b.test", "anna@b.test", week)
	// The deletion waits; a rebind comes. The deletion does not happen
	// while it is on hold.
	start := RebindStart{Address: "anna@b.test", PrevVersion: 1, Version: 2, Record: []byte("rebound"), NewDevices: [][]byte{randBytes(32)},
		ActiveFrom: week.Add(time.Hour).Unix(), Alert: Item{ID: randBytes(16), Expires: week.Unix(), Data: []byte("alert")}, AlertDevices: [][]byte{dev}}
	if err := s.StartRebind(ctx, start, now); err != nil {
		t.Fatal(err)
	}
	if due, err := s.DueDeletions(ctx, week, 10); err != nil || len(due) != 0 {
		t.Fatalf("due with a rebind on hold: %v %v", due, err)
	}
	if _, err := s.DeletePerson(ctx, "anna@b.test", freeing(), week); !errors.Is(err, ErrConflict) {
		t.Fatalf("deleted with a rebind on hold: %v", err)
	}
	// A rebind that takes effect ends it: whoever asked does not hold the
	// address any more.
	if err := s.FinishRebind(ctx, "anna@b.test", 2, [][]byte{dev}, week.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if d, err := s.DeletionAt(ctx, "anna@b.test"); err != nil || !d.At.IsZero() {
		t.Fatalf("the deletion still waits: %+v %v", d, err)
	}
}

// traces returns where a text stands in the database, in any column of any
// table.
func traces(t testing.TB, s *Store, text string) []string {
	t.Helper()
	rows, err := s.rdb.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	var out []string
	for _, table := range tables {
		rows, err := s.rdb.QueryContext(ctx, `SELECT * FROM `+table)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			for i := range vals {
				vals[i] = new([]byte)
			}
			if err := rows.Scan(vals...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				if bytes.Contains(*v.(*[]byte), []byte(text)) {
					out = append(out, table+"."+cols[i])
				}
			}
		}
		rows.Close()
	}
	return out
}

func TestNothingOfADeletedPersonIsLeft(t *testing.T) {
	s, clk, dir := openTest(t)
	now := clk.Now()
	account := []byte("account of anna")
	dev := person(t, s, "anna@b.test", account, now)
	person(t, s, "carl@b.test", nil, now)
	week := now.Add(7 * 24 * time.Hour)

	// Everything a person can have, under two addresses.
	if err := s.Block(ctx, "anna@b.test", nameOf("mallory@c.test")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPushHandle(ctx, dev, "https://push.test", []byte("handle"), week); err != nil {
		t.Fatal(err)
	}
	if err := s.AddSenderStanding(ctx, []byte("standing of anna"), Standing{Reports: 1}, now); err != nil {
		t.Fatal(err)
	}
	mustChange(t, s, changeTo("anna@b.test", 1, "anna@new.test", 1), now)
	if err := s.PutAddressSettings(ctx, "anna@new.test", Settings{Version: 1, Language: "de", Data: []byte("settings of anna@new.test")}); err != nil {
		t.Fatal(err)
	}
	sent := envelope("anna@b.test", 600, week.Add(2*time.Hour))
	sent.Address = "carl@b.test"
	put(t, s, sent, Quota{}, devOf("carl@b.test"))
	waiting := envelope("carl@b.test", 5000, week.Add(time.Hour))
	waiting.Address = "anna@new.test"
	put(t, s, waiting, Quota{}, dev)
	up, err := s.BeginUpload(ctx, UploadSpec{Sender: "anna@b.test", Size: 10000, Resumable: true, ID: randBytes(16), Expires: week.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	up.Close()
	token := randBytes(16)
	if _, err := s.AddDomain(ctx, HostedDomain{Domain: "empty.test", Owner: "anna@b.test", Token: token, State: DomainPending}, ClaimLimits{PerOwner: 5, Pending: 5, Adds: 5, Window: time.Hour}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.AddGrant(ctx, []byte("grant"), "empty.test", "anna@b.test", "", week.Unix(), 5, now); err != nil {
		t.Fatal(err)
	}

	ask(t, s, "anna@b.test", "anna@new.test", week)
	clk.Advance(7 * 24 * time.Hour)
	d, err := s.DeletePerson(ctx, "anna@b.test", freeing([]byte("standing of anna")), clk.Now())
	if err != nil || len(d.Addresses) != 2 || len(d.Domains) != 1 || d.Domains[0] != "empty.test" {
		t.Fatalf("deleted %+v %v", d, err)
	}
	checkInvariants(t, s)
	// The letter that waited goes back.
	back, err := s.DueReturns(ctx, clk.Now(), 100)
	if err != nil || len(back) != 1 || !bytes.Equal(back[0].EnvelopeID, waiting.ID) || back[0].Sender != "carl@b.test" || back[0].Reason != ReasonClosed {
		t.Fatalf("returned: %+v %v", back, err)
	}
	// Her own letters have run out too by now, and come back to nobody.
	clk.Advance(7 * 24 * time.Hour)
	for more := true; more; {
		if _, more, err = s.ExpireBatch(ctx, clk.Now(), 100); err != nil {
			t.Fatal(err)
		}
	}
	for _, text := range []string{"anna@b.test", "anna@new.test", "standing of anna", string(dev)} {
		if at := traces(t, s, text); len(at) != 0 {
			t.Errorf("%q is still in %s", text, strings.Join(at, ", "))
		}
	}
	// What stays: the names, and what counts for the account.
	for _, a := range []string{"anna@b.test", "anna@new.test"} {
		if used, err := s.NameIssued(ctx, nameOf(a)); err != nil || !used {
			t.Errorf("the name %s is free: %v", a, err)
		}
		if gone, err := s.Deleted(ctx, a); err != nil || !gone {
			t.Errorf("%s does not count as deleted: %v", a, err)
		}
		if err := s.Register(ctx, Registration{Address: a, NameHash: nameOf(a), Skeleton: randBytes(32), Record: []byte("r"), DeviceID: randBytes(32)}, now); !errors.Is(err, ErrNameTaken) {
			t.Errorf("%s registered again: %v", a, err)
		}
	}
	if n := count(t, s, `SELECT COUNT(*) FROM reg_places_freed WHERE account = ?`, account); n != 1 {
		t.Errorf("places the account freed: %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM address_changes WHERE account = ?`, account); n != 1 {
		t.Errorf("changes of the account: %d", n)
	}

	// What was on its way then finds nobody, goes back at once and leaves
	// nothing.
	late := envelope("carl@b.test", 100, clk.Now().Add(time.Hour))
	late.Address = "anna@b.test"
	if err := s.PutItem(ctx, late, [][]byte{dev}, Quota{}); err != nil {
		t.Errorf("a late letter: %v", err)
	}
	if lost, _, err := s.ExpireBatch(ctx, clk.Now(), 100); err != nil || len(lost) != 1 || !bytes.Equal(lost[0].ID, late.ID) {
		t.Errorf("the late letter: %+v %v", lost, err)
	}
	if err := s.Block(ctx, "anna@b.test", nameOf("eve@c.test")); err != nil {
		t.Error(err)
	}
	if err := s.PutAddressSettings(ctx, "anna@new.test", Settings{Version: 1, Data: []byte("late")}); !errors.Is(err, ErrConflict) {
		t.Errorf("late settings: %v", err)
	}
	if at := traces(t, s, "anna@"); len(at) != 0 {
		t.Errorf("afterwards in %s", strings.Join(at, ", "))
	}
	checkInvariants(t, s)

	// Nor in a backup taken now, in any byte of the file: only what is kept
	// under the hash of the account stays, as in the database.
	out := filepath.Join(t.TempDir(), "backup.db")
	if err := Backup(ctx, filepath.Join(dir, "postoffice.db"), out); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range [][]byte{[]byte("anna@"), []byte("standing of anna"), []byte("settings of anna"), dev} {
		if bytes.Contains(data, text) {
			t.Errorf("the backup holds %q", text)
		}
	}
	if !bytes.Contains(data, []byte("carl@b.test")) {
		t.Error("the backup lacks the address of somebody else")
	}
}

// TestDeletedOwnerOfADomain: a hosted domain with addresses of other people
// is served on without its owner; one nobody else uses goes.
func TestDeletedOwnerOfADomain(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	person(t, s, "owner@b.test", nil, now)
	execSQL := func(q string, args ...any) {
		t.Helper()
		if _, err := s.execW(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"used.test", "own.test"} {
		if _, err := s.AddDomain(ctx, HostedDomain{Domain: d, Owner: "owner@b.test", Token: randBytes(16), State: DomainPending}, ClaimLimits{PerOwner: 5, Pending: 5}, now); err != nil {
			t.Fatal(err)
		}
		execSQL(`UPDATE reg_domains SET state = ? WHERE domain = ?`, DomainActive, d)
	}
	for _, a := range []string{"carl@used.test", "self@own.test"} {
		grant := []byte("grant " + a)
		_, domain, _ := strings.Cut(a, "@")
		if err := s.AddGrant(ctx, grant, domain, "owner@b.test", a, now.Add(time.Hour).Unix(), 5, now); err != nil {
			t.Fatal(err)
		}
		if a == "self@own.test" {
			// The owner's own address there, by a change.
			c := changeTo("owner@b.test", 1, a, 1)
			c.GrantHash, c.HostedDomain, c.MaxHostedAddresses = grant, domain, 5
			mustChange(t, s, c, now)
			continue
		}
		if err := s.Register(ctx, Registration{Address: a, NameHash: nameOf(a), Skeleton: randBytes(32), Record: []byte("r"), DeviceID: devOf(a), GrantHash: grant, HostedDomain: domain, MaxHostedAddresses: 5}, now); err != nil {
			t.Fatal(err)
		}
	}
	ask(t, s, "owner@b.test", "self@own.test", now)
	d, err := s.DeletePerson(ctx, "owner@b.test", freeing(), now)
	if err != nil || len(d.Domains) != 1 || d.Domains[0] != "own.test" {
		t.Fatalf("%+v %v", d, err)
	}
	served, err := s.ServedDomains(ctx)
	if err != nil || len(served) != 1 || served[0] != "used.test" {
		t.Fatalf("served: %v %v", served, err)
	}
	if at := traces(t, s, "owner@b.test"); len(at) != 0 {
		t.Fatalf("the owner is still in %v", at)
	}
	if rec, _, err := s.Record(ctx, "carl@used.test"); err != nil || string(rec) != "r" {
		t.Fatalf("the address of somebody else: %v", err)
	}
	if at, err := s.AddressClosed(ctx, "carl@used.test"); err != nil || !at.IsZero() {
		t.Fatalf("closed: %v %v", at, err)
	}
}

// addressTables says for each table with a column that names an address
// or a person what a change (change.go) and a deletion (delete.go) do with
// it. A new table fails the test until somebody decided.
var addressTables = map[string]string{
	"addresses":            "change: the old row stays, left; deletion: deleted",
	"record_history":       "change: stays; deletion: deleted",
	"devices":              "change: follows; deletion: deleted",
	"items":                "change: address follows, sender stays the person; deletion: returned, sent ones run out",
	"item_pending":         "change: follows; deletion: deleted",
	"blocks":               "under the person; deletion: deleted",
	"address_settings":     "change: replaced; deletion: deleted",
	"address_left":         "change: gets a row; deletion: deleted",
	"address_people":       "under the person; deletion: deleted",
	"address_deletions":    "under the person; done or cancelled",
	"reg_address_accounts": "under the person; deletion: deleted",
	"reg_rebinds":          "change: follows; deletion: deleted",
	"reg_domains":          "owner is the person; deletion: dropped or without owner",
	"reg_grants":           "owner is the person, address a name granted; deletion: deleted",
	"reg_hosted_addresses": "change: stays, owner is the person; deletion: deleted, or without owner",
	"reg_moves":            "change: stays; deletion: deleted",
	"kt_inbox":             "change: stays; deletion: deleted",
	"kt_stuck":             "change: stays; deletion: deleted",
	"kt_former_devices":    "change: stays; deletion: deleted",
	"kt_queue":             "change: stays; deletion: the address goes, the leaf stays",
	"outbox_returns":       "the address the sender has when the letter goes back; runs out",
	"sender_standing":      "keyed hash of the person; deletion: deleted",
}

func TestEveryTableWithAnAddressIsDecidedOn(t *testing.T) {
	s, _, _ := openTest(t)
	rows, err := s.rdb.QueryContext(ctx, `SELECT m.name, p.name FROM sqlite_master m JOIN pragma_table_info(m.name) p
		WHERE m.type = 'table' AND (p.name IN ('address', 'person', 'owner', 'sender', 'recipient') OR p.name LIKE '%address%')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var table, col string
		if err := rows.Scan(&table, &col); err != nil {
			t.Fatal(err)
		}
		seen[table] = true
		if addressTables[table] == "" {
			t.Errorf("%s.%s names an address: say in addressTables what a change and a deletion do with it", table, col)
		}
	}
	for table := range addressTables {
		if !seen[table] {
			t.Errorf("%s has no column with an address any more", table)
		}
	}
}
