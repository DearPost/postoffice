package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// What an account used comes back by steps (PROTOCOL.md, sections 6.8 and
// 9.1).

const day24 = 24 * time.Hour

func TestStepWait(t *testing.T) {
	const week, month, year = 7 * day24, 30 * day24, 365 * day24
	for _, c := range []struct {
		before, set int
		want        time.Duration
	}{
		{0, 3, week}, {2, 3, week}, {3, 3, month}, {5, 3, month}, {6, 3, year}, {7, 3, year}, {100, 3, year},
		{0, 10, week}, {9, 10, week}, {10, 10, month}, {19, 10, month}, {20, 10, year}, {1000, 10, year},
		{0, 1, week}, {1, 1, month}, {2, 1, year}, {3, 1, year},
		{0, 0, week}, {2, 0, year}, // no limit is 0; it must not divide by it
	} {
		if got := stepWait(c.before, c.set); got != c.want {
			t.Errorf("%d before in sets of %d: %v, want %v", c.before, c.set, got, c.want)
		}
	}
}

// room checks what AccountPlaces says.
func room(t testing.TB, s *Store, account []byte, ownDomain bool, now time.Time, left int, next time.Time) {
	t.Helper()
	r, err := s.AccountPlaces(ctx, account, ownDomain, freeing().Limits, now)
	if err != nil || r.Left != left || !r.Next.Equal(next) {
		t.Fatalf("places: %d left, next %v (%v); want %d, %v", r.Left, r.Next, err, left, next)
	}
}

// tryPerson registers an address within the places of its account.
func tryPerson(s *Store, address string, account []byte, now time.Time) error {
	return s.Register(ctx, Registration{Address: address, NameHash: nameOf(address), Skeleton: nameOf("skeleton " + address), Record: []byte("record 1 of " + address),
		DeviceID: devOf(address), Account: account, Places: freeing().Limits}, now)
}

// refused checks that err is a refusal of the kind want that names until,
// or no time if until is zero.
func refused(t testing.TB, err, want error, until time.Time) {
	t.Helper()
	var l *LimitError
	if !errors.Is(err, want) || !errors.As(err, &l) || !l.Until.Equal(until) {
		t.Fatalf("refused with %v (%+v), want %v until %v", err, l, want, until)
	}
}

// deletes asks to delete a person's address and returns what the device is
// told.
func deletes(t testing.TB, s *Store, person string, now time.Time, standing ...[]byte) Deletion {
	t.Helper()
	d, err := s.AskDeletion(ctx, person, now.Add(7*day24), freeing(standing...), Item{ID: randBytes(16)}, person, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func deleted(t testing.TB, s *Store, person string, now time.Time, standing ...[]byte) {
	t.Helper()
	if d, err := s.DeletePerson(ctx, person, freeing(standing...), now); err != nil || len(d.Addresses) == 0 {
		t.Fatalf("delete %s: %+v %v", person, d, err)
	}
}

// at0 is a time on a whole second, as the database keeps it.
func at0(clk interface{ Now() time.Time }) time.Time { return clk.Now().Truncate(time.Second) }

func TestPlacesComeBackBySteps(t *testing.T) {
	s, clk, _ := openTest(t)
	account := []byte("one person")
	now := at0(clk)
	n := 0
	register := func(now time.Time) string {
		t.Helper()
		n++
		a := fmt.Sprintf("a%d@b.test", n)
		if err := tryPerson(s, a, account, now); err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		return a
	}
	var live []string
	for range 3 {
		live = append(live, register(now))
	}
	// Three in use: nothing comes back by itself.
	refused(t, tryPerson(s, "more@b.test", account, now), ErrAccountLimit, time.Time{})
	room(t, s, account, false, now, 0, time.Time{})

	// The first set of three comes back a week after each request, the
	// second after 30 days, any other after a year, and then the steps
	// start again.
	for i, want := range []time.Duration{7 * day24, 7 * day24, 7 * day24, 30 * day24, 30 * day24, 30 * day24, 365 * day24, 7 * day24} {
		d := deletes(t, s, live[0], now)
		if !d.At.Equal(now.Add(7*day24)) || !d.PlaceAt.Equal(now.Add(want)) {
			t.Fatalf("deletion %d: %+v, asked at %v", i+1, d, now)
		}
		// Asked again later, the times stay.
		if again := deletes(t, s, live[0], now.Add(day24)); again != d {
			t.Fatalf("asked again: %+v, not %+v", again, d)
		}
		// Until its deletion, the address holds its place and says when it
		// comes back.
		refused(t, tryPerson(s, "more@b.test", account, now.Add(day24)), ErrAccountLimit, d.PlaceAt)
		deleted(t, s, live[0], d.At)
		live = live[1:]
		if want > 7*day24 {
			room(t, s, account, false, d.At, 0, d.PlaceAt)
			refused(t, tryPerson(s, "more@b.test", account, d.PlaceAt.Add(-time.Second)), ErrAccountLimit, d.PlaceAt.Add(-time.Second).Add(limitGrace))
		}
		now = d.PlaceAt
		room(t, s, account, false, now, 1, time.Time{})
		live = append(live, register(now))
	}
	checkInvariants(t, s)
}

// Three deleted in one day: each is told its own time, and a refusal names
// the first.
func TestPlacesOfDeletionsThatWait(t *testing.T) {
	s, clk, dir := openTest(t)
	account := []byte("one person")
	now := at0(clk)
	for i := range 3 {
		if err := tryPerson(s, fmt.Sprintf("a%d@b.test", i), account, now); err != nil {
			t.Fatal(err)
		}
	}
	first := deletes(t, s, "a0@b.test", now)
	second := deletes(t, s, "a1@b.test", now.Add(time.Hour))
	room(t, s, account, false, now.Add(time.Hour), 0, first.PlaceAt)
	// Kept after all: the other one is next.
	if was, err := s.CancelDeletion(ctx, "a0@b.test", Item{ID: randBytes(16)}, "a0@b.test", nil); err != nil || !was {
		t.Fatal(was, err)
	}
	room(t, s, account, false, now.Add(time.Hour), 0, second.PlaceAt)
	// The deletion is due, and the sweep has not come: the time named is
	// not in the past.
	due := second.At.Add(time.Second)
	refused(t, tryPerson(s, "b@b.test", account, due), ErrAccountLimit, due.Add(limitGrace))
	deleted(t, s, "a1@b.test", due)
	s.Close()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	room(t, s, account, false, due, 1, time.Time{})
	if err := tryPerson(s, "b@b.test", account, due); err != nil {
		t.Fatal(err)
	}
	refused(t, tryPerson(s, "c@b.test", account, due), ErrAccountLimit, time.Time{})
	// Somebody else has places of their own.
	room(t, s, []byte("another"), false, due, 3, time.Time{})
	checkInvariants(t, s)
}

// The place of a reported address is held for 30 days at least, also if
// the reports come after the request, and one whose reports faded is not.
func TestPlaceOfAReportedAddress(t *testing.T) {
	s, clk, _ := openTest(t)
	account := []byte("one person")
	now := at0(clk)
	for i := range 3 {
		if err := tryPerson(s, fmt.Sprintf("a%d@b.test", i), account, now); err != nil {
			t.Fatal(err)
		}
	}
	report := func(key string, weight float64, at time.Time) []byte {
		if err := s.AddSenderStanding(ctx, []byte(key), Standing{Reports: weight}, at); err != nil {
			t.Fatal(err)
		}
		return []byte(key)
	}
	bad := report("a0", 1, now)
	if d := deletes(t, s, "a0@b.test", now, bad); !d.PlaceAt.Equal(now.Add(30 * day24)) {
		t.Fatalf("a reported address: %+v", d)
	}
	// Reported while it waits for its deletion.
	d := deletes(t, s, "a1@b.test", now, []byte("a1"))
	if !d.PlaceAt.Equal(d.At) {
		t.Fatalf("not reported yet: %+v", d)
	}
	late := report("a1", 0.5, now.Add(3*day24))
	deleted(t, s, "a1@b.test", d.At, late)
	room(t, s, account, false, d.At, 0, now.Add(30*day24))
	// The reports about another are long past.
	old := report("a2", 1, now.Add(-90*day24))
	if d := deletes(t, s, "a2@b.test", now, old); !d.PlaceAt.Equal(d.At) {
		t.Fatalf("reports long past: %+v", d)
	}
}

// An address left for another post office gives its place back by the same
// steps as one deleted, and deleting what was left of it afterwards adds
// nothing.
func TestPlaceOfAnAddressLeftForAnotherOffice(t *testing.T) {
	s, clk, _ := openTest(t)
	account := []byte("one person")
	now := at0(clk)
	for i := range 3 {
		if err := tryPerson(s, fmt.Sprintf("a%d@b.test", i), account, now); err != nil {
			t.Fatal(err)
		}
	}
	away := func(i int, now time.Time, standing ...[]byte) {
		t.Helper()
		if err := s.MoveAway(ctx, changeTo(fmt.Sprintf("a%d@b.test", i), 1, fmt.Sprintf("a%d@else.test", i), 1).Leaving, freeing(standing...), now.Add(7*day24), now); err != nil {
			t.Fatal(err)
		}
	}
	away(0, now)
	room(t, s, account, false, now, 0, now.Add(7*day24))
	if err := s.AddSenderStanding(ctx, []byte("a1"), Standing{Reports: 1}, now); err != nil {
		t.Fatal(err)
	}
	away(1, now, []byte("a1"))
	room(t, s, account, false, now.Add(7*day24), 1, now.Add(30*day24))
	if d := deletes(t, s, "a0@b.test", now); !d.PlaceAt.IsZero() {
		t.Fatalf("a place given up already: %+v", d)
	}
	deleted(t, s, "a0@b.test", now.Add(7*day24))
	room(t, s, account, false, now.Add(7*day24), 1, now.Add(30*day24))
	// What stays is forgotten once it counts for nothing.
	if err := s.PruneRegistration(ctx, now.Add(365*day24-time.Second), time.Hour, time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM reg_places_freed`); n != 2 {
		t.Fatalf("%d places within the year", n)
	}
	if err := s.PruneRegistration(ctx, now.Add(365*day24), time.Hour, time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM reg_places_freed`); n != 0 {
		t.Fatalf("%d places after the year", n)
	}
}

func TestChangesComeBackBySteps(t *testing.T) {
	s, clk, _ := openTest(t)
	now := at0(clk)
	person(t, s, "a0@b.test", []byte("one person"), now)
	limits := ChangeLimits{Others: 3, OwnDomain: 10}
	n := 0
	change := func(now time.Time) error {
		c := changeTo(fmt.Sprintf("a%d@b.test", n), 1, fmt.Sprintf("a%d@b.test", n+1), 1)
		c.Limits = limits
		err := s.ChangeAddress(ctx, c, now)
		if err == nil {
			n++
		}
		return err
	}
	left := func(now time.Time, want int, next time.Time) {
		t.Helper()
		r, err := s.ChangesLeft(ctx, "a0@b.test", false, limits, now)
		if err != nil || r.Left != want || !r.Next.Equal(next) {
			t.Fatalf("changes: %+v %v, want %d, %v", r, err, want, next)
		}
	}
	for set, wait := range []time.Duration{7 * day24, 30 * day24, 365 * day24} {
		for i := range 3 {
			left(now, 3-i, time.Time{})
			now = now.Add(time.Hour) // the wait counts from the last one
			if err := change(now); err != nil {
				t.Fatalf("set %d, change %d: %v", set+1, i+1, err)
			}
		}
		next := now.Add(wait)
		left(now, 0, next)
		refused(t, change(next.Add(-time.Second)), ErrChangeLimit, next)
		left(next, 3, time.Time{})
		now = next
	}
	// A year later the steps start again.
	for range 3 {
		if err := change(now); err != nil {
			t.Fatal(err)
		}
	}
	left(now, 0, now.Add(7*day24))
	// A set not used up is whole again a year after its last change.
	now = now.Add(7 * day24)
	if err := change(now); err != nil {
		t.Fatal(err)
	}
	left(now.Add(365*day24-time.Second), 2, time.Time{})
	left(now.Add(365*day24), 3, time.Time{})
	// The operator may change the limit meanwhile.
	limits.Others = 5
	left(now, 4, time.Time{})
	limits.Others = 1
	left(now, 1, time.Time{})
	// What counts for nothing is forgotten.
	if err := s.PruneRegistration(ctx, now.Add(365*day24), time.Hour, time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM address_changes`); n != 0 {
		t.Fatalf("%d changes after a year", n)
	}
}

// Addresses on a domain hosted for a person of the same account have places
// of their own, and keep that kind through a change.
func TestPlacesOnOwnDomains(t *testing.T) {
	s, clk, _ := openTest(t)
	account, now := []byte("one person"), at0(clk)
	if err := tryPerson(s, "anna@b.test", account, now); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 12)
	for i := range names {
		names[i] = fmt.Sprintf("n%d", i)
	}
	hostDomain(t, s, "anna@b.test", "anna.test", now, names...)
	register := func(name string, account []byte) error {
		a := name + "@anna.test"
		return s.Register(ctx, Registration{Address: a, NameHash: nameOf(a), Skeleton: nameOf("skeleton " + a), Record: []byte("r"), DeviceID: devOf(a),
			GrantHash: []byte("grant " + a), HostedDomain: "anna.test", MaxHostedAddresses: 100, Account: account, Places: freeing().Limits}, now)
	}
	for _, c := range []struct {
		account []byte
		hosts   bool
	}{{account, true}, {[]byte("another"), false}, {nil, false}} {
		if hosts, err := s.HostsDomainOf(ctx, "anna.test", c.account); err != nil || hosts != c.hosts {
			t.Fatalf("hosted for %q: %v %v", c.account, hosts, err)
		}
	}
	for _, n := range names[:10] {
		if err := register(n, account); err != nil {
			t.Fatal(err)
		}
	}
	room(t, s, account, false, now, 2, time.Time{})
	room(t, s, account, true, now, 0, time.Time{})
	refused(t, register(names[10], account), ErrAccountLimit, time.Time{})
	// Somebody else on the domain uses a place of their own account.
	if err := register(names[10], []byte("another")); err != nil {
		t.Fatal(err)
	}
	room(t, s, []byte("another"), false, now, 2, time.Time{})
	// A change frees no place: neither onto the own domain nor off it.
	if err := s.AddGrant(ctx, []byte("grant me@anna.test"), "anna.test", "anna@b.test", "me@anna.test", now.Add(time.Hour).Unix(), 50, now); err != nil {
		t.Fatal(err)
	}
	mustChange(t, s, onHosted("anna@b.test", 1, "me@anna.test"), now)
	mustChange(t, s, changeTo("n0@anna.test", 1, "n0@b.test", 1), now)
	room(t, s, account, false, now, 2, time.Time{})
	room(t, s, account, true, now, 0, time.Time{})
	d := deletes(t, s, "n0@anna.test", now)
	if !d.PlaceAt.Equal(now.Add(7 * day24)) {
		t.Fatalf("a deletion on the own domain: %+v", d)
	}
	room(t, s, account, true, now, 0, d.PlaceAt)
	room(t, s, account, false, now, 2, time.Time{})
	checkInvariants(t, s)
}

// A grant beyond the limits lets one registration in without a place, and
// its deletion gives none back.
func TestGrantBeyondTheLimits(t *testing.T) {
	s, clk, _ := openTest(t)
	account, now := []byte("one person"), at0(clk)
	for i := range 3 {
		if err := tryPerson(s, fmt.Sprintf("a%d@b.test", i), account, now); err != nil {
			t.Fatal(err)
		}
	}
	reg := func(address, code string) error {
		return s.Register(ctx, Registration{Address: address, NameHash: nameOf(address), Skeleton: nameOf("skeleton " + address), Record: []byte("r"), DeviceID: devOf(address),
			Account: account, Places: freeing().Limits, NameGrant: &NameGrant{Name: []byte(address), Code: []byte(code)}}, now)
	}
	for _, g := range []NameGrant{{Name: []byte("x@b.test"), Code: []byte("x")}, {Name: []byte("y@b.test"), Code: []byte("y"), Beyond: true}} {
		if err := s.GrantName(ctx, g, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if got, err := s.OpenNameGrant(ctx, g.Name, now); err != nil || !got.opens(g.Code) || got.Beyond != g.Beyond {
			t.Fatalf("stored grant: %+v %v", got, err)
		}
	}
	refused(t, reg("x@b.test", "x"), ErrAccountLimit, time.Time{})
	if err := reg("y@b.test", "wrong"); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("a wrong code: %v", err)
	}
	if err := reg("y@b.test", "y"); err != nil {
		t.Fatalf("beyond the limits: %v", err)
	}
	room(t, s, account, false, now, 0, time.Time{})
	if d := deletes(t, s, "y@b.test", now); !d.PlaceAt.IsZero() {
		t.Fatalf("no place, and it comes back: %+v", d)
	}
	deleted(t, s, "y@b.test", now.Add(7*day24))
	room(t, s, account, false, now.Add(7*day24), 0, time.Time{})
}

// A database in use: everyone keeps the addresses they have, and what was
// used up before comes back at once.
func TestLimitsMigration(t *testing.T) {
	dir := t.TempDir()
	all := migrations
	migrations = slices.DeleteFunc(slices.Clone(all), func(m migration) bool { return m.name >= "0902" && m.name < "1" })
	defer func() { migrations = all }()
	if len(migrations) != len(all)-1 {
		t.Fatal("the migration is gone, or there are later ones")
	}
	db := openAtRaw(t, filepath.Join(dir, "postoffice.db"))
	migrations = all
	clk := newClock()
	now := at0(clk)
	due := now.Add(3 * day24)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		// The account registered three addresses: anna, whose address was
		// changed three times; carl, who left for another post office; and
		// one that was deleted. It hosts a domain with an address of its
		// own there, and one of somebody else. The owner of another domain,
		// which passed on, deleted their address.
		{`INSERT INTO reg_accounts(account, issued) VALUES (x'01', 3), (x'02', 1), (x'03', 3)`, nil},
		{`INSERT INTO addresses(address, version, record, created, person, left_at) VALUES
			('anna@b.test', 1, x'01', 1, 'anna@b.test', 5), ('anna3@b.test', 1, x'01', 1, 'anna@b.test', 0),
			('carl@b.test', 1, x'01', 1, 'carl@b.test', 6), ('me@anna.test', 1, x'01', 1, '', 0), ('you@anna.test', 1, x'01', 1, '', 0),
			('p1@b.test', 1, x'01', 1, '', 0), ('p2@b.test', 1, x'01', 1, '', 0), ('p3@b.test', 1, x'01', 1, '', 0)`, nil},
		{`INSERT INTO reg_address_accounts(address, account) VALUES ('anna@b.test', x'01'), ('carl@b.test', x'01'), ('me@anna.test', x'01'), ('you@anna.test', x'02'),
			('p1@b.test', x'03'), ('p2@b.test', x'03'), ('p3@b.test', x'03')`, nil},
		{`INSERT INTO reg_hosted_addresses(address, domain, owner) VALUES ('me@anna.test', 'anna.test', 'anna@b.test'), ('you@anna.test', 'anna.test', 'anna@b.test')`, nil},
		{`INSERT INTO reg_hosted_addresses(address, domain, owner, closed) VALUES ('them@sold.test', 'sold.test', 'gone@b.test', 7)`, nil},
		{`INSERT INTO address_changes(account, changes, own_domain_changes) VALUES (x'01', 3, 10)`, nil},
		{`INSERT INTO address_people(person, changes, own_domain_changes) VALUES ('dora@b.test', 3, 1)`, nil},
		{`INSERT INTO address_deletions(person, at) VALUES ('p1@b.test', ?), ('eve@b.test', ?)`, []any{due.Unix(), due.Unix()}},
		{`INSERT INTO reg_name_grants(name, code, expires) VALUES (x'07', x'08', ?)`, []any{due.Unix()}},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	db.Close()
	s := openAt(t, dir, testArea, clk)
	defer s.Close()
	one, two, three := []byte{1}, []byte{2}, []byte{3}
	room(t, s, one, false, now, 2, time.Time{})
	room(t, s, one, true, now, 9, time.Time{})
	room(t, s, two, false, now, 2, time.Time{})
	room(t, s, three, false, now, 0, due)
	for _, p := range []string{"anna@b.test", "dora@b.test"} {
		if n, own := changes(t, s, p, false, now), changes(t, s, p, true, now); n != 0 || own != 0 {
			t.Errorf("%s made %d changes, %d on own domains", p, n, own)
		}
	}
	if d, err := s.DeletionAt(ctx, "p1@b.test"); err != nil || !d.At.Equal(due) || !d.PlaceAt.Equal(due) {
		t.Errorf("a deletion that waits: %+v %v", d, err)
	}
	if d, err := s.DeletionAt(ctx, "eve@b.test"); err != nil || !d.At.Equal(due) || !d.PlaceAt.IsZero() {
		t.Errorf("one without an account: %+v %v", d, err)
	}
	if g, err := s.OpenNameGrant(ctx, []byte{7}, now); err != nil || !g.opens([]byte{8}) || g.Beyond {
		t.Errorf("a grant of a name: %+v %v", g, err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM reg_hosted_addresses WHERE owner = 'anna@b.test' OR address = 'them@sold.test' AND instr(owner, '@') = 0 AND closed = 7`); n != 3 {
		t.Errorf("%d of 3 hosted addresses have the right owner", n)
	}
	deleted(t, s, "p1@b.test", due)
	room(t, s, three, false, due, 1, time.Time{})
}
