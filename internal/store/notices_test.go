package store

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

type noticeWorld struct {
	t   *testing.T
	s   *Store
	clk *testClock
	dir string
}

func newNoticeWorld(t *testing.T) *noticeWorld {
	s, clk, dir := openTest(t)
	return &noticeWorld{t, s, clk, dir}
}

// phone adds a device with a push handle.
func (n *noticeWorld) phone(address, dev string, more ...string) {
	n.t.Helper()
	ids := [][]byte{[]byte(dev)}
	for _, d := range more {
		ids = append(ids, []byte(d))
	}
	addDevice(n.t, n.s, address, ids[0])
	if len(more) > 0 {
		if err := n.s.UpdateRecord(ctx, address, 1, 2, []byte("record 2"), ids, n.clk.Now()); err != nil {
			n.t.Fatal(err)
		}
	}
	for _, d := range ids {
		if err := n.s.SetPushHandle(ctx, d, "https://push.test", append([]byte("handle of "), d...), n.clk.Now().Add(90*day24)); err != nil {
			n.t.Fatal(err)
		}
	}
}

func (n *noticeWorld) letter(address, id, sender string, devices ...string) {
	n.t.Helper()
	var ids [][]byte
	for _, d := range devices {
		ids = append(ids, []byte(d))
	}
	if err := n.s.PutItem(ctx, Item{Kind: KindEnvelope, ID: []byte(id), Address: address, Sender: sender, Expires: n.clk.Now().Add(7 * day24).Unix(), Data: []byte(address + id)},
		ids, Quota{Total: 1 << 20}); err != nil {
		n.t.Fatal(err)
	}
}

func (n *noticeWorld) ack(dev string, ids ...string) {
	n.t.Helper()
	var acks []AckRef
	for _, id := range ids {
		acks = append(acks, AckRef{Kind: KindEnvelope, ID: []byte(id), Device: []byte(dev)})
	}
	if err := n.s.AckMany(ctx, acks); err != nil {
		n.t.Fatal(err)
	}
}

// round does what the sender does and returns what each device was sent,
// as "device:notice", with every signal taken.
func (n *noticeWorld) round(blocked ...string) []string {
	n.t.Helper()
	n.raise(blocked...)
	var sent []string
	for range 4 {
		var ups []PushUpdate
		for _, r := range due(n.t, n.s, n.clk.Now()) {
			if r.Pending || r.Refill {
				sent = append(sent, string(r.DeviceID)+":"+r.Notice)
			}
			ups = append(ups, PushUpdate{DeviceID: r.DeviceID, Gen: r.Gen, Action: PushDone, Rest: r.Rest})
		}
		if err := n.s.UpdatePushes(ctx, ups); err != nil {
			n.t.Fatal(err)
		}
	}
	slices.Sort(sent)
	return sent
}

func (n *noticeWorld) raise(blocked ...string) {
	n.t.Helper()
	d, err := n.s.DueNotices(ctx, n.clk.Now(), 100)
	if err != nil {
		n.t.Fatal(err)
	}
	for i := range d {
		d[i].Blocked = slices.Contains(blocked, d[i].Sender)
	}
	if err := n.s.RaiseNotices(ctx, d, n.clk.Now()); err != nil {
		n.t.Fatal(err)
	}
}

func (n *noticeWorld) want(what string, got []string, want ...string) {
	n.t.Helper()
	if !slices.Equal(got, want) {
		n.t.Fatalf("%s: sent %q, want %q", what, got, want)
	}
}

// One notice in an absence, however many letters come, and another one in
// the next absence.
func TestOneNoticePerAbsence(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone")
	n.letter("bob@x.test", "l1", "a@y.test", "phone")
	n.want("at once", n.round(), "phone:")
	n.clk.Advance(day24 - time.Second)
	n.want("before the day is over", n.round())
	n.clk.Advance(time.Second)
	n.want("after a day", n.round(), "phone:letters")
	n.want("again", n.round())

	// A stranger writes ten more over the next days. Each wakes the phone
	// as any letter does; no other notice comes, also on the day when the
	// first letter goes back.
	for i := range 10 {
		n.letter("bob@x.test", fmt.Sprintf("more %d", i), "stranger@y.test", "phone")
		n.want("a further letter", n.round(), "phone:")
		n.clk.Advance(day24 / 2)
		n.want("half a day later", n.round())
	}
	n.clk.Advance(3 * day24) // all but the last ones went back
	if _, _, err := n.s.ExpireBatch(ctx, n.clk.Now(), 100); err != nil {
		t.Fatal(err)
	}
	n.want("days later", n.round())

	// The phone is back, and away again.
	for _, it := range pending(t, n.s, []byte("phone")) {
		n.ack("phone", string(it.ID))
	}
	n.letter("bob@x.test", "l2", "a@y.test", "phone")
	n.want("at once", n.round(), "phone:")
	n.clk.Advance(day24)
	n.want("the next absence", n.round(), "phone:letters")
}

func TestNoNoticeOnceFetched(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone", "tablet", "mac")
	n.letter("bob@x.test", "l1", "a@y.test", "phone", "tablet")
	n.round()

	// One device has it: the others get it from there, and the person
	// knows of it.
	n.ack("phone", "l1")
	n.clk.Advance(2 * day24)
	n.want("fetched by one", n.round())

	// Only the devices the envelope waits for are told.
	n.letter("bob@x.test", "l2", "a@y.test", "phone", "tablet")
	n.round()
	n.clk.Advance(day24)
	n.raise()
	// Fetched between the mark and the signal: the tablet, which it still
	// waits for, is woken without a word.
	n.ack("phone", "l2")
	n.want("fetched after the mark", n.round(), "tablet:")

	n.letter("bob@x.test", "l3", "a@y.test", "phone", "tablet")
	n.round()
	n.clk.Advance(day24)
	n.want("not the mac", n.round(), "phone:letters", "tablet:letters")
}

// Old email has no sender the post office knows; it waits like a letter.
func TestNoticeOfOldEmailAndBlocks(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone")
	n.letter("bob@x.test", "l1", "bad@y.test", "phone")
	n.round()
	n.clk.Advance(day24)
	n.want("blocked after it was accepted", n.round("bad@y.test"))
	n.letter("bob@x.test", "old", "", "phone")
	n.round()
	n.clk.Advance(day24)
	n.want("old email", n.round("bad@y.test"), "phone:letters")
}

// An envelope the app cannot open stays unacknowledged for its 7 days. On a
// phone in daily use it causes no notice, also not once it was due.
func TestNoNoticeForWhatTheDevicePassedOver(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone")
	n.letter("bob@x.test", "broken", "a@y.test", "phone")
	n.clk.Advance(time.Hour)
	n.letter("bob@x.test", "good", "a@y.test", "phone")
	n.round()
	n.ack("phone", "good")
	n.clk.Advance(day24)
	n.want("a broken one is left", n.round())

	// The device is away then: what comes after is announced.
	n.letter("bob@x.test", "next", "a@y.test", "phone")
	n.round()
	n.clk.Advance(day24)
	n.want("the next absence", n.round(), "phone:letters")
	// And an acknowledgement of a newer one takes the mark as well.
	n.letter("bob@x.test", "newer", "a@y.test", "phone")
	n.ack("phone", "newer")
	n.letter("bob@x.test", "last", "a@y.test", "phone")
	n.round()
	n.clk.Advance(day24)
	n.want("after the mark was passed over", n.round(), "phone:letters")
}

// A crash after the mark loses no notice, and gives none twice.
func TestNoticeSurvivesRestart(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone")
	n.letter("bob@x.test", "l1", "a@y.test", "phone")
	n.round()
	n.clk.Advance(day24)
	n.raise()
	restart := func() {
		n.s.kill()
		n.s = openAt(t, n.dir, testArea, n.clk)
	}
	restart()
	defer func() { n.s.Close() }()
	n.want("after a restart between the mark and the signal", n.round(), "phone:letters")
	restart()
	n.want("after the signal", n.round())
	// And one before the mark.
	n.ack("phone", "l1")
	n.letter("bob@x.test", "l2", "a@y.test", "phone")
	n.round()
	restart()
	n.clk.Advance(day24)
	n.want("due while down", n.round(), "phone:letters")
}

// A gateway that says "later", or is down for days, delays the notice but
// does not lose it, and it is dropped once it is not true any more.
func TestNoticeWaitsForTheGateway(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone")
	n.letter("bob@x.test", "l1", "a@y.test", "phone")
	n.round()
	n.clk.Advance(day24)
	n.raise()
	later := func(d time.Duration) {
		t.Helper()
		r := due(t, n.s, n.clk.Now())
		if len(r) != 1 || r[0].Notice != dearpost.NoticeLetters {
			t.Fatalf("%+v", r)
		}
		if err := n.s.UpdatePushes(ctx, []PushUpdate{{DeviceID: r[0].DeviceID, Gen: r[0].Gen, Action: PushAt, Due: n.clk.Now().Add(d), Since: n.clk.Now(), Attempt: true}}); err != nil {
			t.Fatal(err)
		}
		n.want("while it waits", n.round())
		n.clk.Advance(d)
		if err := n.s.PrunePush(ctx, n.clk.Now(), day24); err != nil {
			t.Fatal(err)
		}
	}
	later(20 * time.Minute)
	later(3 * day24)
	n.want("three days later", n.round(), "phone:letters")

	n.letter("bob@x.test", "l2", "a@y.test", "phone")
	n.round()
	n.ack("phone", "l1", "l2")
	n.letter("bob@x.test", "l3", "a@y.test", "phone")
	n.round()
	n.clk.Advance(day24)
	n.raise()
	later(time.Hour)
	n.ack("phone", "l3")
	n.want("fetched while it waited", n.round())
	if c := outbox(t, n.s); c != 0 {
		t.Fatalf("%d wake-ups left", c)
	}
}

func (n *noticeWorld) warn(id string, devices ...string) {
	n.t.Helper()
	var ids [][]byte
	for _, d := range devices {
		ids = append(ids, []byte(d))
	}
	if err := n.s.UpdateRecordTelling(ctx, "bob@x.test", 2, 3, []byte("record 3"), [][]byte{[]byte("phone"), []byte("tablet"), []byte(id)},
		DeviceNews{Added: []Alert{{Item: Item{ID: []byte(id), Expires: n.clk.Now().Add(7 * day24).Unix(), Data: []byte("alert " + id)}, Devices: ids}}}, n.clk.Now()); err != nil {
		n.t.Fatal(err)
	}
}

// A warning wakes every device at once. Each device that has not fetched it
// after 25 minutes gets one notice, also when another one has.
func TestWarningNotice(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone", "tablet")
	n.warn("new", "phone", "tablet")
	n.want("at once", n.round(), "phone:", "tablet:")
	n.clk.Advance(20 * time.Minute)
	n.want("20 minutes", n.round())
	if err := n.s.Ack(ctx, KindDevice, []byte("new"), []byte("tablet")); err != nil {
		t.Fatal(err)
	}
	n.clk.Advance(5 * time.Minute)
	n.want("25 minutes", n.round(), "phone:security")
	n.clk.Advance(3 * day24)
	n.want("days later", n.round())

	// The person revokes the added device on the tablet: nothing is left.
	if err := n.s.UpdateRecordTelling(ctx, "bob@x.test", 3, 4, []byte("record 4"), [][]byte{[]byte("phone"), []byte("tablet")}, DeviceNews{Settled: [][]byte{[]byte("new")}}, n.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if p := pending(t, n.s, []byte("phone")); len(p) != 0 {
		t.Fatalf("%d items left", len(p))
	}
}

// Confirmed or revoked before the 25 minutes are over, or while the notice
// waited for the gateway: no late alarm.
func TestNoLateAlarm(t *testing.T) {
	for _, mark := range []bool{false, true} {
		n := newNoticeWorld(t)
		n.phone("bob@x.test", "phone", "tablet")
		n.warn("new", "phone", "tablet")
		n.round()
		if mark {
			n.clk.Advance(WarningNoticeAfter)
			n.raise()
		}
		if err := n.s.UpdateRecordTelling(ctx, "bob@x.test", 3, 4, []byte("record 4"), [][]byte{[]byte("phone"), []byte("tablet"), []byte("new")}, DeviceNews{Settled: [][]byte{[]byte("new")}}, n.clk.Now()); err != nil {
			t.Fatal(err)
		}
		n.clk.Advance(day24)
		n.want("settled", n.round())
	}
}

// Somebody with the phone in hand asks for the deletion of the address:
// each other device that has not fetched the item is warned once. Taken
// back before that, or while the notice waited for the gateway, there is no
// late alarm, and what says so is no warning. A second request warns anew.
func TestDeletionNotice(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone", "tablet", "mac")
	others := [][]byte{[]byte("tablet"), []byte("mac")}
	item := func(id string) Item {
		return Item{ID: []byte(id), Expires: n.clk.Now().Add(7 * day24).Unix(), Data: []byte("address notice " + id)}
	}
	ask := func(id string) {
		t.Helper()
		if _, err := n.s.AskDeletion(ctx, "bob@x.test", n.clk.Now().Add(7*day24), freeing(), item(id), "bob@x.test", others, n.clk.Now()); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(id string) {
		t.Helper()
		if waited, err := n.s.CancelDeletion(ctx, "bob@x.test", item(id), "bob@x.test", others); err != nil || !waited {
			t.Fatal(waited, err)
		}
	}
	ask("one")
	n.want("at once", n.round(), "mac:", "tablet:")
	if err := n.s.Ack(ctx, KindAddress, []byte("one"), []byte("mac")); err != nil {
		t.Fatal(err)
	}
	n.clk.Advance(WarningNoticeAfter - time.Minute)
	n.want("too early", n.round())
	ask("again") // changes nothing, and warns nobody again
	n.clk.Advance(time.Minute)
	n.want("25 minutes", n.round(), "tablet:security")
	n.clk.Advance(day24)
	n.want("a day later", n.round())
	keep("kept one")
	n.want("kept", n.round(), "mac:", "tablet:")
	n.clk.Advance(day24)
	n.want("kept is no warning", n.round())

	for _, marked := range []bool{false, true} {
		id := fmt.Sprint("marked ", marked)
		ask(id)
		n.want(id, n.round(), "mac:", "tablet:")
		if marked {
			n.clk.Advance(WarningNoticeAfter)
			n.raise()
		}
		keep("kept " + id)
		n.want(id+", kept", n.round(), "mac:", "tablet:")
		n.clk.Advance(day24)
		n.want(id+", a day later", n.round())
	}
}

// A device can be due both: the warning goes first, and neither is lost.
func TestWarningAndLetters(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone", "tablet")
	n.letter("bob@x.test", "l1", "a@y.test", "phone")
	n.round()
	n.clk.Advance(day24 - WarningNoticeAfter)
	n.warn("new", "phone")
	n.round()
	n.clk.Advance(WarningNoticeAfter)
	n.raise()
	r := due(t, n.s, n.clk.Now())
	if len(r) != 1 || r[0].Notice != dearpost.NoticeSecurity {
		t.Fatalf("first %+v", r)
	}
	n.want("both", n.round(), "phone:letters", "phone:security")
}

// Many addresses at once, as after a long outage: a round takes its share,
// in the order they fell due, and the rest stays for the next one.
func TestManyNoticesAtOnce(t *testing.T) {
	n := newNoticeWorld(t)
	const people = 250
	for i := range people {
		a, d := fmt.Sprintf("p%d@x.test", i), fmt.Sprintf("phone %d", i)
		n.phone(a, d)
		n.letter(a, fmt.Sprintf("l%d", i), "a@y.test", d)
	}
	for outbox(t, n.s) > 0 {
		n.round()
	}
	n.clk.Advance(3 * day24)
	total := 0
	for i := range 3 {
		n.raise()
		if want := min(people, 100*(i+1)); outbox(t, n.s) != want {
			t.Fatalf("round %d: %d queued, want %d", i, outbox(t, n.s), want)
		}
	}
	for outbox(t, n.s) > 0 {
		for _, s := range n.round() {
			if !strings.HasSuffix(s, ":letters") {
				t.Fatal(s)
			}
			total++
		}
	}
	if total != people {
		t.Fatalf("%d notices for %d people", total, people)
	}
}

// A letter whose bytes were lost, or that has no device left, is never due.
func TestNoNoticeForWhatIsGone(t *testing.T) {
	n := newNoticeWorld(t)
	n.phone("bob@x.test", "phone", "tablet")
	n.letter("bob@x.test", "l1", "a@y.test", "tablet")
	n.round()
	if err := n.s.UpdateRecord(ctx, "bob@x.test", 2, 3, []byte("record 3"), [][]byte{[]byte("phone")}, n.clk.Now()); err != nil {
		t.Fatal(err)
	}
	n.clk.Advance(day24)
	if d, err := n.s.DueNotices(ctx, n.clk.Now(), 10); err != nil || len(d) != 0 {
		t.Fatalf("%+v %v", d, err)
	}
	// Expired and not swept yet.
	n.letter("bob@x.test", "l2", "a@y.test", "phone")
	n.round()
	n.clk.Advance(7 * day24)
	n.want("expired", n.round())
}

// The letters that wait in a database in use when it is updated, and an
// old binary does not open it afterwards.
func TestNoticesMigration(t *testing.T) {
	dir := t.TempDir()
	clk := newClock()
	s := openAt(t, dir, testArea, clk)
	n := &noticeWorld{t, s, clk, dir}
	n.phone("bob@x.test", "phone")
	n.phone("eve@x.test", "eve")
	n.letter("bob@x.test", "l1", "a@y.test", "phone")
	n.round()
	clk.Advance(day24 / 2)
	n.letter("eve@x.test", "l2", "a@y.test", "eve")
	n.round()
	s.Close()

	// Back to the schema before the migration.
	raw := openAtRaw(t, filepath.Join(dir, "postoffice.db"))
	for _, q := range []string{
		`DROP INDEX items_notice_due`, `DROP INDEX items_noticed`,
		`ALTER TABLE items DROP COLUMN notice`, `ALTER TABLE push_outbox DROP COLUMN notice`,
		`DELETE FROM schema_migrations WHERE name = '1000_push_notices'`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	raw.Close()
	clk.Advance(day24 / 2)
	n.s = openAt(t, dir, testArea, clk)
	n.want("a letter that waited a day at the update", n.round(), "phone:letters")
	clk.Advance(day24 / 2)
	n.want("one that did half of it", n.round(), "eve:letters")
	n.s.Close()

	all := migrations
	defer func() { migrations = all }()
	migrations = slices.DeleteFunc(slices.Clone(all), func(m migration) bool { return m.name == "1000_push_notices" })
	if _, err := Open(filepath.Join(dir, "postoffice.db"), Options{AreaBytes: testArea, Now: clk.Now, NoFullFsync: true}); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Fatalf("the old binary: %v", err)
	}
}
