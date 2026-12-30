package office

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"

	"github.com/DearPost/postoffice/internal/store"
)

// owner is a person whose record a test changes.
type owner struct {
	t        *testing.T
	w        *world
	o        *testOffice
	addr     string
	identity *dearpost.SigningKey
	phone    *client.Client
}

func newOwner(t *testing.T, w *world, addr string) *owner {
	phone := w.user(addr)
	return &owner{t, w, w.offices["a.test"], addr, phone.Device.Identity, phone}
}

func (p *owner) record() dearpost.AddressRecord {
	p.t.Helper()
	row, err := p.o.store.Address(context.Background(), p.addr)
	if err != nil {
		p.t.Fatal(err)
	}
	var rec dearpost.AddressRecord
	if err := dearpost.Unmarshal(row.Record, &rec); err != nil {
		p.t.Fatal(err)
	}
	return rec
}

// put sends the next version of the record with these devices.
func (p *owner) put(by *client.Client, devices []dearpost.DeviceCertificate, revoked [][]byte) error {
	p.t.Helper()
	rec, err := dearpost.NewRecord(p.identity, p.addr, p.record().Version+1, devices, revoked)
	if err != nil {
		p.t.Fatal(err)
	}
	return by.UpdateRecord(context.Background(), rec)
}

// addItself adds a new device that has the identity key and nothing else.
func (p *owner) addItself() (*client.Client, error) {
	p.t.Helper()
	c := deviceClient(p.t, p.w, p.o.base, p.addr, p.identity, p.w.clk.Now().Add(24*time.Hour))
	cur := p.record()
	return c, p.put(c, append(slices.Clone(cur.Devices), c.Device.Cert), cur.Revoked)
}

// confirm makes a waiting device active, by the phone.
func (p *owner) confirm(id []byte) error {
	p.t.Helper()
	cur := p.record()
	for i, d := range cur.Devices {
		if bytes.Equal(d.DeviceID, id) {
			cur.Devices[i] = certAs(p.t, p.identity, nil, d, func(d *dearpost.DeviceCertificate) { d.ActiveFrom = uint64(p.w.clk.Now().Unix()) })
		}
	}
	return p.put(p.phone, cur.Devices, cur.Revoked)
}

// revoke revokes devices by the phone, and leaves their certificates in
// the record or takes them out, as apps do either.
func (p *owner) revoke(leave bool, ids ...[]byte) error {
	p.t.Helper()
	cur := p.record()
	gone := func(d dearpost.DeviceCertificate) bool {
		return slices.ContainsFunc(ids, func(id []byte) bool { return bytes.Equal(id, d.DeviceID) })
	}
	if !leave {
		cur.Devices = slices.DeleteFunc(cur.Devices, gone)
	}
	return p.put(p.phone, cur.Devices, append(slices.Clone(cur.Revoked), ids...))
}

// hours lets n hours pass one by one: the test clock closes one epoch each
// time it moves.
func (p *owner) hours(n int) {
	for range n {
		p.w.clk.Advance(time.Hour)
	}
}

// others returns the devices that are neither the phone nor revoked.
func (p *owner) others() (ids [][]byte) {
	cur := p.record()
	for _, d := range cur.Devices {
		if !bytes.Equal(d.DeviceID, p.phone.Device.ID) && !cur.IsRevoked(d.DeviceID) {
			ids = append(ids, d.DeviceID)
		}
	}
	return ids
}

// refused checks that err is a refusal by a limit that names a time, and
// that the operator can see it, and returns the time.
func (p *owner) refused(err error, limit string) time.Time {
	p.t.Helper()
	var e *client.APIError
	if !errors.As(err, &e) || e.Code != dearpost.ErrCodeRateLimited || e.RetryAfter <= 0 {
		p.t.Fatalf("want a refusal by %s with a time: %v", limit, err)
	}
	if p.hits(limit) == 0 {
		p.t.Fatalf("the refusal by %s is not counted: %v", limit, p.o.metrics.limitLines())
	}
	return p.w.clk.Now().Add(e.RetryAfter)
}

func (p *owner) hits(limit string) int64 {
	p.o.metrics.mu.Lock()
	defer p.o.metrics.mu.Unlock()
	return p.o.metrics.limits[limit]
}

// TestOwnerRevokesWhateverOthersAdd checks that somebody with only the
// identity key cannot keep the owner's phone from revoking and confirming:
// each of its changes passes at the first try, however often others add
// devices in between.
func TestOwnerRevokesWhateverOthersAdd(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	fill := func() (n int) {
		for {
			_, err := p.addItself()
			if err != nil {
				if !client.IsCode(err, dearpost.ErrCodeRateLimited) {
					t.Fatal(err)
				}
				return n
			}
			n++
		}
	}
	if n := fill(); n != kt.MaxPendingSelfAdds-1 { // the registration waits too
		t.Fatalf("%d devices added themselves at once", n)
	}
	// Two changes of the phone fit in the same epoch, a confirmation too.
	mine := p.others()[0]
	if err := p.confirm(mine); err != nil {
		t.Fatalf("a confirmation while others wait: %v", err)
	}
	fill()
	if err := p.revoke(true, p.others()[1:]...); err != nil {
		t.Fatalf("a revocation while others wait: %v", err)
	}
	p.refused(p.revoke(true, mine), "log-places") // the third is for the next epoch
	revoked := 0
	for w.clk.Now().Sub(time.Unix(int64(p.phone.Device.Cert.Created), 0)) < 26*time.Hour {
		w.clk.Advance(20 * time.Minute)
		fill()
		w.clk.Advance(20 * time.Minute)
		fill()
		w.clk.Advance(20 * time.Minute)
		// A new epoch: the phone comes last and passes at the first try.
		fill()
		ids := p.others()
		if len(ids) == 0 {
			continue // the versions of the first hour still wait
		}
		if err := p.revoke(false, ids...); err != nil {
			t.Fatalf("a revocation in a new epoch: %v", err)
		}
		revoked += len(ids)
	}
	if revoked < 10 {
		t.Fatalf("others added only %d devices to revoke", revoked)
	}
	cur := p.record()
	if active := cur.ActiveDevices(w.clk.Now()); len(active) != 1 || !bytes.Equal(active[0].DeviceID, p.phone.Device.ID) {
		t.Fatalf("%d devices are active after a day", len(active))
	}
}

// TestManyDevicesInTenMinutes checks two honest ways to set up devices at
// once, all within the first epoch of the address: a tablet and a computer
// that add themselves and are confirmed on the phone, and three devices
// that have the recovery code only.
func TestManyDevicesInTenMinutes(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	for _, what := range []string{"tablet", "computer"} {
		w.clk.Advance(2 * time.Minute)
		c, err := p.addItself()
		if err != nil {
			t.Fatalf("the %s adds itself: %v", what, err)
		}
		if err := p.confirm(c.Device.ID); err != nil {
			t.Fatalf("the phone confirms the %s: %v", what, err)
		}
	}
	if n := len(p.record().ActiveDevices(w.clk.Now())); n != 3 {
		t.Fatalf("%d devices are active", n)
	}
	q := newOwner(t, w, "bobby@a.test")
	for i := range 3 {
		w.clk.Advance(2 * time.Minute)
		if _, err := q.addItself(); err != nil {
			t.Fatalf("device %d with the recovery code: %v", i+2, err)
		}
	}
}

// TestWaitingDevicesHaveALimit checks that a record holds at most four
// devices that wait for their 24 hours, that the refusal of a fifth names
// the time the first of them becomes active, and that it passes then, or
// as soon as the owner confirms or revokes one.
func TestWaitingDevicesHaveALimit(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	add := func() (*client.Client, error) {
		w.clk.Advance(time.Hour)
		return p.addItself()
	}
	var first *client.Client
	for i := range maxWaitingDevices {
		c, err := add()
		if err != nil {
			t.Fatalf("waiting device %d: %v", i+1, err)
		}
		if first == nil {
			first = c
		}
	}
	_, err := add()
	until := p.refused(err, "devices-waiting")
	if from := time.Unix(int64(first.Device.Cert.ActiveFrom), 0); until.Before(from) || until.Sub(from) > time.Minute {
		t.Fatalf("the refusal names %v, the first device is active from %v", until, from)
	}
	if err := p.confirm(p.others()[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := add(); err != nil {
		t.Fatalf("after a confirmation: %v", err)
	}
	if err := p.revoke(true, p.others()[2]); err != nil {
		t.Fatal(err)
	}
	if _, err := add(); err != nil {
		t.Fatalf("after a revocation: %v", err)
	}
	_, err = add()
	p.refused(err, "devices-waiting")
	w.clk.advanceTo(until)
	if _, err := p.addItself(); err != nil {
		t.Fatalf("at the time the refusal named: %v", err)
	}
	// A phone adds a computer it confirms at once, however many wait.
	cur := p.record()
	c := deviceClient(t, w, p.o.base, p.addr, p.identity, w.clk.Now())
	if err := p.put(p.phone, append(cur.Devices, c.Device.Cert), cur.Revoked); err != nil {
		t.Fatalf("a computer the phone adds: %v", err)
	}
}

// TestTryingDevicesOut checks that a person who adds, confirms and revokes
// devices over and over for three weeks, with an app that leaves the
// certificates of revoked devices in the record, meets no limit.
func TestTryingDevicesOut(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	for i := range 20 {
		c, err := p.addItself()
		if err != nil {
			t.Fatalf("device %d: %v", i+1, err)
		}
		if err := p.confirm(c.Device.ID); err != nil {
			t.Fatalf("device %d: %v", i+1, err)
		}
		if err := p.revoke(true, c.Device.ID); err != nil {
			t.Fatalf("device %d: %v", i+1, err)
		}
		p.hours(3)
		w.clk.Advance(21 * time.Hour)
	}
	if lines := p.o.metrics.limitLines(); len(lines) != 0 {
		t.Fatalf("limits were hit: %v", lines)
	}
	if err := p.phone.Block(context.Background(), "someone@example.org"); err != nil {
		t.Fatal(err)
	}
}

// TestRecordAboveTheMaximaInOffice checks that an owner whose stored record
// holds more than a record may goes on revoking devices and only cannot
// add one, and that the operator sees the refusal.
func TestRecordAboveTheMaximaInOffice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	cur := p.record()
	for len(cur.Devices) < dearpost.MaxRecordDevices+2 {
		cur.Devices = append(cur.Devices, certAs(t, p.identity, nil, cur.Devices[0], func(d *dearpost.DeviceCertificate) { d.DeviceID = dearpost.RandomBytes(dearpost.DeviceIDSize) }))
	}
	if err := p.put(p.phone, cur.Devices, nil); !client.IsCode(err, dearpost.ErrCodeBadRequest) || p.hits("record-size") != 1 {
		t.Fatalf("a record above the maxima: %v, counted %d times", err, p.hits("record-size"))
	}
	rec, err := dearpost.NewRecord(p.identity, p.addr, cur.Version+1, cur.Devices, nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([][]byte, len(cur.Devices))
	for i, d := range cur.Devices {
		ids[i] = d.DeviceID
	}
	if err := p.o.store.UpdateRecord(context.Background(), p.addr, cur.Version, rec.Version, dearpost.MustMarshal(rec), ids, w.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := p.revoke(true, p.others()[0]); err != nil {
		t.Fatalf("a revocation above the maxima: %v", err)
	}
	if _, err := p.addItself(); !client.IsCode(err, dearpost.ErrCodeBadRequest) {
		t.Fatalf("another device above the maxima: %v", err)
	}
}

// TestNumbersOfAnUploadedRecord checks that a record with a number no
// honest app writes stays out: everybody who writes to the address gets it.
func TestNumbersOfAnUploadedRecord(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	with := func(n uint64) error {
		cur := p.record()
		return p.put(p.phone, append(cur.Devices, certAs(t, p.identity, nil, cur.Devices[0], func(d *dearpost.DeviceCertificate) {
			d.DeviceID, d.Created = dearpost.RandomBytes(dearpost.DeviceIDSize), n
		})), nil)
	}
	if err := with(maxPassedNumber + 1); !client.IsCode(err, dearpost.ErrCodeBadRequest) || !strings.Contains(err.Error(), errNumber.Error()) {
		t.Fatalf("a number above the bound: %v", err)
	}
	if err := with(uint64(w.clk.Now().Unix())); err != nil {
		t.Fatalf("the same record with the time of today: %v", err)
	}
}

// putRecord sends a record as somebody no address knows, by the clock at.
func putRecord(t *testing.T, base string, d *dearpost.Device, rec dearpost.AddressRecord, at time.Time) *http.Response {
	t.Helper()
	body := dearpost.MustMarshal(rec)
	req, _ := http.NewRequest(http.MethodPut, base+"/v0/address-record", bytes.NewReader(body))
	if err := dearpost.SignRequest(req, body, dearpost.HeaderDevice, dearpost.B64(d.ID), d.Key, at); err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// TestStrangersRecordsAreLimited checks that records from devices no
// address knows are limited per network, that a device adding itself pays
// nothing once it is in the record, that a wrong clock costs nothing
// either, and that revoking a device never waits for the limit.
func TestStrangersRecordsAreLimited(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	left := func() float64 {
		return p.o.selfAddLimit.narrow.tokens("127.0.0.1/32", w.clk.Now())
	}
	full := left()
	tablet, err := p.addItself()
	if err != nil {
		t.Fatal(err)
	}
	if n := left(); n != full {
		t.Fatalf("a device that added itself used up %v", full-n)
	}
	stranger, err := dearpost.NewDevice("nobody@a.test", nil, w.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec, err := dearpost.NewRecord(stranger.Identity, "nobody@a.test", 2, []dearpost.DeviceCertificate{stranger.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp := putRecord(t, p.o.base, stranger, rec, w.clk.Now().Add(-3*time.Hour)); resp.StatusCode != http.StatusUnauthorized || left() != full {
		t.Fatalf("a wrong clock: %d, used up %v", resp.StatusCode, full-left())
	}
	n := 0
	for ; ; n++ {
		resp := putRecord(t, p.o.base, stranger, rec, w.clk.Now())
		if resp.StatusCode == http.StatusTooManyRequests {
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || s < 1 || s > 120 {
				t.Fatalf("Retry-After %q", resp.Header.Get("Retry-After"))
			}
			break
		}
		if resp.StatusCode != http.StatusUnauthorized || n > int(full) {
			t.Fatalf("request %d of a stranger: %d", n+1, resp.StatusCode)
		}
	}
	if n != int(full) || p.hits("self-add-network") != 1 {
		t.Fatalf("%d requests passed of %v, %d counted", n, full, p.hits("self-add-network"))
	}
	if err := p.revoke(true, tablet.Device.ID); err != nil {
		t.Fatalf("a revocation from the same network: %v", err)
	}
}

// TestRecordVersionsHaveRoom checks that the versions a person makes stay
// within their room, that the refusal names a time at which the change
// passes, and that revoking goes on whatever room is left.
func TestRecordVersionsHaveRoom(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	for range 2 {
		c, err := p.addItself()
		if err != nil {
			t.Fatal(err)
		}
		if err := p.confirm(c.Device.ID); err != nil {
			t.Fatal(err)
		}
	}
	size := int64(len(dearpost.MustMarshal(p.record())))
	p.o.store.KTSetAdmission(store.KTAdmission{
		Index:    func(address string) kt.Index { idx, _ := p.o.kt.indexOf(address); return idx },
		PerEpoch: 100, NewPerEpoch: 100, MaxWaiting: kt.MaxPendingVersions, MaxChanges: kt.MaxPendingChanges, MaxSelfAdds: kt.MaxPendingSelfAdds, Ahead: kt.AssignAhead, FormerFor: kt.HistoryWindow,
		HistoryBytes: 12 * size,
	})
	again := func() error {
		w.clk.Advance(time.Hour)
		cur := p.record()
		return p.put(p.phone, cur.Devices, cur.Revoked)
	}
	var until time.Time
	for n := 0; until.IsZero(); n++ {
		if err := again(); err != nil {
			until = p.refused(err, "record-versions")
		} else if n > 12 {
			t.Fatal("the versions of a person have no limit")
		}
	}
	if d := until.Sub(w.clk.Now()); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("the refusal names a time in %v", d)
	}
	_, err := p.addItself()
	p.refused(err, "record-versions")
	for _, id := range p.others() {
		if err := p.revoke(true, id); err != nil {
			t.Fatalf("a revocation without room: %v", err)
		}
		w.clk.Advance(time.Hour)
	}
	w.clk.advanceTo(until)
	if err := again(); err != nil {
		t.Fatalf("at the time the refusal named: %v", err)
	}
}

// historyRequest asks for the history of an address as one of its devices.
func (p *owner) historyRequest(d *dearpost.Device, since uint64) (*http.Response, []byte) {
	p.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, p.o.base+"/v0/kt/history/"+p.addr+"?since="+strconv.FormatUint(since, 10), nil)
	if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(d.ID), d.Key, p.w.clk.Now()); err != nil {
		p.t.Error(err)
		return nil, nil
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Error(err)
		return nil, nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		p.t.Error(err)
	}
	return resp, body
}

// TestHistoryGoesOutRecordByRecord checks that the history is the complete
// deterministic encoding apps have always got, for every since, that all
// devices of a person get theirs in the same minute, and that it is
// refused with a time when there is no memory for a record.
func TestHistoryGoesOutRecordByRecord(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	devices := []*dearpost.Device{p.phone.Device}
	for range 4 {
		c, err := p.addItself()
		if err != nil {
			t.Fatal(err)
		}
		if err := p.confirm(c.Device.ID); err != nil {
			t.Fatal(err)
		}
		devices = append(devices, c.Device)
		p.hours(2)
	}
	last := p.record().Version
	for since := range last + 2 {
		resp, body := p.historyRequest(p.phone.Device, since)
		if resp == nil || resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(body)) {
			t.Fatalf("since %d: %v", since, resp)
		}
		var h dearpost.KTHistoryResponse
		if err := dearpost.Unmarshal(body, &h); err != nil {
			t.Fatalf("since %d: %v", since, err)
		}
		if h.From != min(since, last) || uint64(len(h.Versions)) != last-h.From {
			t.Fatalf("since %d: %d versions from %d", since, len(h.Versions), h.From)
		}
		for i, v := range h.Versions {
			if v.Record.Version != h.From+1+uint64(i) || v.Record.Verify() != nil {
				t.Fatalf("since %d: version %d is %d", since, i, v.Record.Version)
			}
		}
		if !bytes.Equal(body, dearpost.MustMarshal(h)) {
			t.Fatalf("since %d: not the deterministic encoding", since)
		}
	}
	var wg sync.WaitGroup
	for range 2 {
		for _, d := range devices {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if resp, _ := p.historyRequest(d, 0); resp != nil && resp.StatusCode != http.StatusOK {
					t.Errorf("a device in the same minute as the others: %d", resp.StatusCode)
				}
			}()
		}
	}
	wg.Wait()

	old := memWait
	memWait = 50 * time.Millisecond
	defer func() { memWait = old }()
	all, err := p.o.pickMem.hold(context.Background(), p.o.pickMem.total, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := p.historyRequest(p.phone.Device, 0)
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" || p.hits("history-memory") != 1 {
		t.Fatalf("without memory: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	// The daily check, with nothing new, carries no record and needs none.
	if resp, _ := p.historyRequest(p.phone.Device, last); resp.StatusCode != http.StatusOK {
		t.Fatalf("the daily check without memory: %d", resp.StatusCode)
	}
	all.release()
	if resp, _ := p.historyRequest(p.phone.Device, 0); resp.StatusCode != http.StatusOK {
		t.Fatalf("with memory again: %d", resp.StatusCode)
	}
}

// TestHistoriesPerDevice checks that a device has a bounded number of
// histories going out at once, and other devices do not wait for it.
func TestHistoriesPerDevice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	q := newOwner(t, w, "bobby@a.test")
	key := "history:" + string(p.phone.Device.ID)
	for range historiesPerDevice {
		if !p.o.pickups.take(key, 1, historiesPerDevice) {
			t.Fatal("no slot")
		}
	}
	resp, _ := p.historyRequest(p.phone.Device, 0)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" || p.hits("history-device") != 1 {
		t.Fatalf("a third at once: %d", resp.StatusCode)
	}
	if resp, _ := q.historyRequest(q.phone.Device, 0); resp.StatusCode != http.StatusOK {
		t.Fatalf("another device: %d", resp.StatusCode)
	}
	p.o.pickups.give(key, historiesPerDevice)
	if resp, _ := p.historyRequest(p.phone.Device, 0); resp.StatusCode != http.StatusOK {
		t.Fatalf("once one is done: %d", resp.StatusCode)
	}
}

// TestBlocksOfAPerson checks that a full list of blocks refuses only a new
// sender, with a time and the way out, that a family's devices sending the
// same blocks again are never refused, and that unblocking makes room.
func TestBlocksOfAPerson(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	p := newOwner(t, w, "alice@a.test")
	ctx := context.Background()
	c, err := p.addItself()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.confirm(c.Device.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.phone.Block(ctx, "first@example.org"); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(p.o.conf.DataDir, databaseFile)+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO blocks(address, sender_hash) SELECT b.address, randomblob(32) FROM n, blocks b`, store.MaxBlocks-2); err != nil {
		t.Fatal(err)
	}
	if err := p.phone.Block(ctx, "last@example.org"); err != nil {
		t.Fatalf("the last place: %v", err)
	}
	err = p.phone.Block(ctx, "more@example.org")
	p.refused(err, "blocks")
	if !strings.Contains(fmt.Sprint(err), "unblock") {
		t.Fatalf("the refusal does not name the way out: %v", err)
	}
	for _, by := range []*client.Client{p.phone, c} {
		if err := by.Block(ctx, "first@example.org"); err != nil {
			t.Fatalf("a block that is there already: %v", err)
		}
	}
	if status, e := signedCall(c, http.MethodPost, "/v0/blocks/remove", dearpost.BlockRequest{Address: "first@example.org"}); status != http.StatusNoContent {
		t.Fatalf("unblocking: %d %s", status, e.Error)
	}
	if err := p.phone.Block(ctx, "more@example.org"); err != nil {
		t.Fatalf("after unblocking: %v", err)
	}
}
