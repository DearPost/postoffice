package store

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// TestPlacesForActiveDevices checks that devices adding themselves, and
// changes that secure nothing, never take the last place of an address in
// the log: securing it passes at once, and once that place is used up, at
// the very next epoch.
func TestPlacesForActiveDevices(t *testing.T) {
	s := openKT(t, true)
	s.KTSetAdmission(KTAdmission{Index: idxOf, PerEpoch: 100, NewPerEpoch: 100, MaxWaiting: 6, MaxChanges: 5, MaxSelfAdds: 4, Ahead: 6, FormerFor: time.Hour})
	now := time.Unix(1_900_000_000, 0)
	const addr = "anna@a.test"
	if err := s.CreateAddress(ctx, addr, sum([]byte(addr)), []byte("record 1"), dearpost.RandomBytes(16), now); err != nil {
		t.Fatal(err)
	}
	version := uint64(1)
	write := func(change RecordChange) error {
		err := s.UpdateRecordTelling(ctx, addr, version, version+1, []byte(fmt.Sprint("record ", version+1)), nil, DeviceNews{Change: change}, now)
		if err == nil {
			version++
		}
		return err
	}
	publish := func() {
		t.Helper()
		if _, err := s.db.Exec(`UPDATE kt_meta SET published = published + 1, sealed = published + 1, open = published + 2`); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if err := write(RecordSelfAdd); err != nil {
			t.Fatal(err)
		}
	}
	selfAddRefused := func(when string) {
		t.Helper()
		if err := write(RecordSelfAdd); !errors.Is(err, ErrKTBusy) {
			t.Fatalf("a device adds itself %s: %v", when, err)
		}
	}
	selfAddRefused("with 4 versions waiting")
	if err := write(RecordChanged); err != nil {
		t.Fatalf("a change by an active device while others hold 4 places: %v", err)
	}
	changeRefused := func(when string) {
		t.Helper()
		if err := write(RecordChanged); !errors.Is(err, ErrKTBusy) {
			t.Fatalf("a change that secures nothing %s: %v", when, err)
		}
	}
	changeRefused("with 5 versions waiting")
	if err := write(RecordSecured); err != nil {
		t.Fatalf("securing the address while others hold 5 places: %v", err)
	}
	if err := write(RecordSecured); !errors.Is(err, ErrKTBusy) {
		t.Fatalf("a seventh waiting version: %v", err)
	}
	for i := range 10 {
		publish()
		selfAddRefused("first in a new epoch")
		changeRefused("first in a new epoch")
		if err := write(RecordSecured); err != nil {
			t.Fatalf("an active device %d epochs later: %v", i+1, err)
		}
	}
}

// recordsOf makes real records of an address with n devices.
type recordsOf struct {
	t   *testing.T
	dev *dearpost.Device
}

func (r recordsOf) record(address string, version uint64, devices int) []byte {
	r.t.Helper()
	certs := make([]dearpost.DeviceCertificate, devices)
	for i := range certs {
		certs[i] = r.dev.Cert
		certs[i].Address, certs[i].DeviceID = address, []byte(fmt.Sprintf("device %09d", i))
	}
	rec, err := dearpost.NewRecord(r.dev.Identity, address, version, certs, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	return dearpost.MustMarshal(rec)
}

// TestRoomForRecords checks that the versions kept of a person's records
// stay within their room, that securing a device needs none, that a refusal
// names a time at which the same change passes, and that a person who
// changes the address takes the room used along.
func TestRoomForRecords(t *testing.T) {
	s, clk, _ := openTest(t)
	zero := make([]byte, 32)
	if err := s.KTStart(ctx, KTMeta{Log: "a.test", VRFKey: zero}, KTHead{Time: 1, Root: zero, Prev: zero, Chain: zero, Sig: []byte{0}, Cosigs: []byte{0x80}}); err != nil {
		t.Fatal(err)
	}
	dev, err := dearpost.NewDevice("anna@a.test", nil, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := recordsOf{t, dev}
	const window = 30 * 24 * time.Hour
	size := len(r.record("anna@a.test", 1, 2))
	// Room for 8 versions of the record with its 2 devices, and for each
	// device to be revoked on its own.
	s.KTSetAdmission(KTAdmission{Index: idxOf, PerEpoch: 1000, NewPerEpoch: 1000, MaxWaiting: 1000, MaxChanges: 1000, MaxSelfAdds: 1000, Ahead: 1000, FormerFor: window,
		HistoryBytes: int64(size)*10 + 1000})
	addr := "anna@a.test"
	if err := s.CreateAddress(ctx, addr, nameOf(addr), r.record(addr, 1, 2), devOf(addr), clk.Now()); err != nil {
		t.Fatal(err)
	}
	version := uint64(1)
	write := func(change RecordChange) error {
		err := s.UpdateRecordTelling(ctx, addr, version, version+1, r.record(addr, version+1, 2), [][]byte{devOf(addr)}, DeviceNews{Change: change}, clk.Now())
		if err == nil {
			version++
		}
		return err
	}
	for i := range 5 {
		if err := write(RecordChanged); err != nil {
			t.Fatalf("change %d: %v", i+1, err)
		}
		clk.Advance(time.Hour)
	}
	// The versions of the address left count with those of the new one.
	left := addr
	addr = "ann@a.test"
	c := changeTo(left, version, addr, 1)
	c.Record = r.record(addr, 1, 2)
	mustChange(t, s, c, clk.Now())
	version = 1
	refused := func() time.Time {
		t.Helper()
		for i := range 10 {
			err := write(RecordChanged)
			if err == nil {
				clk.Advance(time.Hour)
				continue
			}
			var l *LimitError
			if !errors.Is(err, ErrRecordRoom) || !errors.As(err, &l) {
				t.Fatalf("change %d: %v", i+1, err)
			}
			if i != 3 {
				t.Errorf("refused after %d changes at the new address, want 3", i)
			}
			return l.Until
		}
		t.Fatal("the versions kept have no limit")
		return time.Time{}
	}
	until := refused()
	if _, v, _ := s.Record(ctx, addr); v != version {
		t.Fatalf("a refused version was stored: %d, want %d", v, version)
	}
	if d := until.Sub(clk.Now()); d <= 0 || d > window+6*time.Hour {
		t.Fatalf("the refusal names a time %v from now", d)
	}
	for i := range 2 {
		if err := write(RecordSecured); err != nil {
			t.Fatalf("revoking device %d while the room is used up: %v", i+1, err)
		}
	}
	clk.Advance(until.Sub(clk.Now()))
	// The two revocations took room too, for as long as they are kept.
	for i := 0; ; i++ {
		err := write(RecordChanged)
		if err == nil {
			break
		}
		var l *LimitError
		if !errors.As(err, &l) || !l.Until.After(clk.Now()) || i > 3 {
			t.Fatalf("at the time the refusal named: %v", err)
		}
		clk.Advance(l.Until.Sub(clk.Now()))
	}
	if err := s.PruneHistory(ctx, clk.Now().Add(-window)); err != nil {
		t.Fatal(err)
	}
}

// TestRebindFindsAPlace checks that a rebind starts, and is cancelled,
// while other changes of the record have taken all places they may.
func TestRebindFindsAPlace(t *testing.T) {
	s := openKT(t, true)
	s.KTSetAdmission(KTAdmission{Index: idxOf, PerEpoch: 100, NewPerEpoch: 100, MaxWaiting: 6, MaxChanges: 5, MaxSelfAdds: 4, Ahead: 6, FormerFor: time.Hour})
	now := time.Unix(1_900_000_000, 0)
	const addr = "anna@a.test"
	if err := s.CreateAddress(ctx, addr, nameOf(addr), []byte("record 1"), devOf(addr), now); err != nil {
		t.Fatal(err)
	}
	version := uint64(1)
	fill := func() {
		t.Helper()
		for {
			err := s.UpdateRecord(ctx, addr, version, version+1, []byte(fmt.Sprint("record ", version+1)), [][]byte{devOf(addr)}, now)
			if errors.Is(err, ErrKTBusy) {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			version++
		}
	}
	fill()
	added := randBytes(16)
	if err := s.StartRebind(ctx, RebindStart{Address: addr, PrevVersion: version, Version: version + 1, Record: []byte("rebound"), NewDevices: [][]byte{added},
		ActiveFrom: now.Add(7 * 24 * time.Hour).Unix(), Alert: Item{ID: randBytes(16), Expires: now.Add(7 * 24 * time.Hour).Unix(), Data: []byte("alert")}}, now); err != nil {
		t.Fatalf("a rebind after %d versions: %v", version, err)
	}
	version++
	if _, err := s.db.Exec(`UPDATE kt_meta SET published = published + 1, sealed = published + 1, open = published + 2`); err != nil {
		t.Fatal(err)
	}
	fill()
	if err := s.CancelRebind(ctx, addr, version, version+1, []byte("restored"), [][]byte{added}, now); err != nil {
		t.Fatalf("its cancel in the next epoch: %v", err)
	}
}
