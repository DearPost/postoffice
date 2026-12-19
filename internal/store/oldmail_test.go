package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAddressSettings(t *testing.T) {
	s, _, _ := openTest(t)
	ctx := context.Background()
	if _, err := s.AddressSettings(ctx, "a@b.test"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.PutAddressSettings(ctx, "a@b.test", Settings{Version: 2, Language: "en", Data: []byte{1}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("first version 2: %v", err)
	}
	if err := s.PutAddressSettings(ctx, "a@b.test", Settings{Version: 1, OldEmail: false, Language: "ru", Data: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutAddressSettings(ctx, "a@b.test", Settings{Version: 1, OldEmail: true, Language: "en", Data: []byte{2}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("replayed version: %v", err)
	}
	if err := s.PutAddressSettings(ctx, "a@b.test", Settings{Version: 2, OldEmail: true, Language: "en", Data: []byte{3}}); err != nil {
		t.Fatal(err)
	}
	st, err := s.AddressSettings(ctx, "a@b.test")
	if err != nil || st.Version != 2 || !st.OldEmail || st.Language != "en" || st.Data[0] != 3 {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestStanding(t *testing.T) {
	s, _, _ := openTest(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	a := []byte("keyed hash of a@b.test")
	s.AddSenderStanding(ctx, a, Standing{Reports: 4, Accepted: 8}, now)
	s.AddSenderStanding(ctx, a, Standing{Reports: 1}, now)
	st, _ := s.SenderStanding(ctx, a, now.Add(StandingHalfLife))
	if st.Reports < 2.49 || st.Reports > 2.51 || st.Accepted < 3.99 || st.Accepted > 4.01 {
		t.Fatalf("after a half-life %+v", st)
	}
	// Only the day is kept: a counter read later the same day has not
	// decayed.
	if st, _ := s.SenderStanding(ctx, a, now.Add(time.Hour)); st.Reports != 5 {
		t.Fatalf("same day %+v", st)
	}
	var updated int64
	s.db.QueryRow(`SELECT updated FROM sender_standing`).Scan(&updated)
	if updated != now.Unix()/86400 {
		t.Fatalf("updated %d is not a day number", updated)
	}
	s.AddDomainStanding(ctx, "b.test", Standing{Accepted: 1}, now)
	if st, _ := s.DomainStanding(ctx, "b.test", now); st.Accepted != 1 {
		t.Fatalf("domain %+v", st)
	}
	if st, _ := s.SenderStanding(ctx, []byte("nobody"), now); st != (Standing{}) {
		t.Fatalf("unknown %+v", st)
	}
	if first, err := s.DomainFirstSeen(ctx, "c.test"); err != nil || !first.IsZero() {
		t.Fatal(first, err)
	}
	s.PinDomainKey(ctx, "c.test", []byte{1}, now)
	day := now.UTC().Truncate(24 * time.Hour)
	if first, _ := s.DomainFirstSeen(ctx, "c.test"); !first.Equal(day) || day.Equal(now) {
		t.Fatal(first, now)
	}
	s.EndKeyWait(ctx, "c.test") // any write stores the key
	if first, _ := s.DomainFirstSeen(ctx, "c.test"); !first.Equal(day) {
		t.Fatal(first)
	}
	if err := s.PruneAbuse(ctx, now.Add(time.Duration(standingKeepDays+1)*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.SenderStanding(ctx, a, now); st != (Standing{}) {
		t.Fatalf("faded counters kept: %+v", st)
	}
}

func TestRecordReport(t *testing.T) {
	s, _, _ := openTest(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	sender := []byte("sender")
	effect := func(env, pair string) ReportEffect {
		return ReportEffect{
			Envelope: []byte(env), Expires: now.Add(time.Hour), Weight: 1,
			Sender: sender, SenderOnce: [][]byte{[]byte(pair)},
			Domain: "a.test", DomainOnce: []byte("domain " + pair),
			Outbox: &OutboundReport{ID: []byte("out " + env), Domain: "a.test", Signer: "b.test", Body: []byte{1}, NextTry: now.Add(6 * time.Hour), Expires: now.Add(7 * 24 * time.Hour)},
			Now:    now,
		}
	}
	out, err := s.RecordReport(ctx, effect("e1", "ann"))
	if err != nil || out != (ReportOutcome{Fresh: true, Sender: true, Domain: true, Queued: true}) {
		t.Fatalf("%+v %v", out, err)
	}
	// The same envelope again changes nothing.
	if out, _ := s.RecordReport(ctx, effect("e1", "bob")); out.Fresh {
		t.Fatalf("second report of an envelope: %+v", out)
	}
	// The same reporter about another envelope of the same sender: no
	// more weight, nothing queued.
	if out, _ := s.RecordReport(ctx, effect("e2", "ann")); out != (ReportOutcome{Fresh: true}) {
		t.Fatalf("same reporter: %+v", out)
	}
	// A second reporter counts.
	s.RecordReport(ctx, effect("e3", "bob"))
	if st, _ := s.SenderStanding(ctx, sender, now); st.Reports != 2 {
		t.Fatalf("sender %+v", st)
	}
	if st, _ := s.DomainStanding(ctx, "a.test", now); st.Reports != 2 {
		t.Fatalf("domain %+v", st)
	}
	// Slots: the first new hash of SenderOnce counts, then nothing.
	slots := func(env string) ReportEffect {
		return ReportEffect{Envelope: []byte(env), Expires: now.Add(time.Hour), Weight: 1, Sender: []byte("s2"),
			SenderOnce: [][]byte{[]byte("office slot 0"), []byte("office slot 1")}, Now: now}
	}
	for i, want := range []bool{true, true, false} {
		if out, _ := s.RecordReport(ctx, slots(string(rune('x'+i)))); out.Sender != want {
			t.Fatalf("slot report %d: %+v", i, out)
		}
	}
	due, _ := s.DueReports(ctx, now.Add(6*time.Hour), 10)
	if len(due) != 2 {
		t.Fatalf("queued %d", len(due))
	}
	if due, _ := s.DueReports(ctx, now, 10); len(due) != 0 {
		t.Fatal("report sent before its delay")
	}
	s.PruneAbuse(ctx, now.Add(2*time.Hour))
	if out, _ := s.RecordReport(ctx, effect("e1", "ann")); !out.Fresh || !out.Sender {
		t.Fatalf("expired hashes kept: %+v", out)
	}
}

func TestReportBookkeeping(t *testing.T) {
	s, _, _ := openTest(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)

	// Replies count once per pair, and with slots once per slot.
	re := func(pair, domainOnce string, slots ...string) ReplyEffect {
		e := ReplyEffect{Sender: []byte("s"), SenderOnce: []byte(pair), Domain: "c.test", DomainOnce: []byte(domainOnce), Expires: now.Add(time.Hour), Now: now}
		for _, sl := range slots {
			e.SenderSlots = append(e.SenderSlots, []byte(sl))
		}
		return e
	}
	for i, c := range []struct {
		e              ReplyEffect
		sender, domain bool
	}{
		{re("p1", "d1"), true, true},
		{re("p1", "d1"), false, false},
		{re("p2", "d1"), true, false},
		{re("p3", "d2", "slot0", "slot1"), true, true},
		{re("p4", "d2", "slot0", "slot1"), true, false},
		{re("p5", "d3", "slot0", "slot1"), false, true},
	} {
		sender, domain, err := s.CountReply(ctx, c.e)
		if err != nil || sender != c.sender || domain != c.domain {
			t.Errorf("reply %d: %v %v %v", i, sender, domain, err)
		}
	}
	if st, _ := s.SenderStanding(ctx, []byte("s"), now); st.Accepted != 4 {
		t.Fatalf("sender accepted %v", st.Accepted)
	}
	if st, _ := s.DomainStanding(ctx, "c.test", now); st.Accepted != 3 {
		t.Fatalf("domain accepted %v", st.Accepted)
	}
	// Total slots: a reply counts only with a free office slot and a free
	// total slot, and a full total takes no office slot.
	tot := func(pair, office string, slots int) ReplyEffect {
		e := ReplyEffect{Sender: []byte("t"), SenderOnce: []byte("tot " + pair), Expires: now.Add(time.Hour), Now: now,
			SenderSlots: [][]byte{[]byte(office + " slot")}, TotalSlots: [][]byte{[]byte("total 0"), []byte("total 1")}[:slots]}
		return e
	}
	for i, c := range []struct {
		e    ReplyEffect
		want bool
	}{
		{tot("p1", "o1", 2), true},
		{tot("p2", "o1", 2), false}, // office slot taken
		{tot("p3", "o2", 2), true},
		{tot("p4", "o3", 2), false}, // total full
		{tot("p5", "o3", 2), false},
	} {
		if sender, _, err := s.CountReply(ctx, c.e); err != nil || sender != c.want {
			t.Errorf("total reply %d: %v %v", i, sender, err)
		}
	}
	if fresh, _, _ := s.CountReply(ctx, ReplyEffect{Sender: []byte("t"), SenderOnce: []byte("tot p6"), Expires: now.Add(time.Hour), Now: now,
		SenderSlots: [][]byte{[]byte("o3 slot")}}); !fresh {
		t.Fatal("a full total took the office slot of o3")
	}
	// An expired hash counts again even before it is pruned.
	later := re("p1", "d1")
	later.Now, later.Expires = now.Add(2*time.Hour), now.Add(3*time.Hour)
	if sender, domain, err := s.CountReply(ctx, later); err != nil || !sender || !domain {
		t.Fatalf("after expiry: %v %v %v", sender, domain, err)
	}
	if sender, _, _ := s.CountReply(ctx, later); sender {
		t.Fatal("counted twice after renewal")
	}

	// The last one-time prekeys are kept for claims that may take them.
	dev := []byte("dev")
	s.AddPrekeys(ctx, []Prekey{
		{DeviceID: dev, PrekeyID: 1, Kind: "one-time", Data: []byte("one")},
		{DeviceID: dev, PrekeyID: 2, Kind: "one-time", Data: []byte("two")},
		{DeviceID: dev, PrekeyID: 9, Kind: "last-resort", Expires: now.Add(time.Hour).Unix(), Data: []byte("last")},
	}, 10)
	for _, want := range []string{"one", "last", "last"} {
		if p, err := s.ClaimPrekeyKeeping(ctx, dev, 1, now); err != nil || string(p) != want {
			t.Fatalf("got %q %v, want %q", p, err, want)
		}
	}
	if p, _ := s.ClaimPrekey(ctx, dev, now); string(p) != "two" {
		t.Fatalf("reserved prekey %q", p)
	}

	out := &OutboundReport{ID: []byte("r1"), Domain: "a.test", Signer: "b.test", Body: []byte{1}, NextTry: now, Expires: now.Add(time.Hour)}
	s.RecordReport(ctx, ReportEffect{Envelope: []byte("x"), Expires: now.Add(time.Hour), Weight: 1, Sender: []byte("s"), SenderOnce: [][]byte{[]byte("p")}, Outbox: out, Now: now})
	due, _ := s.DueReports(ctx, now, 10)
	if len(due) != 1 || due[0].Signer != "b.test" || !due[0].Expires.Equal(out.Expires) {
		t.Fatalf("due %+v", due)
	}
	s.ReportFailed(ctx, out.ID, 0, now)
	if due, _ := s.DueReports(ctx, now, 10); len(due) != 0 {
		t.Fatal("retried at once")
	}
	if due, _ := s.DueReports(ctx, now.Add(2*time.Minute), 10); len(due) != 1 || due[0].Attempts != 1 {
		t.Fatalf("retry %+v", due)
	}
	if due, _ := s.DueReports(ctx, now.Add(2*time.Hour), 10); len(due) != 0 {
		t.Fatal("expired report kept")
	}
}

func TestOldEmailBookkeeping(t *testing.T) {
	s, clk, _ := openTest(t)
	ctx := context.Background()
	now := clk.Now()
	// Old email has no sender and is charged to one party of its own
	// (section 12.6); a letter counts for neither sum.
	put := func(id, address, sender string, size int) {
		t.Helper()
		q := Quota{SenderShare: 1 << 20, DomainShare: 1 << 20}
		if sender == "" {
			q.SenderDomain = OldEmailParty
		}
		if err := s.PutItem(ctx, Item{Kind: KindEnvelope, ID: []byte(id), Address: address, Sender: sender, Expires: now.Add(time.Hour).Unix(), Data: make([]byte, size)}, [][]byte{[]byte("d")}, q); err != nil {
			t.Fatal(err)
		}
	}
	put("o1", "anna@b.test", "", 100)
	put("o2", "anna@b.test", "", 50)
	put("o3", "bob@b.test", "", 7)
	put("l1", "anna@b.test", "alice@a.test", 1000) // a letter
	mine, all, err := s.OldEmailBytes(ctx, "anna@b.test")
	if want := ChargeOf(100) + ChargeOf(50) + ChargeOf(7); err != nil || mine != 150 || all != want {
		t.Fatalf("%d %d %v, want 150 and %d", mine, all, err, want)
	}
	// Taken, it is no longer cached for its address, and its charge lasts
	// until it expires.
	if err := s.Ack(ctx, KindEnvelope, []byte("o1"), []byte("d")); err != nil {
		t.Fatal(err)
	}
	if mine, all2, err := s.OldEmailBytes(ctx, "anna@b.test"); err != nil || mine != 50 || all2 != all {
		t.Fatalf("after a pickup: %d %d %v", mine, all2, err)
	}
	h := []byte("delivered")
	if ok, _ := s.OldEmailDelivered(ctx, h, now); ok {
		t.Fatal("unknown message delivered")
	}
	s.MarkOldEmailDelivered(ctx, h, now.Add(time.Hour))
	if ok, _ := s.OldEmailDelivered(ctx, h, now); !ok {
		t.Fatal("delivered message forgotten")
	}
	if ok, _ := s.OldEmailDelivered(ctx, h, now.Add(2*time.Hour)); ok {
		t.Fatal("expired entry used")
	}
	s.PruneAbuse(ctx, now.Add(2*time.Hour))
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM oldmail_delivered`).Scan(&n)
	if n != 0 {
		t.Fatal("expired entries kept")
	}
	// The table has a fixed cap; the oldest go first.
	for i := 0; i < 10; i++ {
		if err := s.markDelivered(ctx, []byte{byte(i)}, now.Add(time.Hour), 4); err != nil {
			t.Fatal(err)
		}
	}
	s.markDelivered(ctx, []byte{9}, now.Add(time.Hour), 4) // a repeat moves to the end
	s.db.QueryRow(`SELECT COUNT(*) FROM oldmail_delivered`).Scan(&n)
	if n > 4 {
		t.Fatalf("%d entries kept over the cap", n)
	}
	for i, want := range map[int]bool{5: false, 8: true, 9: true} {
		if ok, _ := s.OldEmailDelivered(ctx, []byte{byte(i)}, now); ok != want {
			t.Errorf("entry %d kept: %v", i, ok)
		}
	}

	dev := []byte("device")
	if _, err := s.LastResortPrekey(ctx, dev, now); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	s.AddPrekeys(ctx, []Prekey{
		{DeviceID: dev, PrekeyID: 1, Kind: "one-time", Data: []byte("one")},
		{DeviceID: dev, PrekeyID: 2, Kind: "last-resort", Expires: now.Add(time.Hour).Unix(), Data: []byte("old")},
		{DeviceID: dev, PrekeyID: 3, Kind: "last-resort", Expires: now.Add(2 * time.Hour).Unix(), Data: []byte("new")},
	}, 10)
	for i := 0; i < 3; i++ {
		if p, err := s.LastResortPrekey(ctx, dev, now); err != nil || string(p) != "new" {
			t.Fatalf("%q %v", p, err)
		}
	}
	if n, _ := s.OneTimeCount(ctx, dev); n != 1 {
		t.Fatalf("one-time prekeys touched: %d left", n)
	}
}
