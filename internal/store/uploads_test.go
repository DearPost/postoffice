package store

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

// A body streams into the area in pieces of any size, holding at most one
// chunk in memory, and the reservation is charged before any byte arrives.
func TestUploadStreamsChunks(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 5*ChunkSize+123, clk.Now().Add(time.Hour))
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: it.Sender, Size: it.Size})
	if err != nil {
		t.Fatal(err)
	}
	charge := roundUp(sealedLen(len(it.Data)), blockSize)
	if got := used(t, s); got != charge {
		t.Fatalf("reservation charged %d before the body, want %d", got, charge)
	}
	for data, step := it.Data, 1; len(data) > 0; step = step*3 + 7 {
		k := min(step, len(data))
		if _, err := u.Write(data[:k]); err != nil {
			t.Fatal(err)
		}
		if cap(u.buf) > ChunkSize+sealTag {
			t.Fatalf("upload holds %d bytes", cap(u.buf))
		}
		data = data[k:]
	}
	if !u.Complete() {
		t.Fatal("not complete")
	}
	if _, err := u.Write([]byte{1}); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("a byte past the size: %v", err)
	}
	back, err := u.ReadAll()
	if err != nil || !bytes.Equal(back, it.Data) {
		t.Fatalf("read back: %v", err)
	}
	if err := u.Commit(ctx, Commit{Kind: it.Kind, ID: it.ID, Address: it.Address, Expires: it.Expires, Devices: [][]byte{dev1}, Sum: sumOf(it.Data)}); err != nil {
		t.Fatal(err)
	}
	got := pending(t, s, dev1)
	if len(got) != 1 || !bytes.Equal(got[0].Data, it.Data) {
		t.Fatalf("stored: %d items", len(got))
	}
	if st, _ := s.Stats(ctx); st.Writing != 0 {
		t.Fatalf("%d bodies still being written", st.Writing)
	}
	checkInvariants(t, s)
}

// The fair shares count reservations at once: a sender cannot hold more
// room in uploads that have not sent a byte than its share.
func TestReservationsCountAgainstShares(t *testing.T) {
	s, _, _ := openTest(t)
	q := Quota{SenderShare: 3 << 20, DomainShare: 4 << 20}
	var ups []*Upload
	for {
		u, err := s.BeginUpload(ctx, UploadSpec{Sender: "mallory@m.test", Size: 1 << 20, Quota: q})
		if err != nil {
			var fe *FullError
			if !errors.As(err, &fe) || fe.Scope != ScopeSender {
				t.Fatalf("refused with %v", err)
			}
			break
		}
		ups = append(ups, u)
	}
	if len(ups) != 2 {
		t.Fatalf("%d idle reservations of 1 MiB within a 3 MiB share", len(ups))
	}
	if _, err := s.BeginUpload(ctx, UploadSpec{Sender: "eve@m.test", Size: 1 << 20, Quota: q}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BeginUpload(ctx, UploadSpec{Sender: "trent@m.test", Size: 1 << 20, Quota: q}); !errors.Is(err, ErrCacheFull) {
		t.Fatalf("domain share: %v", err)
	}
	for _, u := range ups {
		if err := u.Discard(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.BeginUpload(ctx, UploadSpec{Sender: "mallory@m.test", Size: 1 << 20, Quota: q}); err != nil {
		t.Fatalf("after discarding: %v", err)
	}
	// Senders on other post offices share one total.
	rq := Quota{Remote: true, RemoteShare: 2 << 20}
	if _, err := s.BeginUpload(ctx, UploadSpec{Sender: "x@r1.test", Size: 1 << 20, Quota: rq}); err != nil {
		t.Fatal(err)
	}
	var fe *FullError
	if _, err := s.BeginUpload(ctx, UploadSpec{Sender: "y@r2.test", Size: 1 << 20, Quota: rq}); !errors.As(err, &fe) || fe.Scope != ScopeRemote {
		t.Fatalf("remote total: %v", err)
	}
	if _, err := s.BeginUpload(ctx, UploadSpec{Sender: "local@a.test", Size: 1 << 20}); err != nil {
		t.Fatalf("a local sender: %v", err)
	}
}

// A discarded upload, as for a blocked sender, is made durable first and
// then leaves nothing behind.
func TestCommitDiscard(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 70_000, clk.Now().Add(time.Hour))
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: it.Sender, Size: it.Size})
	if err != nil {
		t.Fatal(err)
	}
	u.Write(it.Data)
	if err := u.Commit(ctx, Commit{Kind: it.Kind, ID: it.ID, Address: it.Address, Expires: it.Expires, Discard: true, Sum: sumOf(it.Data)}); err != nil {
		t.Fatal(err)
	}
	if used(t, s) != 0 || len(pending(t, s, dev1)) != 0 {
		t.Fatal("a discarded body was kept")
	}
	checkInvariants(t, s)
}

// An envelope id names one envelope for one recipient. The same envelope
// again from its sender is a repeat, a no-op; another envelope under the
// same (recipient, id) is accepted and dropped, whoever sends it; the same
// id for another recipient is another envelope; an acknowledgement
// touches only the items handed to the device that sends it.
func TestEnvelopeIDNamesOneEnvelope(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 1000, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{}, dev1)
	if err := s.PutItem(ctx, it, [][]byte{dev1}, Quota{}); err != nil {
		t.Fatalf("the same envelope again: %v", err)
	}
	forged := it
	forged.Sender = "mallory@a.test"
	forged.Data = randBytes(1000)
	if err := s.PutItem(ctx, forged, [][]byte{dev1}, Quota{}); err != nil {
		t.Fatalf("another sender, same recipient and id: %v", err)
	}
	other := it
	other.Data = randBytes(1000)
	if err := s.PutItem(ctx, other, [][]byte{dev1}, Quota{}); err != nil {
		t.Fatalf("other bytes, same recipient and id: %v", err)
	}
	// Two copies of one envelope in flight at once: the one that commits
	// second is a repeat.
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: forged.Sender, Size: forged.Size})
	if err != nil {
		t.Fatal(err)
	}
	u.Write(forged.Data)
	if err := u.Commit(ctx, Commit{Kind: it.Kind, ID: it.ID, Address: it.Address, Expires: it.Expires, Devices: [][]byte{dev1}, Sum: sumOf(forged.Data)}); !errors.Is(err, ErrRepeat) {
		t.Fatalf("commit of a repeat: %v", err)
	}
	if got := pending(t, s, dev1); len(got) != 1 || !bytes.Equal(got[0].Data, it.Data) {
		t.Fatal("the first envelope changed")
	}
	carol := it
	carol.Address = "carol@b.test"
	carol.Data = randBytes(1000)
	if err := s.PutItem(ctx, carol, [][]byte{dev2}, Quota{}); err != nil {
		t.Fatalf("another recipient: %v", err)
	}
	if got := pending(t, s, dev2); len(got) != 1 || !bytes.Equal(got[0].Data, carol.Data) {
		t.Fatal("the envelope for another recipient was not stored apart")
	}
	// dev2 acknowledges its envelope: alice's stays for dev1.
	if err := s.Ack(ctx, it.Kind, it.ID, dev2); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, s, dev1); len(got) != 1 {
		t.Fatal("an acknowledgement of another device removed the envelope")
	}
	if len(pending(t, s, dev2)) != 0 {
		t.Fatal("dev2 still has its envelope")
	}
	// After pickup a repeat is still a plain success, and it is not
	// stored again.
	if err := s.Ack(ctx, it.Kind, it.ID, dev1); err != nil {
		t.Fatal(err)
	}
	if err := s.PutItem(ctx, it, [][]byte{dev1}, Quota{}); err != nil {
		t.Fatalf("a repeat after pickup: %v", err)
	}
	if got := pending(t, s, dev1); len(got) != 0 {
		t.Fatal("a repeat after pickup was stored again")
	}
	checkInvariants(t, s)
}

// A resumable upload keeps what was synced across requests and restarts,
// one request at a time, for its sender only, until it expires.
func TestResumableUpload(t *testing.T) {
	s, clk, dir := openTest(t)
	id := randBytes(16)
	it := envelope("alice@a.test", 3*ChunkSize+500, clk.Now().Add(time.Hour))
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: it.Sender, Size: it.Size, Resumable: true, ID: id, Expires: clk.Now().Add(24 * time.Hour), Meta: []byte("meta")})
	if err != nil {
		t.Fatal(err)
	}
	mustReserve(t, u, ChunkSize+100)
	u.Write(it.Data[:ChunkSize+100])
	if err := u.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if u.Durable() != ChunkSize {
		t.Fatalf("durable %d", u.Durable())
	}
	if _, err := s.ResumeUpload(ctx, id, it.Sender); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second request: %v", err)
	}
	u.Close()
	if _, err := s.ResumeUpload(ctx, id, "mallory@a.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another sender: %v", err)
	}
	if n, _ := countUploads(ctx, s.rdb, it.Sender); n != 1 {
		t.Fatalf("%d uploads", n)
	}

	s.Close()
	s = openAt(t, dir, testArea, clk)
	defer s.Close()
	u, err = s.ResumeUpload(ctx, id, it.Sender)
	if err != nil {
		t.Fatal(err)
	}
	if u.Offset() != ChunkSize || string(u.Meta()) != "meta" {
		t.Fatalf("resumed at %d with %q", u.Offset(), u.Meta())
	}
	// A request whose body did not check out is rolled back.
	mustReserve(t, u, int64(len(it.Data)-ChunkSize))
	u.Write(it.Data[ChunkSize : 2*ChunkSize])
	u.Rewind()
	if u.Offset() != ChunkSize {
		t.Fatalf("rewound to %d", u.Offset())
	}
	u.Write(it.Data[ChunkSize:])
	if err := u.Commit(ctx, Commit{Kind: it.Kind, ID: it.ID, Address: it.Address, Expires: it.Expires, Devices: [][]byte{dev1}, Sum: sumOf(it.Data)}); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, s, dev1); len(got) != 1 || !bytes.Equal(got[0].Data, it.Data) {
		t.Fatal("resumed body differs")
	}
	if _, err := s.ResumeUpload(ctx, id, it.Sender); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a finished upload: %v", err)
	}
	checkInvariants(t, s)

	// An unfinished upload expires without a return.
	id2 := randBytes(16)
	u, err = s.BeginUpload(ctx, UploadSpec{Sender: it.Sender, Size: 1000, Resumable: true, ID: id2, Expires: clk.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	u.Close()
	clk.Advance(2 * time.Hour)
	unpicked, _, err := s.ExpireBatch(ctx, clk.Now(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range unpicked {
		if bytes.Equal(x.ID, id2) {
			t.Fatal("an upload was returned")
		}
	}
	if _, err := s.ResumeUpload(ctx, id2, it.Sender); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an expired upload: %v", err)
	}
	if err := s.DropUpload(ctx, id2, it.Sender); !errors.Is(err, ErrNotFound) {
		t.Fatalf("drop of an expired upload: %v", err)
	}
	checkInvariants(t, s)
}

// A device reads a stored body from any offset, one chunk at a time, and
// only an item that waits for it.
func TestOpenItemRanges(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 4*ChunkSize+77, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{}, dev1)
	if _, err := s.OpenItem(ctx, it.Kind, it.ID, dev2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another device: %v", err)
	}
	for _, from := range []int64{0, 1, ChunkSize - 1, ChunkSize, 3*ChunkSize + 5, it.Size} {
		r, err := s.OpenItem(ctx, it.Kind, it.ID, dev1)
		if err != nil {
			t.Fatal(err)
		}
		if r.Size() != it.Size {
			t.Fatalf("size %d", r.Size())
		}
		if err := r.From(from); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, it.Data[from:]) {
			t.Fatalf("from %d: %d bytes, %v", from, len(got), err)
		}
	}
	// An item acknowledged while a device reads it ends the read.
	r, _ := s.OpenItem(ctx, it.Kind, it.ID, dev1)
	buf := make([]byte, 10)
	if _, err := r.Read(buf); err != nil {
		t.Fatal(err)
	}
	s.Ack(ctx, it.Kind, it.ID, dev1)
	if _, err := io.ReadAll(r); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after the ack: %v", err)
	}
	checkInvariants(t, s)
}

// Bodies sealed in 1 MiB chunks before uploads were streamed stay
// readable.
func TestReadsFirstSealVersion(t *testing.T) {
	s, clk, _ := openTest(t)
	it := envelope("alice@a.test", 1<<20+300, clk.Now().Add(time.Hour))
	put(t, s, it, Quota{}, dev1)
	var ref int64
	var key []byte
	if err := s.db.QueryRow(`SELECT ref, body_key FROM items WHERE id = ?`, it.ID).Scan(&ref, &key); err != nil {
		t.Fatal(err)
	}
	s.wmu.Lock()
	var exts []extent
	rows, _ := s.db.Query(`SELECT off, len FROM cache_extents WHERE ref = ? ORDER BY idx`, ref)
	for rows.Next() {
		var e extent
		rows.Scan(&e.off, &e.len)
		exts = append(exts, e)
	}
	rows.Close()
	sl, _ := newSealer(sealV1, key, ref, it.Kind, it.ID)
	for c, off := int64(0), int64(0); off < it.Size; c++ {
		n := min(sl.chunk(), it.Size-off)
		buf := append(make([]byte, 0, n+sealTag), it.Data[off:off+n]...)
		if err := writeAtExtents(s.area.f, exts, sl.seal(buf, c, off+n == it.Size), c*sl.stride()); err != nil {
			t.Fatal(err)
		}
		off += n
	}
	s.db.Exec(`UPDATE items SET seal = 1 WHERE ref = ?`, ref)
	s.wmu.Unlock()
	if got := pending(t, s, dev1); len(got) != 1 || !bytes.Equal(got[0].Data, it.Data) {
		t.Fatal("a first-version body did not read")
	}
	r, err := s.OpenItem(ctx, it.Kind, it.ID, dev1)
	if err != nil {
		t.Fatal(err)
	}
	r.From(1<<20 + 1)
	if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, it.Data[1<<20+1:]) {
		t.Fatalf("ranged first-version read: %v", err)
	}
}

// Each sender domain has a queue of returns: one that is put off holds up
// no other.
func TestReturnQueuesPerDomain(t *testing.T) {
	s, clk, _ := openTest(t)
	now := clk.Now()
	for i, sender := range []string{"a@slow.test", "b@slow.test", "c@fast.test"} {
		r := OutboundReturn{EnvelopeID: []byte{byte(i)}, Sender: sender, Reason: ReasonExpired}
		if err := s.QueueReturn(ctx, r, now, ReturnKeep); err != nil {
			t.Fatal(err)
		}
	}
	// The same envelope id for another recipient is another return.
	if err := s.QueueReturn(ctx, OutboundReturn{EnvelopeID: []byte{2}, Sender: "c@fast.test", Reason: ReasonExpired}, now, ReturnKeep); err != nil {
		t.Fatal(err)
	}
	domains, err := s.ReturnDomains(ctx, now, 10, nil)
	if err != nil || len(domains) != 2 {
		t.Fatalf("domains %v, %v", domains, err)
	}
	if n, err := s.DeferDomain(ctx, "slow.test", now.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("deferred %d, %v", n, err)
	}
	// A new return does not wake a queue that is put off.
	s.QueueReturn(ctx, OutboundReturn{EnvelopeID: []byte{9}, Sender: "z@slow.test", Reason: ReasonExpired}, now, ReturnKeep)
	domains, _ = s.ReturnDomains(ctx, now, 10, nil)
	if len(domains) != 1 || domains[0] != "fast.test" {
		t.Fatalf("due queues %v", domains)
	}
	if domains, _ := s.ReturnDomains(ctx, now, 10, map[string]bool{"fast.test": true}); len(domains) != 0 {
		t.Fatalf("skipped queue listed: %v", domains)
	}
	due, _ := s.DueReturnsFor(ctx, "fast.test", now, 10)
	if len(due) != 2 {
		t.Fatalf("fast queue %+v", due)
	}
	for _, r := range due {
		s.ReturnSent(ctx, r)
	}
	if err := s.SettleDomain(ctx, "fast.test", now); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.DomainFailures(ctx, "slow.test"); n != 1 {
		t.Fatalf("failures %d", n)
	}
	domains, _ = s.ReturnDomains(ctx, now.Add(time.Hour), 10, nil)
	if len(domains) != 1 || domains[0] != "slow.test" {
		t.Fatalf("after an hour %v", domains)
	}
	if err := s.SettleDomain(ctx, "slow.test", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.DomainFailures(ctx, "slow.test"); n != 0 {
		t.Fatalf("failures after an answer %d", n)
	}
	st, err := s.OutboxStats(ctx, now.Add(time.Hour))
	if err != nil || st.Queued != 3 || st.Oldest != time.Hour {
		t.Fatalf("stats %+v, %v", st, err)
	}
}

// A finished resumable upload is remembered for its sender until it would
// have expired, however it ended, by a keyed hash only.
func TestFinishedUploadsRemembered(t *testing.T) {
	s, clk, _ := openTest(t)
	exp := clk.Now().Add(time.Hour)
	begin := func(size int64) (*Upload, []byte) {
		id := randBytes(16)
		u, err := s.BeginUpload(ctx, UploadSpec{Sender: "alice@a.test", Size: size, Resumable: true, ID: id, Expires: exp})
		if err != nil {
			t.Fatal(err)
		}
		mustReserve(t, u, size)
		u.Write(randBytes(int(size)))
		return u, id
	}
	u1, id1 := begin(100)
	it := envelope("alice@a.test", 0, exp)
	if err := u1.Commit(ctx, Commit{Kind: it.Kind, ID: it.ID, Address: it.Address, Expires: it.Expires, Devices: [][]byte{dev1}, Sum: randBytes(32)}); err != nil {
		t.Fatal(err)
	}
	u2, id2 := begin(200)
	if err := u2.Finish(ctx, randBytes(32), exp.Unix(), 0); err != nil {
		t.Fatal(err)
	}
	u3, id3 := begin(300)
	if err := u3.Commit(ctx, Commit{Kind: KindEnvelope, ID: randBytes(16), Address: "bob@b.test", Expires: it.Expires, Discard: true, Sum: randBytes(32)}); err != nil {
		t.Fatal(err)
	}
	// An upload answered done at once (a retry of an envelope accepted
	// before) is remembered the same way.
	id4 := randBytes(16)
	if err := s.MarkUploadDone(ctx, id4, "alice@a.test", exp); err != nil {
		t.Fatal(err)
	}
	for i, id := range [][]byte{id1, id2, id3, id4} {
		until, ok, err := s.UploadDone(ctx, id, "alice@a.test")
		if err != nil || !ok || !until.Equal(exp.Truncate(time.Second)) {
			t.Fatalf("upload %d: %v %v %v", i, until, ok, err)
		}
		if _, ok, _ := s.UploadDone(ctx, id, "mallory@a.test"); ok {
			t.Fatalf("upload %d shown to another sender", i)
		}
	}
	if cols := columns(t, s, "uploads_finished"); cols != "tag,expires" {
		t.Fatalf("a finished upload keeps %s", cols)
	}
	rows, err := s.db.Query(`SELECT tag FROM uploads_finished`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var tag []byte
		rows.Scan(&tag)
		for _, name := range [][]byte{[]byte("alice"), id1, id2, id3, id4} {
			if bytes.Contains(tag, name) {
				t.Fatalf("finished upload %x names %q", tag, name)
			}
		}
	}
	rows.Close()
	if used(t, s) == 0 {
		t.Fatal("the committed envelope is not stored")
	}
	clk.Advance(2 * time.Hour)
	if err := s.Maintain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.UploadDone(ctx, id1, "alice@a.test"); ok {
		t.Fatal("remembered after expiry")
	}
	checkInvariants(t, s)
}
