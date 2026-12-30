package store

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

func mustReserve(t *testing.T, u *Upload, n int64) {
	t.Helper()
	if err := u.Reserve(ctx, n, Quota{}); err != nil {
		t.Fatal(err)
	}
}

func beginUpload(t *testing.T, s *Store, sender string, size int64, q Quota, clk *testClock) (*Upload, []byte) {
	t.Helper()
	id := randBytes(16)
	u, err := s.BeginUpload(ctx, UploadSpec{Sender: sender, Size: size, Quota: q, Resumable: true, ID: id, Expires: clk.Now().Add(24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return u, id
}

// An upload holds room for what arrived, not for what was announced: many
// begun and left leave the cache to the others.
func TestUploadsHoldRoomForWhatArrived(t *testing.T) {
	s, clk, dir := openTest(t)
	const size = 40 * ChunkSize
	const left = 3 * testArea / size
	for range left {
		u, _ := beginUpload(t, s, "alice@a.test", size, Quota{}, clk)
		u.Close()
	}
	if n := used(t, s); n != left*blockSize {
		t.Fatalf("%d uploads of which nothing arrived hold %d bytes", left, n)
	}

	// A part announced and broken off leaves the whole chunks that came.
	body := randBytes(size)
	u, id := beginUpload(t, s, "bob@a.test", size, Quota{}, clk)
	mustReserve(t, u, size)
	u.Write(body[:3*ChunkSize+10])
	if err := u.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	u.Close()
	want := left*blockSize + roomFor(3*ChunkSize, size)
	if n := used(t, s); n != want {
		t.Fatalf("%d bytes held, want %d", n, want)
	}
	checkInvariants(t, s)

	// One whose body did not check out leaves what was there before.
	if u, _ = s.ResumeUpload(ctx, id, "bob@a.test"); u == nil {
		t.Fatal("gone")
	}
	mustReserve(t, u, 5*ChunkSize)
	u.Write(body[3*ChunkSize : 8*ChunkSize])
	u.Rewind()
	u.Close()
	if n := used(t, s); n != want {
		t.Fatalf("%d bytes held after a bad part, want %d", n, want)
	}

	// Part by part, over a restart, with others in between.
	other, _ := beginUpload(t, s, "carol@a.test", size, Quota{}, clk)
	for at := int64(3 * ChunkSize); at < size; at += 7 * ChunkSize {
		if u, _ = s.ResumeUpload(ctx, id, "bob@a.test"); u == nil {
			t.Fatal("gone")
		}
		n := min(7*ChunkSize, size-at)
		mustReserve(t, u, n)
		if _, err := u.Write(body[at : at+n]); err != nil {
			t.Fatal(err)
		}
		if at+n == size {
			break
		}
		if err := u.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		u.Close()
		mustReserve(t, other, ChunkSize)
		other.Write(randBytes(ChunkSize))
		if err := other.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		if at == 3*ChunkSize {
			other.Close()
			s.Close()
			s = openAt(t, dir, testArea, clk)
			defer s.Close()
			other, _ = beginUpload(t, s, "carol@a.test", size, Quota{}, clk)
		}
		checkInvariants(t, s)
	}
	exp := clk.Now().Add(week7).Unix()
	if err := u.Commit(ctx, Commit{Kind: KindEnvelope, ID: randBytes(16), Address: "dora@a.test", Expires: exp, Devices: [][]byte{dev1}, Sum: sumOf(body)}); err != nil {
		t.Fatal(err)
	}
	if got := pending(t, s, dev1); len(got) != 1 || !bytes.Equal(got[0].Data, body) {
		t.Fatal("the body that came in parts differs")
	}
	other.Discard(ctx)
	checkInvariants(t, s)
}

const week7 = 7 * 24 * time.Hour

// A full cache or share refuses a part and leaves the upload as it is; it
// goes on once there is room.
func TestUploadPartRefused(t *testing.T) {
	s, clk, _ := openTest(t)
	const size = 8 * ChunkSize
	body := randBytes(size)
	share := Quota{SenderShare: ChargeOf(size) + ChargeOf(4*ChunkSize)}
	u, id := beginUpload(t, s, "alice@a.test", size, share, clk)
	if err := u.Reserve(ctx, 4*ChunkSize, share); err != nil {
		t.Fatal(err)
	}
	u.Write(body[:4*ChunkSize])
	if err := u.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	u.Close()

	other, _ := beginUpload(t, s, "alice@a.test", size, share, clk)
	if err := other.Reserve(ctx, size, share); err != nil {
		t.Fatal(err)
	}
	u, err := s.ResumeUpload(ctx, id, "alice@a.test")
	if err != nil {
		t.Fatal(err)
	}
	var full *FullError
	if err := u.Reserve(ctx, 4*ChunkSize, share); !errors.As(err, &full) || full.Scope != ScopeSender {
		t.Fatalf("a part over the share: %v", err)
	}
	u.Close()
	if info, err := s.UploadInfo(ctx, id, "alice@a.test"); err != nil || info.Durable != 4*ChunkSize {
		t.Fatalf("after the refusal: %+v, %v", info, err)
	}
	other.Discard(ctx)
	if u, err = s.ResumeUpload(ctx, id, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if err := u.Reserve(ctx, 4*ChunkSize, share); err != nil {
		t.Fatal(err)
	}
	u.Write(body[4*ChunkSize:])
	if err := u.Finish(ctx, sumOf(body), clk.Now().Add(week7).Unix(), 0); err != nil {
		t.Fatal(err)
	}
	if n := used(t, s); n != 0 {
		t.Fatalf("a finished upload holds %d bytes", n)
	}
	checkInvariants(t, s)
}

// The most unfinished uploads a sender may have holds for requests at once.
func TestUnfinishedUploadsCounted(t *testing.T) {
	s, clk, _ := openTest(t)
	const open = 5
	var wg sync.WaitGroup
	errs := make([]error, 3*open)
	for i := range errs {
		wg.Go(func() {
			u, err := s.BeginUpload(ctx, UploadSpec{Sender: "alice@a.test", Size: 1000, Resumable: true, ID: randBytes(16), Expires: clk.Now().Add(time.Hour), Open: open})
			if err == nil {
				u.Close()
			}
			errs[i] = err
		})
	}
	wg.Wait()
	n := 0
	for _, err := range errs {
		switch {
		case err == nil:
			n++
		case !errors.Is(err, ErrUploads):
			t.Fatal(err)
		}
	}
	if n != open {
		t.Fatalf("%d uploads began, want %d", n, open)
	}
	if u, err := s.BeginUpload(ctx, UploadSpec{Sender: "bob@a.test", Size: 1000, Resumable: true, ID: randBytes(16), Expires: clk.Now().Add(time.Hour), Open: open}); err != nil {
		t.Fatalf("another sender: %v", err)
	} else {
		u.Close()
	}
	checkInvariants(t, s)
}
