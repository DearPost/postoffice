package office

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

func uploadRequest(size uint64) dearpost.UploadRequest {
	return dearpost.UploadRequest{Size: size, SHA256: dearpost.RandomBytes(32), EnvelopeID: dearpost.RandomBytes(16), To: "nobody@example.org"}
}

// Uploads begun and left take no room from the others: with more announced
// than the cache holds, letters come and go as before.
func TestUploadsLeftTakeNoRoom(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 128<<20, "a.test", "b.test")
	a := w.offices["a.test"]
	alice, bob, rita := w.user("alice@a.test"), w.user("bob@a.test"), w.user("rita@b.test")
	size := uint64(a.conf.CacheBytes / 25) // within a share of 1/20
	for i := range 4 {
		c := w.user(fmt.Sprintf("person%d@a.test", i))
		for range uploadsPerAddress {
			if resp, _ := signedDo(t, w, a, c, http.MethodPost, "/v0/uploads", dearpost.MustMarshal(uploadRequest(size))); resp.StatusCode != http.StatusCreated {
				t.Fatalf("begin: %d", resp.StatusCode)
			}
		}
	}
	if n, _ := a.store.CacheUsed(ctx); n > 1<<20 {
		t.Fatalf("uploads of which nothing arrived hold %d bytes", n)
	}
	for _, c := range []*client.Client{alice, rita} {
		if _, err := c.Send(ctx, "bob@a.test", "a letter", client.SendOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := alice.SendUpload(ctx, fakeEnvelope("bob@a.test", 3<<20), client.UploadOptions{}); err != nil {
		t.Fatal(err)
	}
	if items, err := bob.Inbox(ctx); err != nil || len(items) != 3 {
		t.Fatalf("%d letters arrived, %v", len(items), err)
	}
}

// A part that finds no room is refused with a wait. What arrived stays, and
// the same upload goes on later.
func TestUploadGoesOnAfterFullCache(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 128<<20, "a.test")
	a := w.offices["a.test"]
	alice, bob := w.user("alice@a.test"), w.user("bob@a.test")
	env := fakeEnvelope("bob@a.test", 3<<20)
	u, err := alice.StartUpload(ctx, env, client.UploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	body := dearpost.MustMarshal(env)
	path := "/v0/uploads/" + dearpost.B64(u.Status().UploadID)
	if resp, _ := signedDo(t, w, a, alice, http.MethodPut, path+"/0", body[:1<<20]); resp.StatusCode != http.StatusOK {
		t.Fatalf("first part: %d", resp.StatusCode)
	}

	// Another upload of hers takes what is left of her share.
	share := a.quotaFor(envelopeSender{address: "alice@a.test"}).SenderShare
	other, err := a.store.BeginUpload(ctx, store.UploadSpec{Sender: "alice@a.test", Size: share - store.ChargeOf(1<<20) - 1<<20})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		resp, _ := signedDo(t, w, a, alice, http.MethodPut, path+"/1048576", body[1<<20:])
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
			t.Fatalf("a part without room: %d, Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
		}
	}
	var st dearpost.UploadStatus
	resp, data := signedDo(t, w, a, alice, http.MethodGet, path, nil)
	if resp.StatusCode != http.StatusOK || dearpost.Unmarshal(data, &st) != nil || st.Offset != 1<<20 || st.Done {
		t.Fatalf("status after the refusal: %d %+v", resp.StatusCode, st)
	}
	other.Discard(ctx)
	if err := u.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if items, err := bob.Inbox(ctx); err != nil || len(items) != 1 {
		t.Fatalf("%d letters arrived, %v", len(items), err)
	}
}

// The request that begins an upload is small, and of it only the known
// fields are kept.
func TestUploadRequestIsSmall(t *testing.T) {
	w := newWorld(t, 128<<20, "a.test")
	a := w.offices["a.test"]
	alice := w.user("alice@a.test")
	begin := func(pad int) int {
		req := uploadRequest(1000)
		body := dearpost.MustMarshal(struct {
			EnvelopeID []byte `cbor:"envelope_id"`
			SHA256     []byte `cbor:"sha256"`
			Size       uint64 `cbor:"size"`
			To         string `cbor:"to"`
			Pad        []byte `cbor:"pad"`
		}{req.EnvelopeID, req.SHA256, req.Size, req.To, make([]byte, pad)})
		resp, data := signedDo(t, w, a, alice, http.MethodPost, "/v0/uploads", body)
		if resp.StatusCode == http.StatusCreated {
			var st dearpost.UploadStatus
			if err := dearpost.Unmarshal(data, &st); err != nil {
				t.Fatal(err)
			}
			info, err := a.store.UploadInfo(context.Background(), st.UploadID, "alice@a.test")
			if err != nil || len(info.Meta) > 200 {
				t.Fatalf("%d bytes kept of the request, %v", len(info.Meta), err)
			}
		}
		return resp.StatusCode
	}
	if st := begin(2000); st != http.StatusCreated {
		t.Fatalf("with a field of a later version: %d", st)
	}
	if st := begin(maxUploadRequest); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("a large request: %d", st)
	}
}

// A person has 16 unfinished uploads at most, however many requests ask at
// once.
func TestUploadsPerPersonAtOnce(t *testing.T) {
	w := newWorld(t, 128<<20, "a.test")
	a := w.offices["a.test"]
	alice := w.user("alice@a.test")
	var wg sync.WaitGroup
	status := make([]int, 2*uploadsPerAddress)
	for i := range status {
		wg.Go(func() {
			resp, _ := signedDo(t, w, a, alice, http.MethodPost, "/v0/uploads", dearpost.MustMarshal(uploadRequest(1000)))
			status[i] = resp.StatusCode
		})
	}
	wg.Wait()
	n := map[int]int{}
	for _, s := range status {
		n[s]++
	}
	if n[http.StatusCreated] != uploadsPerAddress || n[http.StatusTooManyRequests] != uploadsPerAddress {
		t.Fatalf("answers %v", n)
	}
	if a.metrics.limits["uploads"] != uploadsPerAddress {
		t.Fatal("the refusals are not counted")
	}
	var api *client.APIError
	if _, err := alice.StartUpload(context.Background(), fakeEnvelope("alice@a.test", 10), client.UploadOptions{}); !errors.As(err, &api) || api.RetryAfter == 0 {
		t.Fatalf("one more: %v", err)
	}
}
