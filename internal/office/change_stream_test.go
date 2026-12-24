package office

import (
	"context"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// nextItem returns the next item of a stream, skipping other messages.
func nextItem(t *testing.T, s *client.Stream) *dearpost.InboxItem {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		m, err := s.Next(ctx)
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		if m.T == dearpost.StreamItem {
			return m.Item
		}
	}
}

// The streams of a person stay open through a change: the other devices
// hear about it at once, and letters go on arriving on the same stream,
// also those to the address left. A deletion closes them.
func TestStreamsFollowAChange(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	anna, bob := w.user("anna@a.test"), w.user("bob@b.test")
	mac := another(t, w, anna)
	phone, err := anna.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	desk, err := mac.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer desk.Close()

	take := func(s *client.Stream, c *client.Client) dearpost.AddressNotice {
		t.Helper()
		it := nextItem(t, s)
		if it.Address == nil {
			t.Fatalf("item %q", it.Kind)
		}
		if _, err := c.TakeNotice(ctx, *it.Address); err != nil {
			t.Fatal(err)
		}
		if err := s.Ack(ctx, *it); err != nil {
			t.Fatal(err)
		}
		return *it.Address
	}
	letter := func(want, when string) {
		t.Helper()
		for _, x := range []struct {
			s *client.Stream
			c *client.Client
		}{{phone, anna}, {desk, mac}} {
			it := nextItem(t, x.s)
			if it.Envelope == nil {
				t.Fatalf("%s: item %q", when, it.Kind)
			}
			sl, err := x.c.Device.Open(*it.Envelope)
			if err != nil || sl.Letter.Body != want {
				t.Fatalf("%s: %q %v", when, sl.Letter.Body, err)
			}
			if err := x.s.Ack(ctx, *it); err != nil {
				t.Fatal(err)
			}
		}
	}

	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	if n := take(desk, mac); n.Changed == nil || mac.Device.Address != "fresh@a.test" {
		t.Fatalf("the Mac: %+v", n)
	}
	send1(t, bob, "anna@a.test", "to the old one", client.SendOptions{})
	letter("to the old one", "after the change")
	// Changed twice more, the last time back.
	mustMove(t, mac, "fresher@a.test", client.ChangeOptions{})
	take(phone, anna)
	mustMove(t, anna, "anna@a.test", client.ChangeOptions{})
	take(desk, mac)
	send1(t, bob, "fresh@a.test", "to the middle one", client.SendOptions{})
	letter("to the middle one", "taken back")

	del, err := anna.DeleteAddress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := take(desk, mac); n.DeletesAt != uint64(del.At.Unix()) {
		t.Fatalf("the Mac: %+v", n)
	}
	if err := mac.CancelDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	if n := take(phone, anna); !n.Kept {
		t.Fatalf("the phone: %+v", n)
	}
	if _, err := anna.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	take(desk, mac)
	w.clk.Advance(dearpost.DeletionDelay + time.Minute)
	w.offices["a.test"].Sweep(ctx)
	for _, s := range []*client.Stream{phone, desk} {
		end, cancel := context.WithTimeout(ctx, 10*time.Second)
		for {
			if _, err := s.Next(end); err != nil {
				break
			}
		}
		if end.Err() != nil {
			t.Error("the stream of a deleted address stays open")
		}
		cancel()
	}
	if h := w.offices["a.test"].hub; len(h.moved) != 0 {
		t.Errorf("the addresses are kept in memory: %v", h.moved)
	}
}

// A device that sleeps is woken for the notice, and goes on being woken
// for letters, also to the address left.
func TestPushFollowsAChange(t *testing.T) {
	pw := newPushWorld(t, "a.test", "b.test")
	ctx := context.Background()
	anna, tok := pw.iphone("anna@a.test")
	mac := another(t, pw.world, anna)
	if _, err := mac.UploadPrekeys(ctx, 40, false); err != nil {
		t.Fatal(err)
	}
	_, macTok := pw.registerAPNs(mac)
	bob := pw.user("bob@b.test")

	mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
	pw.flush("a.test")
	if pw.apnsFor(macTok) != 1 || pw.apnsFor(tok) != 0 {
		t.Fatalf("woken for the change: the other device %d times, the asking one %d", pw.apnsFor(macTok), pw.apnsFor(tok))
	}
	takeNotices(t, mac)
	pw.clk.Advance(time.Hour)
	send1(t, bob, "anna@a.test", "Hello", client.SendOptions{})
	pw.flush("a.test")
	if pw.apnsFor(tok) != 1 || pw.apnsFor(macTok) != 2 {
		t.Fatalf("woken for the letter: %d and %d", pw.apnsFor(tok), pw.apnsFor(macTok))
	}
	// A deletion wakes the others too.
	openAll(t, anna)
	openAll(t, mac)
	pw.clk.Advance(time.Hour)
	if _, err := anna.DeleteAddress(ctx); err != nil {
		t.Fatal(err)
	}
	pw.flush("a.test")
	if pw.apnsFor(macTok) != 3 {
		t.Fatalf("woken for the deletion: %d", pw.apnsFor(macTok))
	}
}
