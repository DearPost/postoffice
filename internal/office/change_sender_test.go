package office

import (
	"context"
	"errors"
	"testing"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// A device writes before it heard that another one changed the address: the
// letter names the address left and the post office the new one. The
// recipient's client finds out that both are one person's, and only then
// (PROTOCOL.md, section 13.2, forged senders).
func TestLetterSealedBeforeTheChangeWasHeardOf(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test", "b.test")
	ctx := context.Background()
	anna := w.user("anna@a.test")
	mac := another(t, w, anna)
	for _, to := range []*client.Client{w.user("bob@b.test"), w.user("bella@a.test")} {
		c := w.user("helper" + to.Device.Address[:3] + "@a.test")
		// Anna changes; the Mac, which did not look into its inbox, writes.
		if anna.Device.Address == "anna@a.test" {
			mustMove(t, anna, "fresh@a.test", client.ChangeOptions{})
		}
		send1(t, mac, to.Device.Address, "From the Mac", client.SendOptions{})
		send1(t, c, to.Device.Address, "From somebody else", client.SendOptions{})
		items := inboxItems(t, to)
		if len(items) != 2 {
			t.Fatalf("%d letters", len(items))
		}
		sl, kept, err := to.OpenLetter(items[0], nil)
		if !errors.Is(err, dearpost.ErrForgedSender) || len(kept) != 0 || sl.Letter.From != "anna@a.test" {
			t.Fatalf("letter from %q: %v", sl.Letter.From, err)
		}
		from, err := to.MovedSender(ctx, sl, items[0])
		if err != nil || from != "fresh@a.test" {
			t.Fatalf("the sender is %q, %v", from, err)
		}
		kept, err = dearpost.KeepAcceptancesOf(nil, items[0].Acceptances, []string{from, sl.Letter.From}, to.Device.Addresses(), w.clk.Now())
		if err != nil || len(kept) == 0 {
			t.Fatalf("acceptances: %v", err)
		}
		if items[0].ReportTag == nil {
			t.Fatal("no report tag")
		}
		if err := to.Report(ctx, from, items[0].Envelope.EnvelopeID, items[0].ReportTag, dearpost.ReportUnwanted); err != nil {
			t.Fatalf("a report names the address the post office named: %v", err)
		}

		// A post office that names one of its people for the letter of
		// another is still found out.
		forged := items[0]
		forged.Acceptances = items[1].Acceptances
		if _, err := to.MovedSender(ctx, sl, forged); !errors.Is(err, dearpost.ErrForgedSender) {
			t.Fatalf("a letter of Anna in somebody else's name: %v", err)
		}
		forged.Acceptances = nil
		if _, err := to.MovedSender(ctx, sl, forged); !errors.Is(err, dearpost.ErrForgedSender) {
			t.Fatalf("without acceptances: %v", err)
		}
	}
}
