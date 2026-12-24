package office

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// A letter to a service address of a post office reaches the address its
// operator named, sealed like any other, and says which service address it
// was written to (PROTOCOL.md, section 5.4).
func TestLettersToServiceAddresses(t *testing.T) {
	ctx := context.Background()
	w := newWorldCfg(t, func(c *Config) {
		c.ServiceAddress = map[string]string{"a.test": "Olga@b.test", "b.test": "olga@b.test", "c.test": "ghost@c.test"}[c.Domains[0]]
	}, "a.test", "b.test", "c.test")
	anna, boris, olga := w.user("anna@a.test"), w.user("boris@b.test"), w.user("olga@b.test")

	for _, c := range []struct {
		from *client.Client
		to   string
	}{
		{anna, "abuse@b.test"},    // another post office
		{boris, "privacy@b.test"}, // the writer's own
		{boris, "support@a.test"}, // answered for at yet another
	} {
		env, err := c.from.Send(ctx, c.to, "Hello", client.SendOptions{})
		if err != nil {
			t.Fatalf("%s: %v", c.to, err)
		}
		if env.To != "olga@b.test" {
			t.Errorf("%s: the envelope is for %s", c.to, env.To)
		}
		items, err := olga.Inbox(ctx)
		if err != nil || len(items) != 1 {
			t.Fatalf("%s: %d letters, %v", c.to, len(items), err)
		}
		signed, _, err := olga.OpenLetter(items[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		if l := signed.Letter; l.To != "olga@b.test" || l.ServiceAddress() != c.to || l.From != c.from.Device.Address {
			t.Errorf("letter to %s: %+v", c.to, l)
		}
		if err := olga.Ack(ctx, items...); err != nil {
			t.Fatal(err)
		}
	}

	for _, to := range []string{
		"carol@b.test",      // a person's name is never redirected
		"p0stmaster@b.test", // nor a look-alike of a service name
		"abuse@c.test",      // the address named does not exist
	} {
		if _, err := anna.Send(ctx, to, "Hello", client.SendOptions{}); !client.IsCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Errorf("%s: %v", to, err)
		}
	}
	if items, err := olga.Inbox(ctx); err != nil || len(items) != 0 {
		t.Errorf("%d letters more, %v", len(items), err)
	}

	// Nobody can hold a service name on a domain that names an address.
	for _, name := range dearpost.ServiceNames {
		if !w.offices["b.test"].names.Reserved(name+"@b.test", true) {
			t.Errorf("%s is not reserved", name)
		}
	}
}

// The descriptor of a domain hosted for its owner does not name the post
// office's operator: the owner's support@ is the owner's.
func TestHostedDomainHasNoServiceAddress(t *testing.T) {
	w := newWorldCfg(t, func(c *Config) { c.ServiceAddress = "olga@a.test" }, "a.test")
	o := w.offices["a.test"].Office
	o.hosted.set("smith.example", true)
	for domain, want := range map[string]string{"a.test": "olga@a.test", "smith.example": ""} {
		d, err := o.Descriptor(domain)
		if err != nil || d.ServiceAddress != want || d.Verify(w.clk.Now()) != nil {
			t.Errorf("%s: %q, %v", domain, d.ServiceAddress, err)
		}
	}
}

func TestServiceAddressConfig(t *testing.T) {
	c := Config{Domains: []string{"a.test"}, APIBase: "https://post.a.test", DataDir: t.TempDir()}
	for address, want := range map[string]string{
		"":                   "",
		"olga@a.test":        "",
		"Olga@Other.Example": "",
		"support@a.test":     "is a service name itself",
		"olga":               "is not a DearPost address",
	} {
		c.ServiceAddress = address
		if err := c.Validate(); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", address, err)
		}
	}
}

// The operator can grant a service name they need themselves, and no other
// name a public rule reserves.
func TestGrantedServiceName(t *testing.T) {
	ctx := context.Background()
	w, p := namesWorld(t, 1)
	o := w.offices["a.test"]
	grant := func(addr string) []byte {
		t.Helper()
		code, err := GrantName(ctx, o.cfg.DataDir, addr, false, w.clk.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	for i, name := range []string{"abuse", "privacy", "support", "postmaster", "yourname", "test", "demo1", "dearpost", "p0stoffice", "post.office"} {
		got := postRegisterGrant(t, w, name+"@a.test", true, p.ios(w.clk, fmt.Sprintf("never-%d", i)), grant(name+"@a.test"))
		if got.code() != dearpost.ErrCodeNameReserved {
			t.Errorf("%s with a grant: %d %s", name, got.status, got.code())
		}
	}
	code := grant("postoffice@a.test")
	if got := postRegister(t, w, "postoffice@a.test", true, p.ios(w.clk, "stranger")); got.code() != dearpost.ErrCodeNameReserved {
		t.Fatalf("without a grant: %d %s", got.status, got.code())
	}
	if got := postRegisterGrant(t, w, "postoffice@a.test", true, p.ios(w.clk, "guesser"), []byte("0123456789abcdef")); got.code() != dearpost.ErrCodeNameTaken {
		t.Fatalf("with another code: %d %s", got.status, got.code())
	}
	c := w.newClient("postoffice@a.test")
	if _, err := c.RegisterWith(ctx, client.RegisterOptions{Prekeys: 1, Attester: p.ios(w.clk, "operator"), Grant: code}); err != nil {
		t.Fatalf("the operator: %v", err)
	}
}

// An address can be a DearPost address and keep its ordinary mailbox on the
// front mail server: sealed letters come here, and everything about its
// ordinary email is left to the front server, whatever its settings say.
func TestFrontMailbox(t *testing.T) {
	ctx := context.Background()
	w := newWorldCfg(t, func(c *Config) { c.OldMail.FrontMailboxes = []string{"Marta@B.test"} }, "b.test")
	o := w.offices["b.test"]
	marta, anna := w.user("marta@b.test"), w.user("anna@b.test")
	if _, err := marta.PutSettings(ctx, false, "en", 1); err != nil {
		t.Fatal(err)
	}
	policy, sm := o.PolicyHandler(), o.SocketmapHandler()
	ask := func(rcpt, client string) string {
		return policy(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": "RCPT",
			"sender": "friend@example.org", "recipient": rcpt, "client_address": client})
	}
	if a := ask("marta@b.test", "192.0.2.1"); a != "DUNNO" {
		t.Fatalf("policy: %q", a)
	}
	for i := 0; i < 25; i++ {
		ask("guess"+strconv.Itoa(i)+"@b.test", "198.51.100.7")
	}
	if a, b := ask("marta@b.test", "198.51.100.7"), ask("anna@b.test", "198.51.100.7"); a != "DUNNO" || b == "DUNNO" {
		t.Fatalf("policy for a network that guesses: %q and %q", a, b)
	}
	for _, m := range []string{"recipient", "transport"} {
		if s, _ := sm(ctx, m, "marta@b.test"); s != "NOTFOUND" {
			t.Fatalf("socketmap %s: %s", m, s)
		}
	}
	to := smtpd.Path{Local: "Marta", Domain: "b.test"}
	if res := o.decideRcpt(ctx, smtpd.Path{Local: "friend", Domain: "example.org"}, to, 0, roomCheck{}); res.reply.Code != 0 || !o.misrouted(ctx, to, res) {
		t.Fatalf("over LMTP: %+v", res)
	}
	for c, want := range map[*client.Client]bool{marta: false, anna: true} {
		_, s, err := c.Settings(ctx)
		if err != nil || s.OldEmailHere != want {
			t.Fatalf("%s: old email here %v, want %v: %v", c.Device.Address, s.OldEmailHere, want, err)
		}
	}
	if _, err := anna.Send(ctx, "marta@b.test", "Hello", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	if items, err := marta.Inbox(ctx); err != nil || len(items) != 1 {
		t.Fatalf("inbox: %d letters, %v", len(items), err)
	}
}
