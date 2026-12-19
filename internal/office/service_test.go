package office

import (
	"context"
	"strings"
	"testing"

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
