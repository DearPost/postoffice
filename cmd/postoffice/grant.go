package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/office"
	"github.com/DearPost/protocol/go/dearpost"
)

const grantUsage = "usage: postoffice grant-name [-beyond-limits] NAME[@DOMAIN] [-for 10m] [-data DIR] [-domains LIST] [-register-base URL]"

// maxNameGrant is the longest an operator's grant of a name may last.
const maxNameGrant = 7 * 24 * time.Hour

// registerLink is the DearPost app's link for registering an address, the
// default of -register-base. The name and the code go in the fragment,
// which browsers never send to a web server, so neither shows up in a
// server's log.
const registerLink = "https://dearpost.app/register"

// grantName runs "postoffice grant-name": it prints a one-time code, and a
// registration link with it, that lets the next registration of exactly
// the address NAME@DOMAIN carrying the code pass the reserved file, until
// the grant expires (docs/registration.md, "Granting an address").
// Service names the operator may need, such as postoffice, can be
// granted too; the other public name rules still apply. At a post
// office whose registration is closed the grant is what lets the person
// register at all, without a sign-in or an attestation. With -beyond-limits
// the registration also passes the limits of the account and the device,
// and uses neither: for a person whose case the limits did not foresee. A
// NAME without a domain is on the first of -domains. It writes to the
// database of the office in -data, which may be running.
func grantName(args []string, getenv func(string) string, out io.Writer, now time.Time) error {
	fs := flag.NewFlagSet("grant-name", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	env := func(name, def string) string {
		if v := getenv(name); v != "" {
			return v
		}
		return def
	}
	data := fs.String("data", env("DEARPOST_DATA", "/var/lib/dearpost"), "data directory of the post office")
	domains := fs.String("domains", env("DEARPOST_DOMAINS", ""), "domains the post office serves")
	d := fs.Duration("for", 10*time.Minute, "how long the grant lasts")
	beyond := fs.Bool("beyond-limits", false, "let the registration pass the limits of the account and the device, and use neither")
	base := fs.String("register-base", env("DEARPOST_REGISTER_BASE", registerLink), "link that opens registration in your app")
	// Flags may come before or after the name.
	var names []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return fmt.Errorf("%w\n%s", err, grantUsage)
		}
		if fs.NArg() == 0 {
			break
		}
		names = append(names, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(names) != 1 {
		return errors.New(grantUsage)
	}
	if *d <= 0 || *d > maxNameGrant {
		return fmt.Errorf("-for must be more than 0 and at most %v", maxNameGrant)
	}
	if *base == "" || strings.Contains(*base, "#") {
		return errors.New("-register-base must be a link without #: the address and the code go after it")
	}
	var served []string
	for _, s := range strings.Split(*domains, ",") {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			served = append(served, s)
		}
	}
	name := names[0]
	if !strings.Contains(name, "@") {
		if len(served) == 0 {
			return errors.New("give the name as NAME@DOMAIN, or set -domains")
		}
		name += "@" + served[0]
	}
	addr, err := dearpost.NormalizeAddress(name)
	if err != nil {
		return fmt.Errorf("not an address: %w", err)
	}
	if _, domain := dearpost.SplitAddress(addr); len(served) > 0 && !slices.Contains(served, domain) {
		return fmt.Errorf("%s is not one of -domains; the reserved file applies only to them", domain)
	}
	until := now.Add(*d)
	code, err := office.GrantName(context.Background(), *data, addr, *beyond, until)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Until %s the next registration of %s that carries this code passes the reserved file and the service names an operator may give out, once; the other public name rules still apply. With -registration closed it is the only way in, and needs neither a sign-in nor an app check. A new grant of the name voids this one.\n\n", until.UTC().Format(time.RFC3339), addr)
	if *beyond {
		fmt.Fprintf(out, "It passes the limits of the account and the device too, and uses neither. The sign-in and the app check stay.\n\n")
	}
	fmt.Fprintf(out, "Code: %s\n", dearpost.B64(code))
	fmt.Fprintf(out, "Link: %s#name=%s&grant=%s\n", *base, url.QueryEscape(addr), dearpost.B64(code))
	return nil
}
