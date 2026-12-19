package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/office"
)

const (
	acceptKeyUsage    = "usage: postoffice accept-key DOMAIN [FINGERPRINT] [-data DIR]"
	newDomainKeyUsage = "usage: postoffice new-domain-key [-lost] [-data DIR]"
)

// commandFlags starts the flags of a subcommand: -data, as the post office
// itself takes it.
func commandFlags(name string, getenv func(string) string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := getenv("DEARPOST_DATA")
	if dir == "" {
		dir = "/var/lib/dearpost"
	}
	return fs, fs.String("data", dir, "data directory of the post office")
}

// parseCommand parses the flags of a subcommand, which may come before or
// after its arguments, and returns the arguments.
func parseCommand(fs *flag.FlagSet, args []string, usage string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, fmt.Errorf("%w\n%s", err, usage)
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// acceptKey runs "postoffice accept-key": it shows what the post office in
// -data, which may be running, knows of the domain key of another domain,
// and with a fingerprint takes that key for the domain at once, without the
// 72 hours a new key waits (PROTOCOL.md, section 5.1).
func acceptKey(args []string, getenv func(string) string, out io.Writer, _ time.Time) error {
	fs, data := commandFlags("accept-key", getenv)
	rest, err := parseCommand(fs, args, acceptKeyUsage)
	if err != nil {
		return err
	}
	if len(rest) < 1 || len(rest) > 2 {
		return errors.New(acceptKeyUsage)
	}
	domain := strings.ToLower(strings.TrimSuffix(rest[0], "."))
	ctx := context.Background()
	if len(rest) == 1 {
		k, err := office.OtherDomainKey(ctx, *data, domain, nil)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s\n  key in use:  %s\n", domain, hex.EncodeToString(k.Known))
		if k.Waiting == nil {
			fmt.Fprintln(out, "  no new key waits")
			return nil
		}
		fmt.Fprintf(out, "  new key:     %s\n  shown since: %s\n  counts from: %s, if the domain goes on showing it\n", hex.EncodeToString(k.Waiting), k.Since.UTC().Format(time.RFC3339), k.Until.UTC().Format(time.RFC3339))
		fmt.Fprintf(out, "To take it now, ask the operator of %s over another channel for the fingerprint, and run:\n  postoffice accept-key %s FINGERPRINT\n", domain, domain)
		return nil
	}
	fp, err := hex.DecodeString(rest[1])
	if err != nil || len(fp) != sha256.Size {
		return fmt.Errorf("a fingerprint is %d hexadecimal digits", 2*sha256.Size)
	}
	before, err := office.OtherDomainKey(ctx, *data, domain, nil)
	if err != nil {
		return err
	}
	if bytes.Equal(before.Known, fp) {
		fmt.Fprintf(out, "%s is the key of %s in use already.\n", rest[1], domain)
		return nil
	}
	if before.Waiting != nil && !bytes.Equal(before.Waiting, fp) {
		return fmt.Errorf("%s shows another new key, %s", domain, hex.EncodeToString(before.Waiting))
	}
	if _, err := office.OtherDomainKey(ctx, *data, domain, fp); err != nil {
		return err
	}
	fmt.Fprintf(out, "The key of %s is now %s.\n", domain, rest[1])
	return nil
}

// newDomainKey runs "postoffice new-domain-key": it gives the post office in
// -data a new domain key, which it uses from its next start. The old key
// signs the change, or is gone with -lost (PROTOCOL.md, section 5.1).
func newDomainKey(args []string, getenv func(string) string, out io.Writer, _ time.Time) error {
	fs, data := commandFlags("new-domain-key", getenv)
	lost := fs.Bool("lost", false, "the old key is gone: nothing signs the change")
	rest, err := parseCommand(fs, args, newDomainKeyUsage)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New(newDomainKeyUsage)
	}
	previous, next, err := office.NewDomainKey(*data, *lost)
	if err != nil {
		return err
	}
	if previous != nil {
		fmt.Fprintf(out, "Old domain key: %s\n", hex.EncodeToString(previous.Fingerprint()))
	}
	fmt.Fprintf(out, "New domain key: %s\n", hex.EncodeToString(next.Fingerprint()))
	if *lost {
		fmt.Fprintln(out, "Restart the post office to use it. Other post offices and apps take it after it has been shown for 72 hours; letters wait until then.")
	} else {
		fmt.Fprintln(out, "Restart the post office to use it. The old key signed the change (domain.key.change), so others take it at once. Back up both files.")
	}
	return nil
}
