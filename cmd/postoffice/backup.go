package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/DearPost/postoffice/internal/office"
)

const backupUsage = "usage: postoffice backup FILE [-data DIR]"

// backup runs "postoffice backup": it writes a copy of the database of the
// post office in -data, which may be running, to a new file, without
// letters and traces of who wrote to whom.
func backup(args []string, getenv func(string) string, out io.Writer, _ time.Time) error {
	fs, data := commandFlags("backup", getenv)
	rest, err := parseCommand(fs, args, backupUsage)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New(backupUsage)
	}
	if err := office.Backup(context.Background(), *data, rest[0]); err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s. The keys beside the database are not in it: keep copies of domain.key, domain.key.change if there is one, registration.key, vrf.key and office.secret.\n", rest[0])
	return nil
}
