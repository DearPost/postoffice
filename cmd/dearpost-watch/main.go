// Command dearpost-watch watches post offices and writes to their owner
// when something stays wrong (docs/watch.md).
//
//	dearpost-watch run -config FILE           watch until stopped
//	dearpost-watch facts -config FILE         as root: find out what only root may know
//	dearpost-watch register -config FILE      once: create the standing addresses, from grants on standard input
//	dearpost-watch look -config FILE          do every check once and show what it saw
//	dearpost-watch status -config FILE        how the watcher is; status 1 if it does not do its work
//	dearpost-watch pause -config FILE [15m]   be quiet, for a restart that is meant
//	dearpost-watch resume -config FILE        end the pause
//	dearpost-watch test-letter -config FILE   send a letter now
//	dearpost-watch path SECRETFILE            the path at which findings are handed over
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // the letters name local times, also on a server without zone files

	"github.com/DearPost/postoffice/internal/watch"
	"github.com/DearPost/protocol/go/conformance"
)

const usage = `usage: dearpost-watch run | facts | register | look | status | pause [15m] | resume | test-letter, each with -config FILE
       dearpost-watch path SECRETFILE`

var errUsage = errors.New(usage)

// errNotWell is the answer of status and look when something is wrong.
var errNotWell = errors.New("")

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout)
	switch {
	case err == nil:
	case err == errUsage:
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	case err == errNotWell:
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, "dearpost-watch:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	name := args[0]
	if name == "path" {
		if len(args) != 2 {
			return errUsage
		}
		p, err := watch.SecretPath(args[1])
		if err == nil {
			fmt.Fprintln(out, p)
		}
		return err
	}
	fs := flag.NewFlagSet("dearpost-watch "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "/etc/dearpost-watch/config.json", "")
	if fs.Parse(args[1:]) != nil || fs.NArg() > 0 && name != "pause" || fs.NArg() > 1 {
		return errUsage
	}
	cfg, err := watch.Load(*config)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The program is small and mostly waits: it gives memory back early.
	debug.SetGCPercent(50)
	switch name {
	case "run":
		w, err := newWatcher(cfg, log)
		if err != nil {
			return err
		}
		return w.Run(ctx)
	case "facts":
		if cfg.Facts == nil {
			return fmt.Errorf("%s has no facts", *config)
		}
		watch.RunFacts(ctx, cfg.Facts, log)
		return nil
	case "register":
		if cfg.Letters == "" {
			return fmt.Errorf("%s has no letters", *config)
		}
		grants, err := readGrants(in)
		if err != nil {
			return err
		}
		w, err := newWatcher(cfg, log)
		if err != nil {
			return err
		}
		return watch.Register(ctx, cfg, w, grants, out)
	case "look":
		w, err := newWatcher(cfg, log)
		if err != nil {
			return err
		}
		if !w.Look(ctx, out) {
			return errNotWell
		}
		return nil
	case "status":
		ok, err := watch.Status(cfg, out, time.Now())
		if err == nil && !ok {
			err = errNotWell
		}
		return err
	case "pause":
		d := watch.MaxPause
		if fs.NArg() == 1 {
			if d, err = time.ParseDuration(fs.Arg(0)); err != nil || d <= 0 {
				return errUsage
			}
		}
		until, err := watch.Pause(cfg.StateDir, time.Now(), d)
		if err == nil {
			fmt.Fprintln(out, "quiet until", until.Format(time.TimeOnly))
		}
		return err
	case "resume":
		return watch.Resume(cfg.StateDir)
	case "test-letter":
		w, err := newWatcher(cfg, log)
		if err != nil {
			return err
		}
		return w.SendTest()
	}
	return errUsage
}

// newWatcher makes a watcher, as the user its files belong to: what
// another user leaves in the state directory the watcher could not read.
func newWatcher(cfg *watch.Config, log *slog.Logger) (*watch.Watcher, error) {
	fi, err := os.Stat(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s belongs to the user with id %d: run this as that user, for example with runuser -u", cfg.StateDir, st.Uid)
	}
	return watch.New(cfg, log)
}

// readGrants reads one grant on each line, as `postoffice grant-name`
// prints them. They are not arguments: those are visible to every user of
// the server.
func readGrants(in io.Reader) ([]conformance.Grant, error) {
	var out []conformance.Grant
	s := bufio.NewScanner(in)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		g, err := conformance.ParseGrant(line)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	if len(out) == 0 && s.Err() == nil {
		return nil, errors.New("no grants on standard input: one on each line, a registration link or ADDRESS=CODE")
	}
	return out, s.Err()
}
