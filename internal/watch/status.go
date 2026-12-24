package watch

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Status writes in a few lines how a watcher is, from the state it left on
// disk, and reports whether it does its work: its rounds go on, and no
// letter waits for the mail to work.
func Status(cfg *Config, out io.Writer, now time.Time) (bool, error) {
	st, err := readState(filepath.Join(cfg.StateDir, stateFile))
	if err != nil {
		return false, err
	}
	ok := true
	if st.LastRound.IsZero() {
		fmt.Fprintln(out, "no round yet")
		return false, nil
	}
	age := now.Sub(st.LastRound)
	fmt.Fprintf(out, "last round %s ago\n", age.Round(time.Second))
	ok = ok && age <= maxGap
	w := &Watcher{cfg: cfg, now: func() time.Time { return now }}
	if w.paused() {
		fmt.Fprintln(out, "paused")
	}
	open := st.Tracks.open()
	if cfg.Mail != nil {
		open = open[:0]
		for _, p := range st.Held {
			open = append(open, p)
		}
		sortProblems(open)
		for _, l := range st.Outbox {
			fmt.Fprintf(out, "a letter waits since %s, %d tries\n", l.At.Format(time.RFC3339), l.Tries)
			ok = ok && now.Sub(l.At) < MaxPause
		}
		if cfg.Peer != nil {
			if st.PeerAt.IsZero() {
				fmt.Fprintf(out, "%s has never answered\n", cfg.Peer.Name)
			} else {
				fmt.Fprintf(out, "%s answered %s ago\n", cfg.Peer.Name, now.Sub(st.PeerAt).Round(time.Second))
			}
		}
	}
	if cfg.Serve != nil {
		if st.Asked.IsZero() {
			fmt.Fprintf(out, "%s has never asked\n", cfg.Serve.Peer)
		} else {
			fmt.Fprintf(out, "%s asked %s ago\n", cfg.Serve.Peer, now.Sub(st.Asked).Round(time.Second))
		}
	}
	fmt.Fprintf(out, "%d wrong now\n", len(open))
	for _, p := range open {
		fmt.Fprintf(out, "- %s on %s since %s: %s\n", p.Check, p.Server, p.Since.Format(time.RFC3339), p.Detail)
	}
	return ok, nil
}

// Look does every check once, the slow ones too, writes what each saw, and
// keeps and sends nothing.
func (w *Watcher) Look(ctx context.Context, out io.Writer) bool {
	for _, j := range w.jobs {
		w.pending = append(w.pending, j.run(ctx, w.now())...)
	}
	if w.letters != nil {
		for _, b := range w.letters.boxes {
			b.asked = time.Time{} // whatever was asked a moment ago
		}
	}
	results := append(w.look(ctx), w.pending...)
	if w.cfg.Peer != nil {
		r := Result{Check: checkWatcher, Server: w.cfg.Peer.Name}
		if w.fetch(ctx) == nil {
			r.Outcome, r.Detail = Fail, w.noPeer
		}
		results = append(results, r)
	}
	depend(results, w.cfg.Server)
	results = merge(results)
	slices.SortFunc(results, func(a, b Result) int {
		if c := strings.Compare(a.Server, b.Server); c != 0 {
			return c
		}
		return severity(a.Check) - severity(b.Check)
	})
	fine := true
	for _, r := range results {
		word := map[Outcome]string{OK: "ok", Fail: "FAIL", Unknown: "?"}[r.Outcome]
		fine = fine && r.Outcome != Fail
		fmt.Fprintln(out, strings.TrimRight(fmt.Sprintf("%-12s %-12s %-4s %s", r.Server, r.Check, word, r.Detail), " "))
	}
	return fine
}
