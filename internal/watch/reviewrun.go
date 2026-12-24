package watch

import (
	"context"
	"slices"

	"github.com/DearPost/protocol/go/conformance"
)

// others returns the post offices of the directory that are neither ours
// nor to be skipped, by the domain each is looked at by.
func (w *Watcher) others() []string {
	d := w.dir.get()
	if d == nil {
		return nil
	}
	skip := slices.Clone(w.cfg.Review.Skip)
	for _, s := range w.cfg.Servers {
		skip = append(skip, s.Domains...)
	}
	var out []string
	for _, o := range d.Offices {
		if len(o.Domains) == 0 || slices.ContainsFunc(o.Domains, func(x string) bool { return slices.Contains(skip, x) }) {
			continue
		}
		out = append(out, o.Domains[0])
	}
	return out
}

// review looks at the post offices of others once a day, one after the
// other, with the read-only checks of dearpost-conformance.
func (w *Watcher) review(ctx context.Context) {
	var looks []lookOffice
	for _, domain := range w.others() {
		rep, err := conformance.Run(ctx, conformance.Options{Domain: domain, HTTP: w.http, Resolver: w.srv, Timeout: w.conformTo, Now: w.now})
		if ctx.Err() != nil {
			return
		}
		l := lookOffice{Office: domain, Failed: map[string]string{}}
		if err != nil {
			l.Failed["run"] = err.Error()
		}
		for _, r := range rep.Results {
			switch r.Status {
			case conformance.Fail:
				l.Failed[r.ID] = r.Detail
			case conformance.Warn:
				// The directory asks for a push gateway; the protocol alone
				// does not.
				if r.ID == "push.gateway" {
					l.Failed[r.ID] = r.Detail
				}
			case conformance.Skip:
				l.Skipped = append(l.Skipped, r.ID)
			}
		}
		looks = append(looks, l)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.desk.takeReview(w.now(), looks)
}
