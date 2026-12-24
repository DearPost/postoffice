package watch

import (
	"slices"
	"strings"
	"time"
)

// Outcome is what one look at something found.
type Outcome int

const (
	OK Outcome = iota
	Fail
	// Unknown means the look says nothing: what it depends on is broken
	// itself, or this server has no network.
	Unknown
)

// Result is the outcome of one check of one server in one round.
type Result struct {
	Check   string // one of the names in texts.go
	Server  string
	Outcome Outcome
	Detail  string // what was seen, for the letter
	Certain bool   // a failure that more looks cannot change
	Rare    bool   // looked at less often than every round: one success ends it
}

func key(check, server string) string { return check + "@" + server }

// When a failure becomes a problem, and a problem ends.
const (
	failsToOpen = 3
	oksToClose  = 3
	// A problem that comes back within flapWithin of its end stays open
	// until flapQuiet has passed without a failure, so that something that
	// works now and then writes one letter, not one every few minutes.
	flapWithin = 6 * time.Hour
	flapQuiet  = time.Hour
	// A problem nobody looks at any more, since the configuration changed,
	// is dropped after this.
	forgetAfter = 48 * time.Hour
)

// track follows one check of one server.
type track struct {
	Check  string    `json:"check"`
	Server string    `json:"server"`
	Detail string    `json:"detail,omitempty"`
	Fails  int       `json:"fails,omitempty"` // in a row, while not open
	First  time.Time `json:"first,omitzero"`  // the first of them
	Open   bool      `json:"open,omitempty"`
	Since  time.Time `json:"since,omitzero"`
	OKs    int       `json:"oks,omitempty"` // in a row, while open
	OKFrom time.Time `json:"ok_from,omitzero"`
	Again  bool      `json:"again,omitempty"` // it came back soon after it ended
	Closed time.Time `json:"closed,omitzero"` // when it last ended
	Looked time.Time `json:"looked,omitzero"` // the last result, of any outcome
	// Certain is set if the failure that opened it was.
	Certain bool `json:"certain,omitempty"`
}

// Problem is something that stays wrong.
type Problem struct {
	Check  string    `json:"check"`
	Server string    `json:"server"`
	Detail string    `json:"detail,omitempty"`
	Since  time.Time `json:"since"`
	// Until is when it ended; zero while it lasts.
	Until time.Time `json:"until,omitzero"`
	// Recovering is set while the last looks found nothing wrong, too few
	// of them to call it ended.
	Recovering bool `json:"recovering,omitempty"`
	// Certain is set if nothing was waited for.
	Certain bool `json:"certain,omitempty"`
	// ID numbers the problems that ended, for handing them over once.
	ID uint64 `json:"id,omitempty"`
	// By are the servers whose watchers see it.
	By []string `json:"by,omitempty"`
}

func (p Problem) key() string { return key(p.Check, p.Server) }

// engine turns the results of the rounds into problems.
type engine map[string]*track

// note takes the results of one round and returns the problems that ended.
func (e engine) note(now time.Time, results []Result) (ended []Problem) {
	for _, r := range results {
		k := key(r.Check, r.Server)
		t := e[k]
		if t == nil {
			if r.Outcome != Fail {
				continue
			}
			t = &track{Check: r.Check, Server: r.Server}
			e[k] = t
		}
		t.Looked = now
		switch r.Outcome {
		case Fail:
			t.Detail = r.Detail
			t.OKs, t.OKFrom = 0, time.Time{}
			if t.Open {
				break
			}
			if t.Fails == 0 {
				t.First = now
			}
			if t.Fails++; r.Certain || t.Fails >= failsToOpen {
				t.Open, t.Since, t.Fails = true, t.First, 0
				t.Certain = r.Certain
				t.Again = !t.Closed.IsZero() && now.Sub(t.Closed) < flapWithin
			}
		case Unknown:
			// What it depends on broke meanwhile: it starts anew after that.
			t.Fails = 0
		case OK:
			if !t.Open {
				t.Fails = 0
				break
			}
			if t.OKs == 0 {
				t.OKFrom = now
			}
			t.OKs++
			if (t.OKs >= oksToClose || r.Rare) && (!t.Again || now.Sub(t.OKFrom) >= flapQuiet) {
				p := t.problem()
				p.Until, p.Recovering = t.OKFrom, false
				ended = append(ended, p)
				t.Open, t.Closed, t.OKs = false, now, 0
			}
		}
	}
	for k, t := range e {
		switch {
		case t.Open && now.Sub(t.Looked) > forgetAfter:
			p := t.problem()
			p.Until = t.Looked
			ended = append(ended, p)
			delete(e, k)
		case !t.Open && t.Fails == 0 && now.Sub(t.Closed) >= flapWithin:
			delete(e, k)
		}
	}
	return ended
}

// forget drops failures that are not problems yet: after a pause, or after
// the watcher itself stood still, three in a row start anew.
func (e engine) forget() {
	for _, t := range e {
		if !t.Open {
			t.Fails = 0
		}
	}
}

func (t *track) problem() Problem {
	return Problem{Check: t.Check, Server: t.Server, Detail: t.Detail, Since: t.Since, Recovering: t.OKs > 0, Certain: t.Certain}
}

// rising reports whether something failed, but not often enough yet.
func (e engine) rising() bool {
	for _, t := range e {
		if !t.Open && t.Fails > 0 {
			return true
		}
	}
	return false
}

// unsettled reports whether something is wrong or was a moment ago, so that
// it is looked at in every round until it is known to be well.
func (e engine) unsettled(check, server string) bool {
	t := e[key(check, server)]
	return t != nil && (t.Open || t.Fails > 0)
}

// open returns the problems that last, the worst first.
func (e engine) open() []Problem {
	var out []Problem
	for _, t := range e {
		if t.Open {
			out = append(out, t.problem())
		}
	}
	sortProblems(out)
	return out
}

// sortProblems puts the worst first, as checkOrder has them.
func sortProblems(ps []Problem) {
	slices.SortFunc(ps, func(a, b Problem) int {
		if d := severity(a.Check) - severity(b.Check); d != 0 {
			return d
		}
		return strings.Compare(a.key(), b.key())
	})
}

// merge leaves one result per check and server: a failure counts before a
// success, and a success before nothing known.
func merge(results []Result) []Result {
	rank := map[Outcome]int{Unknown: 0, OK: 1, Fail: 2}
	at := map[string]int{}
	var out []Result
	for _, r := range results {
		k := key(r.Check, r.Server)
		i, ok := at[k]
		switch {
		case !ok:
			at[k] = len(out)
			out = append(out, r)
		case rank[r.Outcome] > rank[out[i].Outcome]:
			out[i] = r
		case r.Outcome == Fail && out[i].Outcome == Fail && r.Detail != "" && !strings.Contains(out[i].Detail, r.Detail):
			out[i].Detail += "; " + r.Detail
			out[i].Certain = out[i].Certain || r.Certain
		}
	}
	return out
}
