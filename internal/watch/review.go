package watch

import (
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
)

// reviewDays is how many days in a row a post office of others must fail
// the same check before the owner gets a letter about it.
const reviewDays = 3

// reviewEvery is how often such a post office is looked at.
const reviewEvery = 24 * time.Hour

// reviewed is what the daily looks at one post office found.
type reviewed struct {
	Office  string                   `json:"office"` // its first domain
	Days    int                      `json:"days"`   // looks in a row with a failure
	Failing map[string]*failingCheck `json:"failing,omitempty"`
	Told    bool                     `json:"told,omitempty"`
}

type failingCheck struct {
	Days   int    `json:"days"` // looks in a row
	Detail string `json:"detail"`
}

// oneLine makes a short line of a text that may quote somebody else's
// server.
func oneLine(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return s
}

func sortedChecks(m map[string]*failingCheck) []string { return slices.Sorted(maps.Keys(m)) }

// lookOffice is one look at one post office of others.
type lookOffice struct {
	Office  string
	Failed  map[string]string // check id -> what was wrong
	Skipped []string          // checks that could not run
}

// takeReview takes one day's looks. It writes at most one letter about an
// office for as long as it keeps failing. It never does more than write:
// what follows is for a person to decide.
func (d *desk) takeReview(now time.Time, looks []lookOffice) {
	st := d.st
	st.ReviewedAt = now
	next := map[string]*reviewed{}
	for _, l := range looks {
		r := st.Reviewed[l.Office]
		if r == nil {
			r = &reviewed{Office: l.Office}
		}
		next[l.Office] = r
		if r.Failing == nil {
			r.Failing = map[string]*failingCheck{}
		}
		for id, detail := range l.Failed {
			f := r.Failing[id]
			if f == nil {
				f = &failingCheck{}
				r.Failing[id] = f
			}
			f.Days++
			f.Detail = oneLine(detail)
		}
		longest := 0
		for id, f := range r.Failing {
			if _, failed := l.Failed[id]; !failed && !slices.Contains(l.Skipped, id) {
				delete(r.Failing, id)
				continue
			}
			longest = max(longest, f.Days)
		}
		if r.Days++; len(l.Failed) == 0 {
			r.Days, r.Told, r.Failing = 0, false, nil
		}
		if longest >= reviewDays && !r.Told {
			r.Told = true
			d.post(d.w.review(now, *r))
		}
	}
	st.Reviewed = next
}
