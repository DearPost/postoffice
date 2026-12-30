package watch

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The ceilings of a server: how full each thing is that can run out, how
// fast it fills, and how often a limit refuses somebody. A limit that
// nobody watches would one day refuse the very people it protects.

// The things that can run out, as texts.go names them. The memory of a
// container is fullBox and its name.
const (
	fullDisk        = "disk"
	fullMemory      = "memory"
	fullStreams     = "streams"
	fullConnections = "connections"
	fullTracked     = "tracked"
	fullCache       = "cache"
	fullWriter      = "writer"
	fullBox         = "container:"
)

// highs keeps the highest use of each of them on each of the last days.
type highs map[string][]high

type high struct {
	Day int64   `json:"d"` // since 1970, UTC
	Max float64 `json:"m"` // percent
}

const (
	paceWeeks = 8 // what the pace is told from
	keptDays  = paceWeeks * 7
	// minWeeks is how many weeks it takes to tell a pace from a chance.
	minWeeks = 4
	// farWeeks is how far ahead a forecast says anything.
	farWeeks = 104
)

func dayOf(t time.Time) int64 { return t.Unix() / (24 * 60 * 60) }

func (h highs) note(now time.Time, what string, percent float64) {
	day, percent := dayOf(now), math.Round(percent*10)/10
	// Days ahead were noted by a clock that was wrong.
	days := slices.DeleteFunc(h[what], func(x high) bool { return x.Day > day || x.Day <= day-keptDays })
	if n := len(days); n > 0 && days[n-1].Day == day {
		days[n-1].Max = max(days[n-1].Max, percent)
	} else {
		days = append(days, high{day, percent})
	}
	h[what] = days
}

// between returns the highest use after the day from and up to the day to.
func (h highs) between(what string, from, to int64) (top float64, ok bool) {
	for _, x := range h[what] {
		if x.Day > from && x.Day <= to {
			top, ok = max(top, x.Max), true
		}
	}
	return top, ok
}

// weekAgo returns the highest use of about a week ago.
func (h highs) weekAgo(now time.Time, what string) (float64, bool) {
	day := dayOf(now)
	return h.between(what, day-9, day-6)
}

// weeksLeft tells in how many weeks something is full if it goes on as in
// the last weeks: by the median of the growth between any two of them,
// which one odd week does not change. 0 means that nobody can tell: too
// few weeks, no steady growth, or years.
func (h highs) weeksLeft(now time.Time, what string) int {
	day := dayOf(now)
	if len(h[what]) == 0 {
		return 0
	}
	first := h[what][0].Day
	var week, top []float64
	for i := int64(paceWeeks - 1); i >= 0; i-- {
		from := day - 7*(i+1)
		if m, ok := h.between(what, from, from+7); ok && first <= from+1 {
			week, top = append(week, -float64(i)), append(top, m)
		}
	}
	if len(top) < minWeeks {
		return 0
	}
	var paces []float64
	up := 0
	for i := range top {
		for j := range i {
			p := (top[i] - top[j]) / (week[i] - week[j])
			if paces = append(paces, p); p > 0 {
				up++
			}
		}
	}
	slices.Sort(paces)
	pace := paces[len(paces)/2]
	if pace <= 0 || up*4 < len(paces)*3 {
		return 0
	}
	left := (100 - top[len(top)-1]) / pace
	if left > farWeeks {
		return 0
	}
	return max(1, int(left))
}

// Full is how full something was in the last seven days.
type Full struct {
	What  string  `json:"what"`
	High  float64 `json:"high"`            // percent
	Weeks int     `json:"weeks,omitempty"` // until it is full at its present pace; 0: nobody can tell
}

// list returns everything that was looked at in the last seven days, the
// fullest first.
func (h highs) list(now time.Time) []Full {
	day := dayOf(now)
	var out []Full
	for what := range h {
		if top, ok := h.between(what, day-7, day); ok {
			out = append(out, Full{what, top, h.weeksLeft(now, what)})
		}
	}
	slices.SortFunc(out, func(a, b Full) int {
		switch {
		case a.High != b.High:
			if a.High > b.High {
				return -1
			}
			return 1
		}
		return strings.Compare(a.What, b.What)
	})
	return out
}

// fills notes how full something is and adds to what was seen of it how
// full it was a week ago.
func (w *Watcher) fills(now time.Time, what string, percent float64, seen string) string {
	if w.st.Highs == nil {
		w.st.Highs = highs{}
	}
	w.st.Highs.note(now, what, percent)
	if before, ok := w.st.Highs.weekAgo(now, what); ok && seen != "" {
		seen += seenWeekAgo(before)
	}
	return seen
}

// ----- refusals -----

// refusedWithin is the time in which Limits.Refusals of one limit are too
// many.
const refusedWithin = 10 * time.Minute

// refusals counts what limits refused within refusedWithin.
type refusals struct {
	at     time.Time
	last   map[string]float64
	recent []refusedRound
}

type refusedRound struct {
	at time.Time
	n  map[string]int
}

// note takes the counters of a round, which begin anew when the program
// that counts does. It returns what each limit refused since the last
// round and within refusedWithin.
func (r *refusals) note(now time.Time, cur map[string]float64) (fresh, within map[string]int) {
	fresh, within = map[string]int{}, map[string]int{}
	for name, n := range cur {
		if d := int(n - r.last[name]); d > 0 {
			fresh[name] = d
		} else if d < 0 {
			fresh[name] = int(n)
		}
	}
	switch {
	case r.at.IsZero():
		fresh = map[string]int{} // whatever was before the watcher came
	case now.Sub(r.at) > maxGap:
		r.recent = nil // nobody looked: after a restart that was meant, too
	default:
		r.recent = append(r.recent, refusedRound{now, fresh})
	}
	r.at, r.last = now, cur
	r.recent = slices.DeleteFunc(r.recent, func(x refusedRound) bool { return now.Sub(x.at) >= refusedWithin })
	for _, x := range r.recent {
		for name, n := range x.n {
			within[name] += n
		}
	}
	return fresh, within
}

// quiet are the limits whose refusals are everyday work, not a sign that
// something fills up: the weekly letter counts them, and no other does.
var quiet = []string{
	"office-oldmail-harvest", // spammers who guess addresses
	"office-broken-answers",  // another post office's fault, and no limit
	"office-push-tokens",     // tokens of apps that were removed
}

// refused makes one result of the limits that refuse again and again. from
// is how many networks met those of one counter, 0 if it cannot say.
func (w *Watcher) refused(now time.Time, r *refusals, cur map[string]float64, from func(name string) int) Result {
	res := Result{Check: checkRefusals, Server: w.cfg.Server}
	fresh, within := r.note(now, cur)
	for name, n := range fresh {
		if w.refusedNow == nil {
			w.refusedNow = map[string]int{}
		}
		w.refusedNow[name] += n
	}
	names := []string{}
	for name, n := range within {
		if n >= w.cfg.Limits.Refusals && !slices.Contains(quiet, name) {
			names = append(names, name)
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		if d := within[b] - within[a]; d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	var seen []string
	for _, name := range names[:min(3, len(names))] {
		seen = append(seen, seenRefused(name, within[name], from(name)))
	}
	if len(seen) > 0 {
		res.Outcome, res.Detail = Fail, strings.Join(seen, "; ")
	}
	return res
}

// oneCeiling makes one problem of what has one cause: more open apps take
// more connections and more memory, and what is full makes its limit
// refuse. It takes one result for each check.
func oneCeiling(results []Result) {
	at := map[string]*Result{}
	for i := range results {
		if r := &results[i]; r.Outcome == Fail {
			at[r.Check] = r
		}
	}
	for _, x := range []struct{ of, to string }{
		{checkConnections, checkStreams}, {checkBoxMemory, checkStreams}, {checkBoxMemory, checkConnections},
		{checkRefusals, checkStreams}, {checkRefusals, checkConnections}, {checkRefusals, checkCache}, {checkRefusals, checkBoxMemory},
	} {
		of, to := at[x.of], at[x.to]
		if of == nil || to == nil {
			continue
		}
		to.Detail += "; " + of.Detail
		to.Certain = to.Certain || of.Certain
		of.Outcome, of.Detail, of.Certain = Unknown, "", false
		delete(at, x.of)
	}
}

// ----- what the kernel and nginx say -----

// killed notices that the kernel ended programs for lack of memory, in a
// container or beside them.
type killed struct {
	known bool
	count uint64
	at    time.Time
	times int
}

func (k *killed) note(now time.Time, count uint64) int {
	switch {
	case !k.known || count < k.count:
	case count > k.count:
		k.times += int(count - k.count)
		k.at = now
	case k.times > 0 && now.Sub(k.at) > calm:
		k.times = 0
	}
	k.known, k.count = true, count
	return k.times
}

// kernelNumber reads a file of /proc that has one number, or the line of
// one that begins with name.
func kernelNumber(path, name string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) == 0 || name != "" && f[0] != name {
			continue
		}
		n, err := strconv.ParseUint(f[len(f)-1], 10, 64)
		return n, err == nil
	}
	return 0, false
}

// webStatus is what nginx's stub_status says.
type webStatus struct {
	active            int // connections of clients
	accepted, handled float64
}

func (w *Watcher) webStatus(ctx context.Context) (webStatus, error) {
	var s webStatus
	ctx, cancel := context.WithTimeout(ctx, requestTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.cfg.Inside.Web, nil)
	if err != nil {
		return s, err
	}
	resp, err := w.near.Do(req)
	if err != nil {
		return s, err
	}
	defer resp.Body.Close()
	b := bufio.NewReader(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		return s, fmt.Errorf("status %d", resp.StatusCode)
	}
	if _, err := fmt.Fscanf(b, "Active connections: %d \nserver accepts handled requests\n %f %f", &s.active, &s.accepted, &s.handled); err != nil {
		return s, fmt.Errorf("stub_status: %w", err)
	}
	return s, nil
}

// lookAtConnections compares the connections nginx and the kernel hold with
// what they can hold.
func (w *Watcher) lookAtConnections(ctx context.Context, now time.Time) []Result {
	lim, self := w.cfg.Limits, w.cfg.Server
	var out []Result
	take := func(percent float64, detail string) {
		r := Result{Check: checkConnections, Server: self}
		if percent >= float64(lim.CeilingPercent) {
			r.Outcome, r.Detail, r.Certain = Fail, detail, percent >= certainPercent
		}
		out = append(out, r)
	}
	if n, ok := kernelNumber(w.proc+"/sys/net/netfilter/nf_conntrack_count", ""); ok {
		if most, ok := kernelNumber(w.proc+"/sys/net/netfilter/nf_conntrack_max", ""); ok && most > 0 {
			p := float64(n) * 100 / float64(most)
			take(p, w.fills(now, fullTracked, p, seenTracked(int(n), int(most))))
		}
	}
	if w.cfg.Inside.Web == "" || lim.Connections == 0 {
		return out
	}
	s, err := w.webStatus(ctx)
	if err != nil {
		// Whether nginx works is seen from outside.
		w.log.Warn("nginx does not say how many connections it has", "err", err)
		return append(out, Result{Check: checkConnections, Server: self, Outcome: Unknown})
	}
	// The stream of an open app takes a second one, to the office.
	n := s.active + w.streams
	p := float64(n) * 100 / float64(lim.Connections)
	take(p, w.fills(now, fullConnections, p, seenConnections(n, lim.Connections)))
	// nginx closes at once what it has no place for.
	return append(out, w.refused(now, &w.webRefused, map[string]float64{"web-full": s.accepted - s.handled}, func(string) int { return 0 }))
}
