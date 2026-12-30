package watch

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Span is a stretch of time.
type Span struct {
	From  time.Time `json:"from"`
	Until time.Time `json:"until"`
}

// ServerFacts are the figures of a server that the weekly letter names.
type ServerFacts struct {
	DiskFree int       `json:"disk_free"` // percent, of the fullest file system
	Backup   time.Time `json:"backup,omitzero"`
	Full     []Full    `json:"full,omitempty"` // how near everything is to its end
}

// Tally counts in how many rounds a server answered.
type Tally struct {
	Rounds   int `json:"rounds"`
	Answered int `json:"answered"`
}

// Week is what a watcher counts for the weekly letter. It is dropped once
// the letter is written.
type Week struct {
	ID     int64             `json:"id"` // names the week for both watchers
	From   time.Time         `json:"from"`
	First  bool              `json:"first,omitempty"` // the watcher was new
	Tally  map[string]*Tally `json:"tally"`
	Silent []Span            `json:"silent,omitempty"` // when no checks ran
	Paused time.Duration     `json:"paused,omitempty"`
	// Refused is what the limits of this server refused, by the limit.
	Refused map[string]int `json:"refused,omitempty"`
}

// Report is what one watcher hands to the other.
type Report struct {
	Server   string       `json:"server"`
	Now      time.Time    `json:"now"`
	Round    time.Time    `json:"round"` // its last round
	Problems []Problem    `json:"problems"`
	Ended    []Problem    `json:"ended"`
	Rising   bool         `json:"rising,omitempty"` // more may be coming
	Week     Week         `json:"week"`
	Facts    *ServerFacts `json:"facts,omitempty"`
}

// State is everything a watcher keeps between rounds and restarts.
type State struct {
	Tracks    engine       `json:"tracks"`
	LastRound time.Time    `json:"last_round,omitzero"`
	Week      Week         `json:"week"`
	Facts     *ServerFacts `json:"facts,omitempty"`
	Highs     highs        `json:"highs,omitempty"`

	// Of the watcher that hands over.
	Ended []Problem `json:"ended,omitempty"`
	Asked time.Time `json:"asked,omitzero"` // when the other one last fetched

	// Of the watcher that writes.
	Held       map[string]Problem   `json:"held,omitempty"` // wrong now, by either watcher
	Seen       map[string]int       `json:"seen,omitempty"` // fetches in which only the other one saw it
	Told       map[string]bool      `json:"told,omitempty"` // named in a letter
	Over       []Problem            `json:"over,omitempty"` // told, and ended since the first letter
	Late       []Problem            `json:"late,omitempty"` // ended, and never told
	NextNote   time.Time            `json:"next_note,omitzero"`
	Notes      int                  `json:"notes,omitempty"`  // reminders sent
	Waited     int                  `json:"waited,omitempty"` // rounds, for more to join a letter
	Incidents  []Problem            `json:"incidents,omitempty"`
	LastWeekly time.Time            `json:"last_weekly,omitzero"`
	Peer       *Report              `json:"peer,omitempty"`
	PeerAt     time.Time            `json:"peer_at,omitzero"`
	PeerEnded  uint64               `json:"peer_ended,omitempty"`
	CertDays   map[string]int       `json:"cert_days,omitempty"`
	Outbox     []Letter             `json:"outbox,omitempty"`
	Reviewed   map[string]*reviewed `json:"reviewed,omitempty"`
	ReviewedAt time.Time            `json:"reviewed_at,omitzero"`
	Written    []time.Time          `json:"written,omitempty"` // the letters of the last hour
	Named      map[string]time.Time `json:"named,omitempty"`   // the problems they named
	PutOff     bool                 `json:"put_off,omitempty"` // one in Late ended before its letter
}

// round is what one round found.
type round struct {
	Results []Result
	Paused  bool
	Refused map[string]int // by the limits of this server, since the last round
	// Fetched is the other watcher's report, nil if it did not answer.
	Fetched *Report
}

const (
	// maxGap is how long a watcher may take between two rounds before it
	// counts as silent: whatever happened meanwhile, nobody looked.
	maxGap = 5 * time.Minute
	// seenToHold is in how many fetches a problem of the writer's own
	// server must show before the writer takes it for one that lasts:
	// after an outage the other watcher still sees the end of it.
	seenToHold = 3
	maxKept    = 200
	// maxWait is how many rounds a letter waits while more seems to be
	// going wrong, so that one cause gives one letter.
	maxWait = 2
	// lettersPerHour is how many letters about problems the owner gets in
	// an hour, enough for two from their start to their end, and
	// newsPerHour how many more when there is a problem that none of them
	// named. What comes after that goes into the next one.
	lettersPerHour = 4
	newsPerHour    = 2
	// warmUp is how many rounds a watcher does after a start before it
	// writes the weekly letter, so that the letter knows what is wrong.
	warmUp = 3
)

// reminders are the waits before each reminder; the last one repeats.
var reminders = []time.Duration{time.Hour, 5 * time.Hour, 18 * time.Hour, 24 * time.Hour}

// desk takes what the rounds found and decides what to write. It does no
// input or output, so a test moves its clock.
type desk struct {
	self   string
	peer   string // whose report it fetches
	every  time.Duration
	weekly *Weekly // nil: this watcher writes no letters
	w      *writer
	names  []string // the servers, for the weekly letter
	st     *State
	rounds int // since the start
	missed int // fetches in a row without an answer
}

func newDesk(c *Config, st *State) *desk {
	loc, err := time.LoadLocation(c.TimeZone)
	if err != nil {
		loc = time.UTC
	}
	d := &desk{self: c.Server, every: time.Duration(c.Every), w: &writer{loc: loc}, st: st}
	if c.Peer != nil {
		d.peer = c.Peer.Name
	}
	if c.Mail != nil {
		d.weekly = &c.Mail.Weekly
	}
	for _, s := range c.Servers {
		d.names = append(d.names, s.Name)
	}
	if st.Tracks == nil {
		st.Tracks = engine{}
	}
	if st.Told == nil {
		st.Told = map[string]bool{}
	}
	if st.Held == nil {
		st.Held = map[string]Problem{}
	}
	if st.Seen == nil {
		st.Seen = map[string]int{}
	}
	return d
}

// step takes one round.
func (d *desk) step(now time.Time, in round) {
	st := d.st
	d.rounds++
	if st.Week.From.IsZero() {
		st.Week = Week{ID: now.Unix(), From: now, First: true}
	}
	gap := now.Sub(st.LastRound)
	switch {
	case st.LastRound.IsZero():
	case gap > maxGap:
		st.Week.Silent = append(st.Week.Silent, Span{st.LastRound, now})
		if n := len(st.Week.Silent); n > maxKept {
			st.Week.Silent = st.Week.Silent[n-maxKept:]
		}
		st.Tracks.forget()
	}
	st.LastRound = now
	if d.weekly != nil && (st.LastWeekly.IsZero() || st.LastWeekly.After(now.Add(8*24*time.Hour))) {
		// A new watcher, or a clock that was far ahead: the next letter
		// goes on the next day for it.
		st.LastWeekly = d.weekly.slot(now, d.w.loc)
	}
	if in.Paused {
		if gap > 0 && gap <= maxGap {
			st.Week.Paused += gap
		}
		st.Tracks.forget()
		return
	}
	for name, n := range in.Refused {
		if st.Week.Refused == nil {
			st.Week.Refused = map[string]int{}
		}
		st.Week.Refused[name] += n
	}
	results := merge(in.Results)
	d.tally(results)
	ended := st.Tracks.note(now, results)
	if d.weekly == nil {
		d.keepEnded(now, ended)
		return
	}
	if in.Fetched != nil {
		d.missed = 0
	} else {
		d.missed++
	}
	d.hold(now, in.Fetched, ended)
	d.write(now)
	settled := d.rounds >= warmUp && (d.peer == "" || d.missed == 0 || d.missed >= warmUp)
	if settled && (len(st.Seen) == 0 || d.rounds > 5*warmUp) {
		if slot := d.weekly.slot(now, d.w.loc); slot.After(st.LastWeekly) {
			d.writeWeek(now)
			st.LastWeekly = slot
		}
	}
}

// tally counts whether each server answered: its web server and its post
// office.
func (d *desk) tally(results []Result) {
	seen := map[string]Outcome{}
	for _, r := range results {
		if r.Check != checkServer && r.Check != checkOffice {
			continue
		}
		o, ok := seen[r.Server]
		if !ok || r.Outcome == Fail || o == OK && r.Outcome == Unknown {
			seen[r.Server] = r.Outcome
		}
	}
	for s, o := range seen {
		if o == Unknown {
			continue
		}
		if d.st.Week.Tally == nil {
			d.st.Week.Tally = map[string]*Tally{}
		}
		t := d.st.Week.Tally[s]
		if t == nil {
			t = &Tally{}
			d.st.Week.Tally[s] = t
		}
		t.Rounds++
		if o == OK {
			t.Answered++
		}
	}
}

// keepEnded keeps what ended until the watcher that writes has fetched it.
func (d *desk) keepEnded(now time.Time, ended []Problem) {
	st := d.st
	for _, p := range ended {
		p.ID = uint64(now.UnixMilli())
		if n := len(st.Ended); n > 0 {
			p.ID = max(p.ID, st.Ended[n-1].ID+1)
		}
		st.Ended = append(st.Ended, p)
	}
	if n := len(st.Ended); n > maxKept {
		st.Ended = st.Ended[n-maxKept:]
	}
}

// report is the answer to a fetch of the other watcher, which has
// everything up to the problem after and counts the week id.
func (d *desk) report(now time.Time, after uint64, id int64) Report {
	st := d.st
	st.Asked = now
	st.Ended = slices.DeleteFunc(st.Ended, func(p Problem) bool { return p.ID <= after })
	if id > st.Week.ID {
		st.Week = Week{ID: id, From: now}
	}
	return Report{Server: d.self, Now: now, Round: st.LastRound, Problems: st.Tracks.open(), Ended: slices.Clone(st.Ended), Rising: st.Tracks.rising(), Week: cloneWeek(st.Week), Facts: st.Facts}
}

func cloneWeek(w Week) Week {
	w.Silent, w.Refused = slices.Clone(w.Silent), maps.Clone(w.Refused)
	w.Tally = maps.Clone(w.Tally)
	for k, t := range w.Tally {
		c := *t
		w.Tally[k] = &c
	}
	return w
}

// hold brings Held up to date with what both watchers see.
func (d *desk) hold(now time.Time, fetched *Report, ended []Problem) {
	st := d.st
	if fetched != nil {
		st.Peer, st.PeerAt = fetched, now
	}
	cur := map[string]Problem{}
	for _, p := range st.Tracks.open() {
		p.By = []string{d.self}
		cur[p.key()] = p
	}
	seen := map[string]int{}
	if st.Peer != nil {
		for _, p := range st.Peer.Problems {
			k := p.key()
			p.By, p.ID = []string{st.Peer.Server}, 0
			if c, ok := cur[k]; ok {
				if p.Since.Before(c.Since) {
					c.Since = p.Since
				}
				c.By = append(c.By, st.Peer.Server)
				cur[k] = c
				continue
			}
			if _, held := st.Held[k]; !held {
				// What the other watcher says about this very server may
				// be the end of an outage; what is passing is told once it
				// has passed.
				n := st.Seen[k]
				if fetched != nil {
					n++
				}
				if p.Recovering {
					n = 0
				}
				seen[k] = n
				if p.Recovering || p.Server == d.self && n < seenToHold {
					continue
				}
			}
			cur[k] = p
		}
	}
	st.Seen = seen

	var peerEnded []Problem
	if fetched != nil {
		for _, p := range fetched.Ended {
			if p.ID <= st.PeerEnded {
				continue
			}
			st.PeerEnded = p.ID
			p.ID, p.Recovering, p.By = 0, false, []string{fetched.Server}
			peerEnded = append(peerEnded, p)
		}
	}
	// What was held and is no more.
	for k, p := range st.Held {
		if _, still := cur[k]; still {
			continue
		}
		p.Recovering, p.Until = false, now
		for _, e := range slices.Concat(ended, peerEnded) {
			if e.key() == k {
				p.Until = e.Until
			}
		}
		d.incident(p)
		if st.Told[k] {
			st.Over = append(st.Over, p)
		} else {
			st.Late, st.PutOff = append(st.Late, p), true
		}
	}
	for _, p := range peerEnded {
		if _, held := st.Held[p.key()]; held {
			continue
		}
		if _, still := cur[p.key()]; still {
			continue
		}
		if d.incident(p) {
			st.Late = append(st.Late, p)
		}
	}
	st.Over, st.Late = lastOf(st.Over), lastOf(st.Late)
	st.Held = cur
}

func lastOf(ps []Problem) []Problem {
	if n := len(ps); n > maxKept {
		return ps[n-maxKept:]
	}
	return ps
}

// incident adds a problem that ended to those of the week. It reports
// whether it is a new one: the two watchers may both have seen it, and a
// server without a network is a server that does not answer.
func (d *desk) incident(p Problem) bool {
	line := func(c string) bool { return c == checkServer || c == checkNetwork }
	for i, q := range d.st.Incidents {
		same := q.Server == p.Server && (q.Check == p.Check || line(q.Check) && line(p.Check))
		if same && !p.Since.After(q.Until) && !q.Since.After(p.Until) {
			if p.Since.Before(q.Since) {
				d.st.Incidents[i].Since = p.Since
			}
			if p.Until.After(q.Until) {
				d.st.Incidents[i].Until = p.Until
			}
			return false
		}
	}
	d.st.Incidents = lastOf(append(d.st.Incidents, p))
	return true
}

// write puts a letter into the outbox when there is something to say.
func (d *desk) write(now time.Time) {
	st := d.st
	held := slices.Collect(maps.Values(st.Held))
	sortProblems(held)
	fresh, certain := false, false
	for k, p := range st.Held {
		if !st.Told[k] {
			fresh, certain = true, certain || p.Certain
		}
	}
	if fresh && !certain && st.Waited < maxWait && (st.Tracks.rising() || st.Peer != nil && st.Peer.Rising) {
		st.Waited++
		return
	}
	st.Waited = 0
	if !d.mayWrite(now) {
		return
	}
	late := st.Late
	switch {
	case fresh:
		st.Notes = 0
		st.NextNote = now.Add(reminders[0])
		d.post(d.w.alarm(now, held, st.Late, false, reminders[0]))
		for k := range st.Held {
			st.Told[k] = true
		}
	case len(held) > 0:
		if now.Before(st.NextNote) {
			return
		}
		st.Notes++
		next := reminders[min(st.Notes, len(reminders)-1)]
		st.NextNote = now.Add(next)
		d.post(d.w.alarm(now, held, st.Late, true, next))
	case len(st.Told) > 0:
		over := append(st.Over, st.Late...)
		slices.SortStableFunc(over, func(a, b Problem) int { return a.Since.Compare(b.Since) })
		d.post(d.w.well(now, over))
		st.Told, st.Over = map[string]bool{}, nil
	case len(st.Late) > 0:
		by := d.peer
		if b := st.Late[0].By; len(b) > 0 {
			by = b[0]
		}
		d.post(d.w.late(now, st.Late, by, st.PutOff))
	default:
		return
	}
	st.Late, st.PutOff = nil, false
	st.Written = append(st.Written, now)
	if st.Named == nil {
		st.Named = map[string]time.Time{}
	}
	for _, p := range slices.Concat(held, late) {
		st.Named[p.key()] = now
	}
}

// mayWrite reports whether one more letter fits into this hour
// (lettersPerHour).
func (d *desk) mayWrite(now time.Time) bool {
	st := d.st
	// A time ahead of the clock is of a clock that was wrong.
	old := func(t time.Time) bool { return t.After(now) || now.Sub(t) >= time.Hour }
	st.Written = slices.DeleteFunc(st.Written, old)
	maps.DeleteFunc(st.Named, func(_ string, t time.Time) bool { return old(t) })
	switch n := len(st.Written); {
	case n < lettersPerHour:
		return true
	case n >= lettersPerHour+newsPerHour:
		return false
	}
	for k := range st.Held {
		if _, named := st.Named[k]; !named && !st.Told[k] {
			return true
		}
	}
	return false
}

// post puts a letter into the outbox. One about what is wrong now takes
// the place of an older one that has not gone yet.
func (d *desk) post(l Letter) {
	st := d.st
	if l.Kind == kindAlarm {
		st.Outbox = slices.DeleteFunc(st.Outbox, func(o Letter) bool { return o.Kind == kindAlarm && !o.Trying })
	}
	st.Outbox = append(st.Outbox, l)
	if n := len(st.Outbox); n > 20 {
		st.Outbox = st.Outbox[n-20:]
	}
}

// writeWeek writes the weekly letter and starts a new week.
func (d *desk) writeWeek(now time.Time) {
	st := d.st
	day, _, _, _ := d.weekly.parse()
	l := weekLetter{Now: now, From: st.Week.From, First: st.Week.First, Incidents: st.Incidents, Paused: st.Week.Paused, Day: day}
	l.Open = slices.Collect(maps.Values(st.Held))
	sortProblems(l.Open)
	for _, s := range st.Week.Silent {
		l.Silent = append(l.Silent, silence{d.self, s})
	}
	fresh := st.Peer != nil && now.Sub(st.PeerAt) <= maxGap
	if d.peer != "" {
		switch {
		case st.Peer == nil || st.Peer.Week.ID != st.Week.ID:
			// It never answered in this week.
			l.Silent = append(l.Silent, silence{d.peer, Span{st.Week.From, now}})
		default:
			if st.Peer.Week.From.Sub(st.Week.From) > 2*maxGap {
				l.Silent = append(l.Silent, silence{d.peer, Span{st.Week.From, st.Peer.Week.From}})
			}
			for _, s := range st.Peer.Week.Silent {
				l.Silent = append(l.Silent, silence{d.peer, s})
			}
			if !fresh {
				l.Silent = append(l.Silent, silence{d.peer, Span{st.PeerAt, now}})
			}
			l.Paused = max(l.Paused, st.Peer.Week.Paused)
		}
	}
	for _, name := range d.names {
		s := weekServer{Name: name, CertDays: -1}
		if n, ok := st.CertDays[name]; ok {
			s.CertDays = n
		}
		for _, p := range l.Open {
			s.Down = s.Down || p.Server == name && (p.Check == checkServer || p.Check == checkOffice)
		}
		// The watcher on another server says best whether one answers.
		t := st.Week.Tally[name]
		if name == d.self {
			s.Facts, s.Refused = st.Facts, st.Week.Refused
			if d.peer != "" {
				t = nil
				if st.Peer != nil && st.Peer.Week.ID == st.Week.ID {
					t = st.Peer.Week.Tally[name]
				}
			}
		} else if name == d.peer && fresh {
			s.Facts, s.Refused = st.Peer.Facts, st.Peer.Week.Refused
		}
		if t != nil {
			s.Rounds, s.Answered = t.Rounds, t.Answered
		}
		l.Servers = append(l.Servers, s)
	}
	for _, name := range slices.Sorted(maps.Keys(st.Reviewed)) {
		l.Offices = append(l.Offices, d.w.reviewLine(*st.Reviewed[name]))
	}
	d.post(d.w.week(l))
	st.Week = Week{ID: max(now.Unix(), st.Week.ID+1), From: now}
	st.Incidents = nil
}

// readState reads the state of a watcher; without a file there is none yet.
func readState(path string) (*State, error) {
	st := &State{}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	return st, json.Unmarshal(data, st)
}

// loadState is readState for the watcher itself. A file that cannot be
// read is put aside: the watch goes on without it.
func loadState(path string) (*State, error) {
	st, err := readState(path)
	if err != nil {
		os.Rename(path, path+".broken")
		return &State{}, err
	}
	return st, nil
}

// saveFile replaces a file whole, so that a crash leaves the old one.
func saveFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (st *State) save(path string) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return saveFile(path, data, 0o600)
}
