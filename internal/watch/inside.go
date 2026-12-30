package watch

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/outgoing"
)

// lookInside looks at the watcher's own server.
func (w *Watcher) lookInside(ctx context.Context) []Result {
	in, self := w.cfg.Inside, w.cfg.Server
	now := w.now()
	var out []Result
	take := func(check, detail string) *Result {
		r := Result{Check: check, Server: self}
		if detail != "" {
			r.Outcome, r.Detail = Fail, detail
		}
		out = append(out, r)
		return &out[len(out)-1]
	}

	lim := w.cfg.Limits
	free, seen := 100, map[uint64]bool{}
	for _, path := range in.Disks {
		u, err := w.usage(path)
		if err != nil {
			w.log.Warn("a disk cannot be read", "path", path, "err", err)
			continue
		}
		if u.Device != 0 && seen[u.Device] {
			continue // the same disk by another path
		}
		seen[u.Device] = true
		free = min(free, 100-u.Blocks)
		for _, x := range []struct {
			used   int
			inodes bool
		}{{u.Blocks, false}, {u.Inodes, true}} {
			detail := w.fills(now, fullDisk, float64(x.used), seenDisk(path, x.used, x.inodes))
			if x.used < lim.DiskPercent {
				detail = ""
			}
			take(checkDisk, detail).Certain = x.used >= lim.DiskFullPercent
		}
	}
	if len(in.Disks) > 0 {
		w.facts.DiskFree = free
	}
	if total, avail, ok := memory(); ok && total > 0 {
		p := int(avail * 100 / total)
		detail := w.fills(now, fullMemory, float64(100-p), seenMemory(p, avail>>20))
		if p >= lim.MemoryPercent {
			detail = ""
		}
		take(checkMemory, detail)
	}
	if n, ok := kernelNumber(w.proc+"/vmstat", "oom_kill"); ok {
		detail := ""
		if times := w.kills.note(now, n); times > 0 {
			detail = seenKilled(times)
		}
		take(checkMemory, detail).Certain = true
	}
	if in.Facts != "" {
		out = append(out, w.lookAtFacts(now)...)
	}
	if in.Metrics != "" {
		out = append(out, w.lookAtMetrics(ctx, now)...)
	}
	out = merge(append(out, w.lookAtConnections(ctx, now)...))
	oneCeiling(out)
	return out
}

// usage is how full a file system is, in percent.
type usage struct {
	Blocks, Inodes int
	Device         uint64
}

func share(used, all uint64) int {
	if all == 0 {
		return 0
	}
	return int((used*100 + all - 1) / all)
}

// memory returns the memory of the server and what is available, in bytes.
func memory() (total, avail uint64, ok bool) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		var name string
		var kb uint64
		if n, _ := fmt.Sscan(s.Text(), &name, &kb); n < 2 {
			continue
		}
		switch name {
		case "MemTotal:":
			total = kb << 10
		case "MemAvailable:":
			avail, ok = kb<<10, true
		}
	}
	return total, avail, ok
}

// ----- what the helper found (facts.go) -----

// containersSeen remembers the restarts Docker did by itself.
type containersSeen map[string]containerSeen

type containerSeen struct {
	id    string
	count int
	at    time.Time // of the last restart by itself
	times int       // since the last calm
}

const (
	// factsAge is how old the helper's figures may be.
	factsAge = maxGap
	// calm is how long a container must run for its restart to be over.
	calm = 10 * time.Minute
)

func (w *Watcher) lookAtFacts(now time.Time) []Result {
	in, self, lim := w.cfg.Inside, w.cfg.Server, w.cfg.Limits
	var out []Result
	take := func(check, detail string, o Outcome) *Result {
		if o == OK && detail != "" {
			o = Fail
		}
		out = append(out, Result{Check: check, Server: self, Outcome: o, Detail: detail})
		return &out[len(out)-1]
	}
	f, err := readFacts(in.Facts)
	if err != nil || now.Sub(f.Time) > factsAge {
		take(checkFacts, seenNoFacts, Fail)
		for _, c := range []string{checkContainer, checkRestarts, checkBoxMemory, checkRefusals, checkFirewall, checkQueue, checkBackup, checkSignals} {
			take(c, "", Unknown)
		}
		return out
	}
	take(checkFacts, "", OK)

	if f.DockerError == "" {
		if w.boxes == nil {
			w.boxes = containersSeen{}
		}
		for _, name := range in.Containers {
			i := slices.IndexFunc(f.Containers, func(c ContainerFact) bool { return c.Name == name })
			if i < 0 {
				take(checkContainer, name+": "+seenNoContainer, Fail)
				continue
			}
			c := f.Containers[i]
			detail := ""
			if !c.Running {
				detail = seenNotRunning(name, c.Status)
			}
			take(checkContainer, detail, OK)
			b, known := w.boxes[name]
			switch {
			case !known || b.id != c.ID:
				// A new container, or a new watcher: what was before says
				// nothing.
				b = containerSeen{id: c.ID}
			case c.Restarts > b.count:
				b.times += c.Restarts - b.count
				b.at = now
			case b.times > 0 && now.Sub(b.at) > calm:
				b.times = 0
			}
			b.count = c.Restarts
			w.boxes[name] = b
			detail = ""
			if b.times > 0 {
				detail = seenRestart(name, b.times, c.OutOfMemory)
			}
			take(checkRestarts, detail, OK).Certain = true
			if c.MemoryMax > 0 && c.Memory > 0 {
				p := float64(c.Memory) * 100 / float64(c.MemoryMax)
				detail = w.fills(now, fullBox+name, p, seenBoxMemory(name, c.Memory>>20, c.MemoryMax>>20))
				if p < float64(lim.CeilingPercent) {
					detail = ""
				}
				take(checkBoxMemory, detail, OK).Certain = p >= certainPercent
			}
		}
	} else if len(in.Containers) > 0 {
		take(checkContainer, "docker: "+f.DockerError, Fail)
		take(checkRestarts, "", Unknown)
	}

	if f.NoFirewall {
		take(checkFirewall, seenNoFirewall, Fail)
		take(checkRefusals, "", Unknown)
	} else if f.Refused != nil {
		take(checkFirewall, "", OK)
		cur := map[string]float64{}
		for name, n := range f.Refused {
			cur[name] = float64(n)
		}
		out = append(out, w.refused(now, &w.frontRefused, cur, func(name string) int {
			by, _, _ := strings.Cut(name, "-")
			return f.RefusedFrom[by]
		}))
	}

	if in.Queue {
		detail := ""
		switch q := f.Queue; {
		case q == nil:
			detail = seenNoQueue
		case q.Messages >= lim.Queue:
			detail = seenQueue(q.Messages)
		case !q.OldestOurs.IsZero() && now.Sub(q.OldestOurs) > time.Duration(lim.QueueAge):
			detail = seenQueueAge(now.Sub(q.OldestOurs))
		}
		take(checkQueue, detail, OK)
	}
	if in.Backup {
		w.facts.Backup = f.Backup
		switch age := now.Sub(f.Backup); {
		case f.Backup.IsZero():
			take(checkBackup, seenNoBackup, Fail)
		case age > time.Duration(lim.BackupAge):
			take(checkBackup, seenBackup(age), Fail)
		default:
			take(checkBackup, "", OK)
		}
	}
	if p := f.Push; p != nil && now.Sub(p.At) < 25*time.Minute {
		detail := ""
		if p.Failed >= 5 && p.Failed > p.Sent {
			detail = seenSignals(p.Failed, p.Sent)
		}
		take(checkSignals, detail, OK)
	}
	return out
}

func readFacts(path string) (FactsReport, error) {
	var f FactsReport
	data, err := os.ReadFile(path)
	if err != nil {
		return f, err
	}
	return f, json.Unmarshal(data, &f)
}

// ----- the post office's own metrics -----

type sample struct {
	at          time.Time
	all, failed float64
	writing     float64 // seconds the database writer was busy
}

// metricsWindow remembers the counters of the last rounds.
type metricsWindow struct {
	samples []sample
	epoch   float64
	epochAt time.Time // when the watcher first saw it
	given   float64
	client  *http.Client
}

func (m *metricsWindow) http(addr string) (*http.Client, string) {
	if m.client == nil {
		m.client = inside(func(ctx context.Context) (net.Conn, error) {
			network, a := "tcp", addr
			if p, ok := strings.CutPrefix(addr, "unix:"); ok {
				network, a = "unix", p
			}
			return (&net.Dialer{Timeout: requestTime}).DialContext(ctx, network, a)
		})
	}
	return m.client, "http://office/metrics"
}

// inside returns a client for one server on this host, which dial reaches
// whatever the URL says, and never a proxy.
func inside(dial func(ctx context.Context) (net.Conn, error)) *http.Client {
	c := outgoing.Client(requestTime)
	t := c.Transport.(*http.Transport)
	t.Proxy = nil
	t.MaxIdleConns, t.IdleConnTimeout = 1, 2*time.Minute
	t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }
	return c
}

// read returns the figures by name, with labels as they are written.
func (m *metricsWindow) read(ctx context.Context, addr string) (map[string]float64, error) {
	c, u := m.http(addr)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, errors.New(resp.Status)
	}
	out := map[string]float64{}
	s := bufio.NewScanner(io.LimitReader(resp.Body, 1<<20))
	for s.Scan() {
		line := s.Text()
		i := strings.LastIndexByte(line, ' ')
		if i < 0 || strings.HasPrefix(line, "#") {
			continue
		}
		if v, err := strconv.ParseFloat(line[i+1:], 64); err == nil {
			out[line[:i]] = v
		}
	}
	return out, s.Err()
}

// certainPercent is from where something is told at once: more looks will
// not change that it is all but full.
const certainPercent = 95

// minWriting is the shortest time from which the use of the database writer
// is told: one large transaction is no trouble.
const minWriting = 3 * time.Minute

// officeRefused returns what the office refused, by the limit.
func officeRefused(m map[string]float64) map[string]float64 {
	out := map[string]float64{
		"network":  m["dearpost_requests_refused_network_total"],
		"outbound": m["dearpost_outbound_refused_total"],
	}
	for k, v := range m {
		name, labels, _ := strings.Cut(k, `{limit="`)
		limit := strings.TrimSuffix(labels, `"}`)
		switch name {
		case "dearpost_cache_refused_total":
			out["cache-"+limit] = v
		case "dearpost_limit_refused_total":
			out["office-"+limit] = v
		}
	}
	return out
}

func (w *Watcher) lookAtMetrics(ctx context.Context, now time.Time) []Result {
	self, lim, win := w.cfg.Server, w.cfg.Limits, &w.office
	var out []Result
	take := func(check, detail string) *Result {
		r := Result{Check: check, Server: self}
		if detail != "" {
			r.Outcome, r.Detail = Fail, detail
		}
		out = append(out, r)
		return &out[len(out)-1]
	}
	m, err := win.read(ctx, w.cfg.Inside.Metrics)
	if err != nil {
		take(checkMetrics, plainError(err))
		for _, c := range []string{checkErrors, checkCache, checkStreams, checkWriter, checkReturns, checkRefusals} {
			take(c, "").Outcome = Unknown
		}
		return out
	}
	take(checkMetrics, "")

	cur := sample{at: now, writing: m["dearpost_writer_busy_seconds_total"]}
	for k, v := range m {
		if strings.HasPrefix(k, "dearpost_http_requests_total{") {
			cur.all += v
			if strings.Contains(k, `status="5xx"`) {
				cur.failed += v
			}
		}
	}
	if n := len(win.samples); n > 0 && (cur.all < win.samples[n-1].all || cur.writing < win.samples[n-1].writing) {
		win.samples = nil // the office restarted
	}
	win.samples = append(win.samples, cur)
	for len(win.samples) > 1 && now.Sub(win.samples[1].at) >= 5*time.Minute {
		win.samples = win.samples[1:]
	}
	first := win.samples[0]
	all, failed := int(cur.all-first.all), int(cur.failed-first.failed)
	detail := ""
	if failed >= lim.Errors && failed*100 >= all*lim.ErrorsPercent {
		detail = seenErrors(failed, all)
	}
	take(checkErrors, detail)

	if capacity := m["dearpost_cache_capacity_bytes"]; capacity > 0 {
		p := (m["dearpost_cache_used_bytes"] + m["dearpost_cache_held_bytes"]) * 100 / capacity
		detail := w.fills(now, fullCache, p, seenCache(int(p)))
		if p < float64(lim.CachePercent) {
			detail = ""
		}
		take(checkCache, detail).Certain = p >= certainPercent
	}
	w.streams = int(m["dearpost_streams_open"])
	if n := w.streams; lim.Streams > 0 {
		p := float64(n) * 100 / float64(lim.Streams)
		detail := w.fills(now, fullStreams, p, seenStreams(n, lim.Streams))
		if p < float64(lim.StreamsPercent) {
			detail = ""
		}
		take(checkStreams, detail).Certain = p >= certainPercent
	}
	detail = ""
	if d := time.Duration(m["dearpost_writer_p999_seconds"] * float64(time.Second)); d > time.Duration(lim.Writer) {
		detail = seenWriter(d)
	}
	take(checkWriter, detail)
	if _, ok := m["dearpost_writer_busy_seconds_total"]; ok && now.Sub(first.at) >= minWriting {
		p := (cur.writing - first.writing) * 100 / now.Sub(first.at).Seconds()
		detail := w.fills(now, fullWriter, p, seenWriting(int(p)))
		if p < float64(lim.CeilingPercent) {
			detail = ""
		}
		take(checkWriter, detail).Certain = p >= certainPercent
	}
	detail = ""
	if d := time.Duration(m["dearpost_returns_oldest_pending_seconds"] * float64(time.Second)); d > time.Duration(lim.Returns) {
		detail = seenReturns(d)
	}
	take(checkReturns, detail)
	out = append(out, w.refused(now, &w.officeRefused, officeRefused(m), func(string) int { return 0 }))

	// The log: whether a new epoch comes, and what the office says of it.
	detail = ""
	if e := m["dearpost_kt_published_epoch"]; e != win.epoch || win.epochAt.IsZero() {
		win.epoch, win.epochAt = e, now
	} else if age := now.Sub(win.epochAt); age > time.Duration(lim.HeadAge) {
		detail = seenOldEpoch(age)
	}
	var trouble []string
	for _, name := range []string{"dearpost_kt_behind", "dearpost_kt_refused_writes", "dearpost_kt_stuck_versions"} {
		if m[name] > 0 {
			trouble = append(trouble, name)
		}
	}
	if len(trouble) > 0 {
		detail = strings.TrimPrefix(detail+"; "+seenKTTrouble(trouble), "; ")
	}
	take(checkLog, detail)

	// As a witness the office sees the logs of others.
	others := slices.DeleteFunc(slices.Clone(w.cfg.Servers), func(s Server) bool { return s.Name == self || s.Log == "" })
	if len(others) == 1 {
		detail = ""
		if m["dearpost_kt_stalled_logs"] > 0 {
			detail = seenStalledLog
		}
		take(checkLog, detail).Server = others[0].Name
	}
	return out
}
