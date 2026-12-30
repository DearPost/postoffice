package watch

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const day = 24 * time.Hour

func TestPace(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	grow := func(days int, use func(day int) float64) (highs, time.Time) {
		h := highs{}
		for d := range days {
			h.note(start.Add(time.Duration(d)*day), "x", use(d))
			h.note(start.Add(time.Duration(d)*day+time.Hour), "x", use(d)-3) // less later in the day
		}
		return h, start.Add(time.Duration(days-1) * day)
	}
	for name, x := range map[string]struct {
		days      int
		use       func(day int) float64
		low, high int
	}{
		"steady":                      {56, func(d int) float64 { return 20 + float64(d)/7*2 }, 30, 34},
		"steady, a month":             {29, func(d int) float64 { return 20 + float64(d)/7*4 }, 14, 17},
		"three weeks say nothing":     {22, func(d int) float64 { return 20 + float64(d) }, 0, 0},
		"one odd week changes little": {56, func(d int) float64 { return 20 + float64(d)/7*2 + map[bool]float64{true: 30}[d/7 == 3] }, 28, 36},
		"no growth":                   {56, func(d int) float64 { return 40 + float64(d%5) }, 0, 0},
		"it falls":                    {56, func(d int) float64 { return 90 - float64(d) }, 0, 0},
		"up and down":                 {56, func(d int) float64 { return 40 + 20*float64(d/7%2) }, 0, 0},
		"years":                       {56, func(d int) float64 { return 20 + float64(d)/70 }, 0, 0},
		"nearly full":                 {56, func(d int) float64 { return 44 + float64(d) }, 1, 1},
	} {
		h, now := grow(x.days, x.use)
		if n := h.weeksLeft(now, "x"); n < x.low || n > x.high {
			t.Errorf("%s: %d weeks, want %d to %d", name, n, x.low, x.high)
		}
		if len(h["x"]) > keptDays {
			t.Errorf("%s: %d days are kept", name, len(h["x"]))
		}
	}

	h, now := grow(20, func(d int) float64 { return float64(d) })
	if p, ok := h.weekAgo(now, "x"); !ok || p != 13 {
		t.Errorf("a week ago: %v %v", p, ok)
	}
	if _, ok := h.weekAgo(start, "x"); ok {
		t.Error("nothing was noted a week before the first day")
	}
	// A clock that was months ahead leaves nothing behind.
	h.note(now.Add(200*day), "x", 99)
	h.note(now, "x", 1)
	if l := h.list(now); len(l) != 1 || l[0].High >= 99 {
		t.Errorf("%+v", l)
	}
	h.note(now, "y", 50)
	h.note(now.Add(-8*day), "gone", 70) // no longer looked at
	if l := h.list(now); len(l) != 2 || l[0].What != "y" {
		t.Errorf("%+v", l)
	}
}

func TestRefusals(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var r refusals
	step := func(d time.Duration, cur map[string]float64, fresh, within int) {
		t.Helper()
		now = now.Add(d)
		f, w := r.note(now, cur)
		if f["a"] != fresh || w["a"] != within {
			t.Errorf("%v: %d since the last round and %d in ten minutes, want %d and %d", cur, f["a"], w["a"], fresh, within)
		}
	}
	step(0, map[string]float64{"a": 500}, 0, 0) // before the watcher came
	step(time.Minute, map[string]float64{"a": 512}, 12, 12)
	step(4*time.Minute, map[string]float64{"a": 520}, 8, 20)
	step(5*time.Minute, map[string]float64{"a": 520}, 0, 20)
	step(time.Minute, map[string]float64{"a": 520}, 0, 8)
	step(time.Minute, map[string]float64{}, 0, 8)           // the program began anew
	step(time.Minute, map[string]float64{"a": 3}, 3, 11)    // and named the limit again
	step(time.Minute, map[string]float64{"a": 2}, 2, 13)    // and began anew
	step(6*time.Minute, map[string]float64{"a": 90}, 88, 0) // nobody looked for a while: a restart that was meant
	step(time.Minute, map[string]float64{"a": 91}, 1, 1)
}

// Refusing spammers who guess addresses is the limit's everyday work: it is
// counted for the weekly letter and told in no other.
func TestQuietRefusals(t *testing.T) {
	w := &Watcher{cfg: &Config{Server: "one", Limits: Limits{Refusals: 20}}}
	now := time.Unix(1_800_000_000, 0)
	var r refusals
	none := func(string) int { return 0 }
	w.refused(now, &r, map[string]float64{}, none)
	res := w.refused(now.Add(time.Minute), &r, map[string]float64{"office-oldmail-harvest": 500, "office-uploads": 3}, none)
	if res.Outcome == Fail || w.refusedNow["office-oldmail-harvest"] != 500 {
		t.Errorf("guessed addresses: %+v, counted %v", res, w.refusedNow)
	}
	res = w.refused(now.Add(2*time.Minute), &r, map[string]float64{"office-oldmail-harvest": 900, "office-uploads": 30}, none)
	if res.Outcome != Fail || strings.Contains(res.Detail, "harvest") {
		t.Errorf("another limit beside them: %+v", res)
	}
}

func TestOneCeiling(t *testing.T) {
	fail := func(check string) Result {
		return Result{Check: check, Server: "one", Outcome: Fail, Detail: check + "!"}
	}
	for _, x := range []struct {
		in   []string
		want string
	}{
		{[]string{checkStreams}, "streams: streams!"},
		{[]string{checkBoxMemory, checkRefusals, checkConnections, checkStreams}, "streams: streams!; connections!; container memory!; refusals!"},
		{[]string{checkRefusals, checkCache}, "cache: cache!; refusals!"},
		{[]string{checkCache, checkStreams}, "cache: cache! | streams: streams!"},
		{[]string{checkDisk, checkRefusals}, "disk: disk! | refusals: refusals!"},
	} {
		var rs []Result
		for _, c := range x.in {
			rs = append(rs, fail(c))
		}
		oneCeiling(rs)
		var got []string
		for _, r := range rs {
			if r.Outcome == Fail {
				got = append(got, r.Check+": "+r.Detail)
			}
		}
		if s := strings.Join(got, " | "); s != x.want {
			t.Errorf("%v: %s, want %s", x.in, s, x.want)
		}
	}
}

// proc makes a /proc with the files the watcher reads.
func proc(t *testing.T, x *insideWorld) func(name string, n int) {
	x.proc = t.TempDir()
	return func(name string, n int) {
		p := filepath.Join(x.proc, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		text := fmt.Sprintln(n)
		if name == "vmstat" {
			text = fmt.Sprintf("nr_free_pages 1\noom_kill %d\nzswpin 0\n", n)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConnections(t *testing.T) {
	active, accepted, handled := 100, 1000, 1000
	nginx := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if active < 0 {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprintf(rw, "Active connections: %d \nserver accepts handled requests\n %d %d 5000 \nReading: 0 Writing: 1 Waiting: 2 \n", active, accepted, handled)
	}))
	defer nginx.Close()
	x := newInside(t, func(c *Config) { c.Inside.Web, c.Limits.Connections = nginx.URL, 1000 })
	put := proc(t, x)
	count, most := "sys/net/netfilter/nf_conntrack_count", "sys/net/netfilter/nf_conntrack_max"
	x.want(t, checkConnections, OK, "") // a kernel that tracks none
	put(count, 600)
	put(most, 1000)
	x.want(t, checkConnections, OK, "")
	active, x.streams = 400, 300 // each open app takes two
	x.want(t, checkConnections, Fail, "веб-сервер держит 700 соединений из 1000, это 70%")
	active, x.streams = 400, 0
	put(count, 960)
	x.want(t, checkConnections, Fail, "ядро помнит 960 соединений из 1000, это 96%")
	for _, r := range x.lookInside(context.Background()) {
		if r.Check == checkConnections && !r.Certain {
			t.Error("a table that is all but full is waited for")
		}
	}
	put(count, 10)
	x.want(t, checkConnections, OK, "")

	// What nginx had no place for.
	x.want(t, checkRefusals, OK, "")
	accepted, handled = 1100, 1075
	x.want(t, checkRefusals, Fail, "у веб-сервера кончились соединения, за десять минут 25 отказов")
	active = -1
	x.want(t, checkConnections, OK, "") // of the kernel; whether nginx works is seen from outside

	// A program the kernel ended, wherever it ran.
	put("vmstat", 3)
	x.want(t, checkMemory, OK, "")
	put("vmstat", 5)
	x.want(t, checkMemory, Fail, "ядро остановило программу, которой не хватило памяти, 2 раза")
	x.at = x.at.Add(11 * time.Minute)
	x.want(t, checkMemory, OK, "")
}

func TestLimitsAndMemoryFromTheHelper(t *testing.T) {
	x := newInside(t, func(c *Config) {
		c.Inside = &Inside{Facts: filepath.Join(c.StateDir, "facts.json"), Containers: []string{"office", "push"}}
	})
	put := func(mb uint64, refused map[string]uint64, from map[string]int) {
		f := FactsReport{Time: x.at, Refused: refused, RefusedFrom: from, Containers: []ContainerFact{
			{Name: "office", ID: "a", Status: "running", Running: true, Memory: mb << 20, MemoryMax: 512 << 20},
			{Name: "push", ID: "b", Status: "running", Running: true, Memory: 900 << 20}}} // without a limit
		saveFile(x.cfg.Inside.Facts, mustJSON(t, f), 0o600)
	}
	put(300, map[string]uint64{"firewall-new": 700, "web-requests": 0}, nil)
	x.want(t, checkBoxMemory, OK, "")
	x.want(t, checkRefusals, OK, "")
	x.want(t, checkFirewall, OK, "")
	x.at = x.at.Add(time.Minute)
	put(300, map[string]uint64{"firewall-new": 719, "web-requests": 21}, map[string]int{"firewall": 1, "web": 40})
	x.want(t, checkRefusals, Fail, "слишком частые запросы с одного адреса, за десять минут 21 отказ из 40 сетей, похоже на рост или на натиск со многих сторон")
	x.at = x.at.Add(time.Minute)
	put(360, map[string]uint64{"firewall-new": 720, "web-requests": 21}, map[string]int{"firewall": 1, "web": 40})
	x.want(t, checkBoxMemory, Fail, "office: занято 360 МБ из 512, это 70%; слишком частые запросы")
	if n := x.refusedNow["firewall-new"]; n != 20 {
		t.Errorf("%d refusals are counted for the week", n)
	}
	saveFile(x.cfg.Inside.Facts, mustJSON(t, FactsReport{Time: x.at, NoFirewall: true}), 0o600)
	x.want(t, checkFirewall, Fail, "")
	x.want(t, checkRefusals, Unknown, "")
}

func TestWriterAndOfficeLimits(t *testing.T) {
	m := map[string]float64{"dearpost_cache_capacity_bytes": 100, "dearpost_writer_busy_seconds_total": 50}
	addr := socket(t, func(rw http.ResponseWriter, r *http.Request) {
		for k, v := range m {
			fmt.Fprintf(rw, "%s %g\n", k, v)
		}
	})
	x := newInside(t, func(c *Config) { c.Inside = &Inside{Metrics: "unix:" + addr} })
	x.want(t, checkWriter, OK, "")
	x.at = x.at.Add(2 * time.Minute)
	m["dearpost_writer_busy_seconds_total"] = 160
	x.want(t, checkWriter, OK, "") // too short a time to tell
	x.at = x.at.Add(3 * time.Minute)
	m["dearpost_writer_busy_seconds_total"] = 275
	x.want(t, checkWriter, Fail, "база занята записью 75% времени")
	x.at = x.at.Add(time.Minute)
	m["dearpost_writer_busy_seconds_total"] = 1 // a restart
	x.want(t, checkWriter, OK, "")

	m[`dearpost_limit_refused_total{limit="prekeys"}`] = 25
	x.want(t, checkRefusals, Fail, "предел отделения prekeys, за десять минут 25 отказов")
	x.at = x.at.Add(time.Minute)
	m[`dearpost_cache_refused_total{limit="total"}`], m["dearpost_cache_used_bytes"] = 40, 99
	x.want(t, checkCache, Fail, "занято 99%; кэш писем полон, за десять минут 40 отказов; предел отделения prekeys")
}

// The helper counts what the kernel and nginx refused, and passes on no
// address.
func TestHelperCountsRefusals(t *testing.T) {
	dir, err := os.MkdirTemp("", "w") // short: a socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	nft := filepath.Join(dir, "nft")
	os.WriteFile(nft, []byte(`#!/bin/sh
case "$*" in
"-j list counters table inet dearpost") echo '{"nftables": [{"metainfo": {"version": "1.1.6"}}, {"counter": {"family": "inet", "name": "refused_new", "table": "dearpost", "handle": 1, "packets": 7, "bytes": 420}}, {"counter": {"family": "inet", "name": "refused_out", "table": "dearpost", "handle": 3, "packets": 0, "bytes": 0}}]}' ;;
"-j list set inet dearpost from4") echo '{"nftables": [{"metainfo": {"version": "1.1.6"}}, {"set": {"family": "inet", "name": "from4", "table": "dearpost", "type": "ipv4_addr", "elem": [{"elem": {"val": "198.51.100.1", "expires": 590}}, {"elem": {"val": "198.51.100.2", "expires": 5}}]}}]}' ;;
"-j list set inet dearpost from6") echo '{"nftables": [{"metainfo": {"version": "1.1.6"}}, {"set": {"family": "inet", "name": "from6", "table": "dearpost", "type": "ipv6_addr"}}]}' ;;
*) exit 1 ;;
esac
`), 0o700)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Skip(err)
	}
	cfg := &Facts{Firewall: nft, WebRefusals: filepath.Join(dir, "s"), WebGroup: group.Name}
	h := &helper{cfg: cfg, cgroup: dir}
	if err := h.web.listen(t.Context(), cfg.WebRefusals, cfg.WebGroup); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unixgram", cfg.WebRefusals)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, line := range []string{"streams 5", "requests 7", "requests 7", "requests 198.51.100.1", "other 9", "requests 100", ""} {
		fmt.Fprintf(c, "<190>Dec 30 16:00:00 nginx: %s", line)
	}
	now := time.Now()
	var f FactsReport
	for range 100 {
		if f, err = h.collect(t.Context(), now); err != nil {
			t.Fatal(err)
		}
		if f.Refused["web-requests"] == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if fmt.Sprint(f.Refused) != "map[firewall-new:7 firewall-out:0 web-requests:2 web-streams:1]" || fmt.Sprint(f.RefusedFrom) != "map[firewall:2 web:2]" {
		t.Errorf("%v %v", f.Refused, f.RefusedFrom)
	}
	if data := string(mustJSON(t, f)); strings.Contains(data, "198.51") {
		t.Errorf("an address: %s", data)
	}
	if f, _ = h.collect(t.Context(), now.Add(refusedWithin+time.Minute)); f.RefusedFrom["web"] != 0 {
		t.Errorf("%v", f.RefusedFrom)
	}
	cfg.Firewall = filepath.Join(dir, "nothing")
	if f, err = h.collect(t.Context(), now); err == nil || !f.NoFirewall || f.Refused["web-requests"] != 2 {
		t.Errorf("%+v %v", f, err)
	}

	// What a container holds: not the files the kernel keeps for it.
	os.MkdirAll(filepath.Join(dir, "system.slice/docker-abc.scope"), 0o755)
	os.WriteFile(filepath.Join(dir, "system.slice/docker-abc.scope/memory.stat"), []byte("anon 1000\nfile 900000\nkernel 80\nkernel_stack 20\npagetables 5\nsock 7\nshmem 3\nslab_reclaimable 50\nslab_unreclaimable 1\n"), 0o644)
	if n := h.memory("abc"); n != 1036 {
		t.Errorf("memory %d", n)
	}
	if n := h.memory("gone"); n != 0 {
		t.Errorf("memory %d", n)
	}
}

// The other server's figures come with its findings, and the count of its
// refusals begins anew with the week.
func TestWeekHasTheCeilingsOfBoth(t *testing.T) {
	p := newPair(t, "2026-12-14 08:50")
	p.full, p.refuse = []Full{{fullDisk, 41, 0}}, map[string]int{"web-streams": 1}
	p.until("2026-12-14 09:30")
	want := func(n string) {
		t.Helper()
		if l := p.one1("the weekly letter"); !strings.Contains(l.Body, "\ntwo:\n- место на диске: 41%\n") || !strings.Contains(l.Body, "чем держит сервер, "+n+".\n") {
			t.Error(l.Body)
		}
	}
	want("10")
	p.restart("two")
	p.restart("one")
	p.until("2026-12-20 09:00")
	p.refuse = nil
	p.until("2026-12-21 09:10")
	want(fmt.Sprint(6*24*60 - 1)) // the round beside the letter goes with it
	p.until("2026-12-28 09:10")
	if l := p.one1("the third letter"); strings.Contains(l.Body, "отказывали") {
		t.Error(l.Body)
	}
}

func TestWeekSaysHowFarTheCeilingIs(t *testing.T) {
	got := ceilings([]weekServer{
		{Name: "one", Facts: &ServerFacts{Full: []Full{{fullDisk, 82.3, 0}, {fullStreams, 40, 21}, {fullBox + "office", 12, 7}}},
			Refused: map[string]int{"firewall-new": 240, "network": 3}},
		{Name: "two"},
		{Name: "three", Facts: &ServerFacts{Full: []Full{{fullCache, 5, 0}}}},
	})
	same(t, got, `
Сколько осталось до потолка: самое большое за неделю, 100% значит, что больше некуда.
one:
- место на диске: 83%
- открытые приложения: 40%, при таком росте хватит примерно на 5 месяцев
- память контейнера office: 12%, при таком росте хватит примерно на 7 недель
  Первым до потолка дойдёт: память контейнера office, примерно через 7 недель.
  Пределы отказывали: слишком частые новые соединения с одного адреса, 240; слишком много запросов разом от одного человека или адреса, 3.
three:
- кэш писем: 5%
  Ближе всего к потолку: кэш писем. Срок назвать нельзя: ровного роста нет.
`)
}
