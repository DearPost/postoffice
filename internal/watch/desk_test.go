package watch

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

var bratislava = func() *time.Location {
	l, err := time.LoadLocation("Europe/Bratislava")
	if err != nil {
		panic(err)
	}
	return l
}()

func at(s string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04", s, bratislava)
	if err != nil {
		panic(err)
	}
	return t
}

// pair is two watchers with a clock that a test moves: "one" writes the
// letters, "two" hands over what it finds.
type pair struct {
	t        *testing.T
	now      time.Time
	one, two *desk
	cfg      map[string]*Config

	broken map[string]Result // by key: what fails now, whoever looks at it
	off    map[string]bool   // servers that are down with their watchers
	mute   map[string]bool   // watchers that do not run
	paused bool
	noMail bool
	sent   []Letter
	full   []Full         // how full things are on two
	refuse map[string]int // by its limits, in every round
}

func newPair(t *testing.T, start string) *pair {
	servers := []Server{{Name: "one"}, {Name: "two"}}
	p := &pair{t: t, now: at(start), broken: map[string]Result{}, off: map[string]bool{}, mute: map[string]bool{}}
	p.cfg = map[string]*Config{
		"one": {Server: "one", TimeZone: "Europe/Bratislava", Every: Duration(time.Minute), Servers: servers,
			Peer: &Peer{Name: "two"}, Mail: &Mail{Weekly: Weekly{Day: "monday", Time: "09:00"}}},
		"two": {Server: "two", TimeZone: "Europe/Bratislava", Every: Duration(time.Minute), Servers: servers, Serve: &Serve{Peer: "one"}},
	}
	p.one, p.two = newDesk(p.cfg["one"], &State{}), newDesk(p.cfg["two"], &State{})
	return p
}

// restart starts the watcher of a server again with the state it saved.
func (p *pair) restart(name string) {
	old := map[string]*desk{"one": p.one, "two": p.two}[name]
	data, err := json.Marshal(old.st)
	if err != nil {
		p.t.Fatal(err)
	}
	st := &State{}
	if err := json.Unmarshal(data, st); err != nil {
		p.t.Fatal(err)
	}
	d := newDesk(p.cfg[name], st)
	if name == "one" {
		p.one = d
	} else {
		p.two = d
	}
}

func (p *pair) fail(check, server, detail string) {
	p.broken[key(check, server)] = Result{Check: check, Server: server, Outcome: Fail, Detail: detail}
}

func (p *pair) mend(check, server string) { delete(p.broken, key(check, server)) }

// results are what the watcher on self sees.
func (p *pair) results(self string) []Result {
	var out []Result
	see := func(check, server string) {
		r := Result{Check: check, Server: server}
		if b, ok := p.broken[key(check, server)]; ok {
			r = b
		} else if check == checkServer && p.off[server] {
			r.Outcome, r.Detail = Fail, "нет ответа"
		}
		out = append(out, r)
	}
	for _, s := range []string{"one", "two"} {
		for _, c := range []string{checkServer, checkOffice, checkSite} {
			see(c, s)
		}
	}
	see(checkNetwork, self)
	see(checkDisk, self)
	see(checkBackup, self)
	return out
}

func (p *pair) runs(name string) bool { return !p.off[name] && !p.mute[name] }

// minute lets a minute pass and both watchers do a round.
func (p *pair) minute() {
	p.now = p.now.Add(time.Minute)
	facts := &ServerFacts{DiskFree: 62, Backup: p.now.Add(-5 * time.Hour)}
	if p.runs("two") {
		in := round{Paused: p.paused, Results: p.results("two"), Refused: p.refuse}
		w := Result{Check: checkWatcher, Server: "one"}
		if asked := p.two.st.Asked; asked.IsZero() {
			w.Outcome = Unknown
		} else if since := p.now.Sub(asked); since > maxGap {
			w.Outcome, w.Detail = Fail, seenSilentPeer
		}
		in.Results = append(in.Results, w)
		depend(in.Results, "two")
		p.two.st.Facts = &ServerFacts{DiskFree: facts.DiskFree, Backup: facts.Backup, Full: p.full}
		p.two.step(p.now, in)
	}
	if p.runs("one") {
		in := round{Paused: p.paused, Results: p.results("one")}
		w := Result{Check: checkWatcher, Server: "two"}
		if p.runs("two") {
			if !p.paused {
				rep := p.two.report(p.now, p.one.st.PeerEnded, p.one.st.Week.ID)
				in.Fetched = &rep
			}
		} else {
			w.Outcome = Fail
		}
		in.Results = append(in.Results, w)
		depend(in.Results, "one")
		p.one.st.Facts = facts
		p.one.st.CertDays = map[string]int{"one": 71, "two": 44}
		p.one.step(p.now, in)
		if !p.noMail && !p.paused {
			for _, l := range p.one.st.Outbox {
				l.At = p.now
				p.sent = append(p.sent, l)
			}
			p.one.st.Outbox = nil
		}
	}
}

// until lets the time pass until a moment.
func (p *pair) until(s string) {
	for end := at(s); p.now.Before(end); {
		p.minute()
	}
}

func (p *pair) minutes(n int) {
	for range n {
		p.minute()
	}
}

// letters returns what was sent since the last call.
func (p *pair) letters() []Letter {
	out := p.sent
	p.sent = nil
	return out
}

func (p *pair) one1(what string) Letter {
	p.t.Helper()
	ls := p.letters()
	if len(ls) != 1 {
		p.t.Fatalf("%s: %d letters, want one:\n%s", what, len(ls), show(ls))
	}
	return ls[0]
}

func (p *pair) none(what string) {
	p.t.Helper()
	if ls := p.letters(); len(ls) != 0 {
		p.t.Fatalf("%s: want no letter, got:\n%s", what, show(ls))
	}
}

func show(ls []Letter) string {
	var b strings.Builder
	for _, l := range ls {
		fmt.Fprintf(&b, "=== %s %s\n%s\n%s", l.At.In(bratislava).Format("Mon 2006-01-02 15:04"), l.Kind, l.Subject, l.Body)
	}
	return b.String()
}

func same(t *testing.T, got, want string) {
	t.Helper()
	if got == want {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := range max(len(g), len(w)) {
		var a, b string
		if i < len(g) {
			a = g[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if a != b {
			t.Fatalf("line %d differs\n got: %q\nwant: %q\n\nwhole:\n%s", i+1, a, b, got)
		}
	}
}

func check(t *testing.T, l Letter, subject, body string) {
	t.Helper()
	same(t, l.Subject, subject)
	same(t, l.Body, body)
}

// Three failures in a row make a problem; its letter, its reminders and
// the letter that it is over, word by word.
func TestOneProblemFromStartToEnd(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	p.minutes(3)
	p.fail(checkDisk, "one", "/: занято 91%")
	p.minutes(2)
	p.none("two failures")
	p.minutes(1)
	check(t, p.one1("the third failure"), "DearPost: на one кончается место на диске",
		`1. На one кончается место на диске, с 12:04 24 декабря (2 минуты).
   Что видно: /: занято 91%
   Кто видит: one
   Куда смотреть: df -h и df -i, затем du -xh --max-depth=2 / | sort -h | tail. Чаще всего это старые образы (docker image prune) и журналы.

Если не пройдёт, напомню через 1 час. Когда всё заработает, напишу.
`)
	first := p.now
	want := []struct {
		after time.Duration
		next  string
	}{{time.Hour, "5 часов"}, {6 * time.Hour, "18 часов"}, {24 * time.Hour, "1 день"}, {48 * time.Hour, "1 день"}, {72 * time.Hour, "1 день"}}
	for _, w := range want {
		for p.now.Before(first.Add(w.after - time.Minute)) {
			p.minute()
		}
		p.none("before the reminder after " + w.after.String())
		p.minute()
		l := p.one1("the reminder after " + w.after.String())
		same(t, l.Subject, "DearPost: всё ещё на one кончается место на диске")
		if !strings.Contains(l.Body, "напомню через "+w.next+".") {
			t.Fatalf("after %s: %s", w.after, l.Body)
		}
	}
	p.mend(checkDisk, "one")
	p.minutes(2)
	p.none("two good looks")
	p.minutes(1)
	check(t, p.one1("the third good look"), "DearPost: снова всё работает",
		`Сбоев больше нет.

Что было:
- На one кончалось место на диске: с 12:04 24 декабря до 12:07 27 декабря, 3 дня.
  Что было видно: /: занято 91%
`)
	p.minutes(300)
	p.none("afterwards")
}

func TestCertainFailureIsToldAtOnce(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	p.broken[key(checkDisk, "one")] = Result{Check: checkDisk, Server: "one", Outcome: Fail, Certain: true, Detail: "/: занято 96%"}
	p.minutes(1)
	if l := p.one1("a certain failure"); !strings.Contains(l.Body, "/: занято 96%") {
		t.Fatal(l.Body)
	}
}

func TestFewerThanThreeFailuresSayNothing(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	for range 20 {
		p.fail(checkOffice, "two", "two.example: ответ 502")
		p.minutes(2)
		p.mend(checkOffice, "two")
		p.minutes(1)
	}
	p.none("two failures now and then")
}

// Everything that is wrong goes into one letter, also what the other
// watcher finds inside its server.
func TestAllInOneLetter(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	p.minutes(5)
	p.fail(checkSite, "two", "two.example: ответ 500")
	p.minutes(1)
	p.fail(checkDisk, "two", "/: занято 88%")
	p.fail(checkBackup, "two", "последней копии 3 дня")
	p.minutes(4)
	l := p.one1("three problems")
	check(t, l, "DearPost: на two кончается место на диске и ещё 2 сбоя",
		`Сейчас 3 сбоя:

1. На two кончается место на диске, с 12:07 24 декабря (2 минуты).
   Что видно: /: занято 88%
   Кто видит: two
   Куда смотреть: df -h и df -i, затем du -xh --max-depth=2 / | sort -h | tail. Чаще всего это старые образы (docker image prune) и журналы.

2. На two не открывается сайт, с 12:06 24 декабря (3 минуты).
   Что видно: two.example: ответ 500
   Кто видит: one и two
   Куда смотреть: открыть его в браузере; настройки сайта в веб-сервере и файлы сайта.

3. На two нет свежей резервной копии, с 12:07 24 декабря (2 минуты).
   Что видно: последней копии 3 дня
   Кто видит: two
   Куда смотреть: задание резервного копирования: его журнал и когда оно запускалось.

Если не пройдёт, напомню через 1 час. Когда всё заработает, напишу.
`)
	// A fourth starts the reminders again and names all four.
	p.minutes(30)
	p.fail(checkOffice, "two", "two.example: ответ 502")
	p.minutes(3)
	same(t, p.one1("a fourth").Subject, "DearPost: отделение на two не работает и ещё 3 сбоя")
	p.minutes(59)
	p.none("within an hour of the fourth")
	p.minutes(1)
	same(t, p.one1("a reminder").Subject, "DearPost: всё ещё отделение на two не работает и ещё 3 сбоя")
	// They end one after the other: one letter when all are over.
	for _, c := range []string{checkOffice, checkSite, checkDisk} {
		p.mend(c, "two")
		p.minutes(10)
	}
	p.none("while one lasts")
	p.mend(checkBackup, "two")
	p.minutes(5)
	if l := p.one1("all over"); l.Subject != "DearPost: снова всё работает" || strings.Count(l.Body, "\n- ") != 4 {
		t.Fatalf("%s\n%s", l.Subject, l.Body)
	}
}

// What works now and then gives one letter, not one every few minutes.
func TestFlapping(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	for range 12 {
		p.fail(checkSite, "two", "two.example: ответ 500")
		p.minutes(5)
		p.mend(checkSite, "two")
		p.minutes(10)
	}
	p.minutes(120)
	kinds := map[string]int{}
	for _, l := range p.letters() {
		kinds[l.Kind]++
	}
	// The first time it is told and over; then it is one problem with two
	// reminders at most.
	if kinds[kindAlarm] > 4 || kinds[kindWell] != 2 {
		t.Fatalf("letters: %v", kinds)
	}
}

func TestPauseIsQuiet(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	p.minutes(3)
	p.fail(checkOffice, "two", "two.example: ответ 502")
	p.minutes(2)
	p.paused = true
	p.minutes(14)
	p.none("in a pause")
	p.paused = false
	p.minutes(2)
	p.none("two failures after the pause: those before it do not count")
	p.minutes(1)
	p.one1("three failures after the pause")
	p.paused = true
	p.mend(checkOffice, "two")
	p.minutes(10)
	p.none("in the second pause")
	p.paused = false
	p.minutes(3)
	same(t, p.one1("after the second pause").Subject, "DearPost: снова всё работает")
}

// While the server that writes is down nobody can write; once it is back
// the first letter says from when to when it was.
func TestOutageOfTheServerThatWrites(t *testing.T) {
	p := newPair(t, "2026-12-24 03:00")
	p.minutes(10)
	p.off["one"] = true
	p.minutes(75)
	p.none("while it is down")
	p.off["one"] = false
	p.restart("one")
	p.minutes(2)
	p.none("before it is certain that it is back")
	p.minutes(3)
	check(t, p.one1("once it is back"), "DearPost: сервер one не отвечал 1 час 15 минут, сейчас работает",
		`Пишу только сейчас: раньше письмо было неоткуда послать. Это видел наблюдатель на two.

Что было:
- Сервер one не отвечал: 24 декабря с 03:11 до 04:26, 1 час 15 минут.
  Что было видно: нет ответа
`)
	p.minutes(600)
	p.none("afterwards")
}

func TestOutageOfTheOtherServer(t *testing.T) {
	p := newPair(t, "2026-12-24 03:00")
	p.minutes(10)
	p.off["two"] = true
	p.minutes(20)
	l := p.one1("the other server is down")
	same(t, l.Subject, "DearPost: сервер two не отвечает")
	p.off["two"] = false
	p.restart("two")
	p.minutes(10)
	check(t, p.one1("it is back"), "DearPost: снова всё работает",
		`Сбоев больше нет.

Что было:
- Сервер two не отвечал: 24 декабря с 03:11 до 03:31, 20 минут.
  Что было видно: нет ответа
`)
}

// Only the watcher of a server stops.
func TestSilentWatchers(t *testing.T) {
	p := newPair(t, "2026-12-24 03:00")
	p.minutes(10)
	p.mute["two"] = true
	p.minutes(5)
	same(t, p.one1("the other watcher stands").Subject, "DearPost: на two не работает второй наблюдатель")
	p.mute["two"] = false
	p.restart("two")
	p.minutes(5)
	same(t, p.one1("it is back").Subject, "DearPost: снова всё работает")
	p.mute["one"] = true
	p.minutes(60)
	p.none("the watcher that writes stands")
	p.mute["one"] = false
	p.restart("one")
	p.minutes(8)
	check(t, p.one1("the watcher that writes is back"), "DearPost: был сбой, сейчас всё работает: на one не работал второй наблюдатель",
		`Пишу только сейчас: раньше письмо было неоткуда послать. Это видел наблюдатель на two.

Что было:
- На one не работал второй наблюдатель: 24 декабря с 03:26 до 04:22, 56 минут.
  Что было видно: не приходит за новостями
`)
}

// A watcher without a network blames itself.
func TestOwnNetwork(t *testing.T) {
	rs := []Result{
		{Check: checkNetwork, Server: "one", Outcome: Fail},
		{Check: checkServer, Server: "one"}, {Check: checkSite, Server: "one"},
		{Check: checkServer, Server: "two", Outcome: Fail}, {Check: checkSite, Server: "two", Outcome: Fail},
		{Check: checkWatcher, Server: "two", Outcome: Fail}, {Check: checkLetters, Server: "two", Outcome: Fail},
		{Check: checkDisk, Server: "one", Outcome: Fail},
	}
	depend(rs, "one")
	var got []string
	for _, r := range rs {
		if r.Outcome == Fail {
			got = append(got, key(r.Check, r.Server))
		}
	}
	if !slices.Equal(got, []string{"network@one", "disk@one"}) {
		t.Fatalf("blamed: %v", got)
	}

	// The other watcher saw the same as a server that does not answer: it
	// is not told twice.
	p := newPair(t, "2026-12-24 03:00")
	p.minutes(5)
	p.fail(checkNetwork, "one", "не отвечают 3 из 3 посторонних сайтов")
	p.fail(checkServer, "one", "нет ответа")
	p.minutes(20)
	p.letters()
	p.broken = map[string]Result{}
	p.minutes(10)
	if l := p.one1("the network is back"); l.Subject != "DearPost: снова всё работает" {
		t.Fatal(l.Subject)
	}
	p.minutes(60)
	p.none("afterwards")
}

func TestOneCauseIsOneProblem(t *testing.T) {
	rs := []Result{
		{Check: checkServer, Server: "two", Outcome: Fail}, {Check: checkSite, Server: "two", Outcome: Fail},
		{Check: checkOffice, Server: "two", Outcome: Fail}, {Check: checkLookup, Server: "two", Outcome: Fail},
		{Check: checkWatcher, Server: "two", Outcome: Fail}, {Check: checkLetters, Server: "one", Outcome: Fail},
		{Check: checkLetters, Server: "two", Outcome: Fail}, {Check: checkMail, Server: "two", Outcome: Fail},
	}
	depend(rs, "one")
	only := func(rs []Result) {
		t.Helper()
		n := map[Outcome]int{}
		for _, r := range rs {
			n[r.Outcome]++
		}
		if n[Fail] != 1 || rs[0].Outcome != Fail {
			t.Fatalf("%v", rs)
		}
	}
	only(rs)
	rs = []Result{{Check: checkLog, Server: "two", Outcome: Fail}, {Check: checkLetters, Server: "one", Outcome: Fail}, {Check: checkLetters, Server: "two", Outcome: Fail}}
	depend(rs, "one")
	only(rs)
}

// ----- the weekly letter -----

func weekly(ls []Letter) []Letter {
	return slices.DeleteFunc(slices.Clone(ls), func(l Letter) bool { return l.Kind != kindWeek })
}

// One letter a week, at nine by the clock on the wall.
func TestWeekWithoutTrouble(t *testing.T) {
	p := newPair(t, "2026-12-14 08:30") // a Monday
	p.until("2026-12-14 09:30")
	l := p.one1("the first Monday")
	check(t, l, "DearPost: неделя, сбоев не видно, но проверки шли не всё время",
		`Проверки начались 14 декабря в 08:31, раньше их не было. Сбоев не видели.

one: работает. За неделю отвечал 100% времени.
  На диске свободно 62%, последняя копия сделана 5 часов назад, сертификату осталось 71 день.
two: работает. За неделю отвечал 100% времени.
  На диске свободно 62%, последняя копия сделана 5 часов назад, сертификату осталось 44 дня.

Это письмо приходит каждый понедельник. Если оно не пришло, проверьте самого наблюдателя.
`)
	p.until("2026-12-21 08:59")
	p.none("all the week")
	p.minute()
	check(t, p.one1("the second Monday at nine"), "DearPost: неделя без сбоев",
		`Проверки шли всё время, с 09:00 14 декабря по 09:00 21 декабря. Сбоев не видели.

one: работает. За неделю отвечал 100% времени.
  На диске свободно 62%, последняя копия сделана 5 часов назад, сертификату осталось 71 день.
two: работает. За неделю отвечал 100% времени.
  На диске свободно 62%, последняя копия сделана 5 часов назад, сертификату осталось 44 дня.

Это письмо приходит каждый понедельник. Если оно не пришло, проверьте самого наблюдателя.
`)
	p.until("2026-12-28 10:00")
	if l := p.one1("the third Monday"); l.At != at("2026-12-28 09:00") {
		t.Fatal(l.At)
	}
}

// Restarts and updates at any moment send no second letter and lose none.
func TestWeekOverRestarts(t *testing.T) {
	p := newPair(t, "2026-12-14 09:10")
	for p.now.Before(at("2027-01-04 12:00")) {
		p.minutes(1)
		if m := p.now.Minute(); m%7 == 0 {
			p.restart("one")
			p.restart("two")
		}
		p.paused = p.now.Hour() == 8 && p.now.Minute() >= 55 || p.now.Hour() == 9 && p.now.Minute() < 7
	}
	ls := weekly(p.letters())
	var days []string
	for _, l := range ls {
		days = append(days, l.At.In(bratislava).Format("01-02 15:04"))
	}
	if len(ls) != 3 || !strings.HasPrefix(days[0], "12-21 09:") || !strings.HasPrefix(days[1], "12-28 09:") || !strings.HasPrefix(days[2], "01-04 09:") {
		t.Fatalf("sent at %v", days)
	}
	same(t, ls[1].Subject, "DearPost: неделя без сбоев")
	if !strings.Contains(ls[1].Body, "На время обновлений они стояли 1 час 24 минуты.\n") {
		t.Fatal(ls[1].Body)
	}
}

// Summer time begins on 28 March 2027 and ends on 31 October: the letter
// stays at nine, and the hour that repeats sends no second one.
func TestWeekOverSummerTime(t *testing.T) {
	for _, c := range []struct{ from, to, first, second string }{
		{"2027-03-22 08:00", "2027-04-05 08:00", "2027-03-22 09:00", "2027-03-29 09:00"},
		{"2027-10-25 08:00", "2027-11-08 08:00", "2027-10-25 09:00", "2027-11-01 09:00"},
	} {
		p := newPair(t, c.from)
		p.until(c.to)
		ls := p.letters()
		if len(ls) != 2 || !ls[0].At.Equal(at(c.first)) || !ls[1].At.Equal(at(c.second)) {
			t.Fatalf("%s:\n%s", c.from, show(ls))
		}
		same(t, ls[1].Subject, "DearPost: неделя без сбоев")
	}
	// The letter in the night the clocks go back, in the hour that comes twice.
	p := newPair(t, "2027-10-30 08:00")
	p.cfg["one"].Mail.Weekly = Weekly{Day: "sunday", Time: "02:30"}
	p.one = newDesk(p.cfg["one"], &State{})
	p.until("2027-10-31 12:00")
	if ls := p.letters(); len(ls) != 1 {
		t.Fatalf("in the hour that comes twice:\n%s", show(ls))
	}
}

// The server is down on Monday at nine: the letter goes once when it is
// back, and tells of the outage.
func TestWeekOverAnOutageAtNine(t *testing.T) {
	p := newPair(t, "2026-12-14 09:10")
	p.until("2026-12-21 08:30")
	p.letters()
	p.off["one"] = true
	p.until("2026-12-21 11:00")
	p.none("while it is down")
	p.off["one"] = false
	p.restart("one")
	p.minutes(30)
	ls := p.letters()
	if len(ls) != 2 || ls[0].Kind != kindLate || ls[1].Kind != kindWeek {
		t.Fatalf("after the outage:\n%s", show(ls))
	}
	check(t, ls[1], "DearPost: неделя, сбоев: 1",
		`Проверки шли не всё время, с 09:11 14 декабря по 11:03 21 декабря.
- Наблюдатель на one молчал: 21 декабря с 08:30 до 11:01, 2 часа 31 минуту.

one: работает. За неделю отвечал 98,52% времени.
  На диске свободно 62%, последняя копия сделана 5 часов назад, сертификату осталось 71 день.
two: работает. За неделю отвечал 100% времени.
  На диске свободно 62%, последняя копия сделана 5 часов назад, сертификату осталось 44 дня.

Сбои, которые прошли:
- Сервер one не отвечал: 21 декабря с 08:31 до 11:01, 2 часа 30 минут

Это письмо приходит каждый понедельник. Если оно не пришло, проверьте самого наблюдателя.
`)
	p.until("2026-12-28 10:00")
	if l := p.one1("the next Monday"); l.At != at("2026-12-28 09:00") || l.Subject != "DearPost: неделя без сбоев" {
		t.Fatalf("%s", show([]Letter{l}))
	}

	// Down for two Mondays: still one letter.
	p.until("2027-01-03 12:00")
	p.off["one"] = true
	p.until("2027-01-12 12:00")
	p.off["one"] = false
	p.restart("one")
	p.minutes(60)
	if ls := weekly(p.letters()); len(ls) != 1 {
		t.Fatalf("after nine days:\n%s", show(ls))
	}
}

func TestWeekWithIncidents(t *testing.T) {
	p := newPair(t, "2026-12-10 09:10")
	p.until("2026-12-16 03:10")
	p.fail(checkOffice, "two", "two.example: ответ 502")
	p.minutes(65)
	p.mend(checkOffice, "two")
	p.until("2026-12-17 10:00")
	p.fail(checkDisk, "one", "/: занято 88%")
	p.until("2026-12-19 12:00")
	p.mend(checkDisk, "one")
	p.until("2026-12-21 08:20")
	p.fail(checkSite, "two", "two.example: ответ 500")
	p.until("2026-12-21 08:59")
	p.letters()
	p.minute()
	check(t, p.one1("Monday"), "DearPost: неделя, сбоев: 3, сейчас не всё работает",
		`Сейчас не работает:

1. На two не открывается сайт, с 08:21 21 декабря (39 минут).
   Что видно: two.example: ответ 500
   Кто видит: one и two
   Куда смотреть: открыть его в браузере; настройки сайта в веб-сервере и файлы сайта.

Проверки шли всё время, с 09:00 14 декабря по 09:00 21 декабря.

one: работает. За неделю отвечал 100% времени.
  На диске свободно 62%, последняя копия сделана 5 часов назад, сертификату осталось 71 день.
two: работает. За неделю отвечал 99,35% времени.
  На диске свободно 62%, последняя копия сделана 5 часов назад, сертификату осталось 44 дня.

Сбои, которые прошли:
- Отделение на two не работало: 16 декабря с 03:11 до 04:16, 1 час 5 минут
- На one кончалось место на диске: с 10:01 17 декабря до 12:01 19 декабря, 2 дня 2 часа

Это письмо приходит каждый понедельник. Если оно не пришло, проверьте самого наблюдателя.
`)
}

// A watcher that did not run saw nothing, and the letter says so.
func TestWeekWithASilentWatcher(t *testing.T) {
	p := newPair(t, "2026-12-14 09:10")
	p.until("2026-12-15 02:00")
	p.mute["one"] = true
	p.until("2026-12-15 05:00")
	p.mute["one"] = false
	p.restart("one")
	p.until("2026-12-20 10:00")
	p.mute["two"] = true
	p.until("2026-12-21 08:59")
	p.letters()
	p.minute()
	l := p.one1("Monday")
	same(t, l.Subject, "DearPost: неделя, сбоев: 2, сейчас не всё работает")
	for _, want := range []string{
		"Проверки шли не всё время, с 09:11 14 декабря по 09:00 21 декабря.\n" +
			"- Наблюдатель на one молчал: 15 декабря с 02:00 до 05:01, 3 часа 1 минуту.\n" +
			"- Наблюдатель на two молчал: с 10:00 20 декабря до 09:00 21 декабря, 23 часа.\n",
		"two: работает. За неделю отвечал 100% времени.\n  Что внутри, неизвестно: наблюдатель на нём не отвечает, сертификату осталось 44 дня.\n",
	} {
		if !strings.Contains(l.Body, want) {
			t.Fatalf("want %q in\n%s", want, l.Body)
		}
	}

	// Silent without an incident: too short for one, but long enough to
	// say so.
	p = newPair(t, "2026-12-14 09:10")
	p.until("2026-12-15 02:00")
	p.now = p.now.Add(6 * time.Minute) // both stood still
	p.until("2026-12-21 09:00")
	if l := p.one1("Monday"); l.Subject != "DearPost: неделя, сбоев не видно, но проверки шли не всё время" || strings.Contains(l.Subject, "без сбоев") {
		t.Fatal(l.Subject)
	}
}

// A clock that jumps ahead and back sends at most one letter too many,
// never two for one week.
func TestWeekOverAWrongClock(t *testing.T) {
	p := newPair(t, "2026-12-15 12:00")
	p.minutes(10)
	p.now = at("2027-12-15 12:00") // a year ahead for five minutes
	p.minutes(5)
	p.now = at("2026-12-15 12:15")
	p.until("2026-12-21 10:00")
	n := len(weekly(p.letters()))
	p.until("2026-12-28 10:00")
	if m := len(weekly(p.letters())); n > 2 || m != 1 {
		t.Fatalf("%d letters until the first Monday, %d in the next week", n, m)
	}
}

// ----- the post offices of others -----

func TestReview(t *testing.T) {
	p := newPair(t, "2026-12-15 12:00")
	p.minutes(5)
	look := func(looks ...lookOffice) []Letter {
		p.one.takeReview(p.now, looks)
		ls := slices.Clone(p.one.st.Outbox)
		p.one.st.Outbox = nil
		return ls
	}
	good := lookOffice{Office: "good.example"}
	bad := func(id, detail string, skipped ...string) lookOffice {
		return lookOffice{Office: "bad.example", Failed: map[string]string{id: detail}, Skipped: skipped}
	}
	// A different check each day is no lasting failure.
	for _, l := range []lookOffice{bad("discovery", "timeout"), bad("tls", "TLS 1.0"), bad("discovery", "timeout")} {
		if ls := look(good, l); len(ls) != 0 {
			t.Fatal(show(ls))
		}
	}
	if ls := look(good, bad("discovery", "timeout")); len(ls) != 0 {
		t.Fatal(show(ls))
	}
	ls := look(good, bad("discovery", "no answer"))
	if len(ls) != 1 {
		t.Fatalf("the third day:\n%s", show(ls))
	}
	check(t, ls[0], "DearPost: отделение bad.example 3 дня подряд не проходит проверку",
		`Отделение bad.example из справочника 3 дня подряд не проходит одну и ту же проверку:
- discovery: no answer

Посмотреть самому: dearpost-conformance -domain bad.example

Я только смотрю. Справочник не меняется, люди ничего не видят: что делать, решаете вы. Сначала стоит написать тому, кто ведёт отделение.
`)
	if ls := look(good, bad("discovery", "no answer")); len(ls) != 0 {
		t.Fatalf("told twice:\n%s", show(ls))
	}
	p.until("2026-12-21 09:00")
	if l := weekly(p.letters())[0]; !strings.Contains(l.Body, "\nОтделения справочника: bad.example не проходит проверку 6 дней подряд (discovery); good.example в порядке.\n") {
		t.Fatal(l.Body)
	} else {
		same(t, l.Subject, "DearPost: неделя, сбоев не видно, но проверки шли не всё время") // the first, short week
	}
	// It passes, and is forgotten once it leaves the directory.
	look(good, lookOffice{Office: "bad.example"})
	if r := p.one.st.Reviewed["bad.example"]; r.Days != 0 || r.Told {
		t.Fatalf("%+v", r)
	}
	look(good)
	if got := slices.Collect(maps.Keys(p.one.st.Reviewed)); !slices.Equal(got, []string{"good.example"}) {
		t.Fatal(got)
	}
}

func TestWords(t *testing.T) {
	if got := oneLine("a\r\nTo: b\x00 " + strings.Repeat("я", 300)); strings.ContainsAny(got, "\r\n\x00") || len([]rune(got)) != 201 {
		t.Errorf("%q", got)
	}
	for n, want := range map[int]string{0: "сбоев", 1: "сбой", 2: "сбоя", 4: "сбоя", 5: "сбоев", 11: "сбоев", 12: "сбоев", 14: "сбоев", 21: "сбой", 22: "сбоя", 25: "сбоев", 111: "сбоев", 121: "сбой"} {
		if got := plural(n, "сбой", "сбоя", "сбоев"); got != want {
			t.Errorf("%d %s, want %s", n, got, want)
		}
	}
	for d, want := range map[time.Duration]string{
		20 * time.Second: "меньше минуты", time.Minute: "1 минуту", 22 * time.Minute: "22 минуты", 75 * time.Minute: "1 час 15 минут",
		5 * time.Hour: "5 часов", 26 * time.Hour: "1 день 2 часа", 14 * 24 * time.Hour: "14 дней",
	} {
		if got := lasting(d); got != want {
			t.Errorf("%s: %s, want %s", d, got, want)
		}
	}
	// A share is never better than the truth.
	for _, c := range []struct {
		a, b int
		want string
	}{{10080, 10080, "100%"}, {100799, 100800, "99,99%"}, {10079, 10080, "99,99%"}, {995, 1000, "99,5%"}, {9, 10, "90%"}, {0, 10, "0%"}} {
		if got := percent(c.a, c.b); got != c.want {
			t.Errorf("%d of %d: %s, want %s", c.a, c.b, got, c.want)
		}
	}
	for _, x := range texts {
		if strings.Count(x.now, "%s") != 1 || strings.Count(x.past, "%s") != 1 || x.look == "" {
			t.Errorf("%s: %q %q", x.check, x.now, x.past)
		}
	}
}
