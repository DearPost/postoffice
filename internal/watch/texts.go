package watch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/DearPost/protocol/go/client"
)

// Every word the owner reads is in this file. The letters are in Russian.

// The names of the checks.
const (
	checkNetwork     = "network"
	checkServer      = "server"
	checkWatcher     = "watcher"
	checkOffice      = "office"
	checkContainer   = "container"
	checkLetters     = "letters"
	checkLookup      = "lookup"
	checkLog         = "log"
	checkDirectory   = "directory"
	checkCertificate = "certificate"
	checkDisk        = "disk"
	checkMail        = "mail"
	checkQueue       = "queue"
	checkErrors      = "errors"
	checkCache       = "cache"
	checkStreams     = "streams"
	checkConnections = "connections"
	checkBoxMemory   = "container memory"
	checkRefusals    = "refusals"
	checkFirewall    = "firewall"
	checkRestarts    = "restarts"
	checkPush        = "push"
	checkSignals     = "signals"
	checkSite        = "site"
	checkMemory      = "memory"
	checkWriter      = "writer"
	checkReturns     = "returns"
	checkClock       = "clock"
	checkBackup      = "backup"
	checkMetrics     = "metrics"
	checkFacts       = "facts"
)

// text is how the letters speak about one check. The first three name the
// server in place of %s.
type text struct {
	check string
	now   string // for the subject and the first line
	past  string // for what is over
	look  string // what to look at first
}

// texts has the checks in the order in which letters name them, the worst
// first.
var texts = []text{
	{checkNetwork, "у сервера %s нет сети", "у сервера %s не было сети",
		"панель хостинга: сеть и правила для исходящих соединений. На сервере: ip a, ping, resolvectl status."},
	{checkServer, "сервер %s не отвечает", "сервер %s не отвечал",
		"панель хостинга: работает ли сервер. Затем ssh; если пускает: systemctl status nginx, df -h, journalctl -p err -n 50."},
	{checkOffice, "отделение на %s не работает", "отделение на %s не работало",
		"docker ps и docker logs --tail 50 контейнера отделения; если контейнер работает, то веб-сервер перед ним и DNS домена."},
	{checkContainer, "на %s не запущен контейнер", "на %s не был запущен контейнер",
		"docker ps -a и docker logs --tail 50 этого контейнера."},
	{checkLetters, "письма не доходят до %s", "письма не доходили до %s",
		"docker logs --tail 50 отделения на обоих серверах: что ответило отделение отправителя и что отделение получателя."},
	{checkLookup, "отделение на %s не даёт проверить адрес", "отделение на %s не давало проверить адрес",
		"docker logs --tail 50 отделения; docs/key-transparency.md, раздел о метриках."},
	{checkLog, "на %s стоит журнал ключей", "на %s стоял журнал ключей",
		"работает ли свидетель (отделение на другом сервере) и видят ли серверы друг друга; docker logs отделения, строки kt."},
	{checkDirectory, "справочник отделений на %s не в порядке", "справочник отделений на %s был не в порядке",
		"если отделение не подтверждает справочник: docker logs этого отделения, строки directory, запущено ли оно с -directory-keys и видят ли отделения друг друга. Если кончается срок: подписать справочник заново ключами, которые хранятся вне сети, и положить файл на сервер одного из подтверждающих отделений (docs/deploy.md)."},
	{checkCertificate, "на %s кончается сертификат", "на %s кончался сертификат",
		"почему он не обновился сам: журнал certbot или acme.sh, задания панели, открыт ли порт 80."},
	{checkDisk, "на %s кончается место на диске", "на %s кончалось место на диске",
		"df -h и df -i, затем du -xh --max-depth=2 / | sort -h | tail. Чаще всего это старые образы (docker image prune) и журналы."},
	{checkMail, "%s не принимает обычную почту", "%s не принимал обычную почту",
		"systemctl status postfix, tail /var/log/mail.log, сертификат почтового сервера."},
	{checkQueue, "на %s стоит очередь почты", "на %s стояла очередь почты",
		"mailq: что пишет Postfix о причине. Письма для отделения ждут, пока оно их не примет."},
	{checkErrors, "отделение на %s отвечает ошибками", "отделение на %s отвечало ошибками",
		"docker logs --tail 100 отделения."},
	{checkCache, "на %s заполняется кэш писем", "на %s заполнялся кэш писем",
		"метрики dearpost_cache_ и docs/envelopes.md: кто его занимает и хватает ли размера."},
	{checkStreams, "на %s открыто почти столько приложений, сколько он выдержит", "на %s было открыто почти столько приложений, сколько он выдержит",
		"docs/deploy.md, раздел о размере сервера: free -m и метрика dearpost_streams_open. Пора брать сервер больше."},
	{checkConnections, "на %s занято почти столько соединений, сколько он держит", "на %s было занято почти столько соединений, сколько он держит",
		"если открытых приложений (dearpost_streams_open) стало больше, мы выросли: пора брать сервер больше. Если нет, кто-то держит пустые соединения: sh /opt/dearpost/firewall.sh status покажет, сколько их не пустили."},
	{checkBoxMemory, "контейнеру на %s почти не хватает памяти", "контейнеру на %s почти не хватало памяти",
		"docker stats --no-stream и метрики dearpost_memory_. Если приложений стало больше, поднять --memory в настройках сервера, пока free -m показывает запас, а потом брать сервер больше."},
	{checkRestarts, "контейнер на %s перезапускается", "контейнер на %s перезапускался",
		"docker logs --tail 100 этого контейнера; dmesg | grep -i oom, если ему не хватило памяти."},
	{checkPush, "шлюз уведомлений на %s не отвечает", "шлюз уведомлений на %s не отвечал",
		"docker ps и docker logs --tail 50 контейнера шлюза, затем веб-сервер перед ним."},
	{checkSignals, "уведомления с %s не уходят в Apple или Google", "уведомления с %s не уходили в Apple или Google",
		"docker logs --tail 100 контейнера шлюза: что отвечают Apple и Google; не отозван ли их ключ."},
	{checkSite, "на %s не открывается сайт", "на %s не открывался сайт",
		"открыть его в браузере; настройки сайта в веб-сервере и файлы сайта."},
	{checkMemory, "на %s кончается память", "на %s кончалась память",
		"ps aux --sort=-rss | head: кто её занял. Если это открытые приложения (dearpost_streams_open), пора брать сервер больше."},
	{checkWriter, "на %s медленно пишет база отделения", "на %s медленно писала база отделения",
		"iostat -x 5 3: занят ли диск и чем."},
	{checkReturns, "на %s не уходят возвраты", "на %s не уходили возвраты",
		"docker logs отделения: какое отделение их не берёт. Если чужое, оно может просто не работать."},
	{checkClock, "на %s неверные часы", "на %s были неверные часы",
		"timedatectl: включена ли синхронизация времени."},
	{checkBackup, "на %s нет свежей резервной копии", "на %s не было свежей резервной копии",
		"задание резервного копирования: его журнал и когда оно запускалось."},
	{checkRefusals, "на %s пределы снова и снова отказывают", "на %s пределы снова и снова отказывали",
		"посмотреть, похоже это на рост или на натиск. Если сетей мало, а приложений не прибавилось, кто-то давит на сервер, и предел делает своё дело: менять ничего не нужно, разве что это длится днями. Если приложений и людей стало больше, предел пора поднять или взять сервер больше. Числа и причины пределов: operations/README.md и docs/limits.md."},
	{checkFirewall, "на %s не действуют пределы для соединений", "на %s не действовали пределы для соединений",
		"sh /opt/dearpost/firewall.sh status и systemctl status dearpost-firewall. Всё работает, но один человек может занять весь сервер."},
	{checkMetrics, "отделение на %s не показывает свои числа", "отделение на %s не показывало свои числа",
		"запущено ли отделение с -metrics-listen и пускает ли его сокет наблюдателя."},
	{checkWatcher, "на %s не работает второй наблюдатель", "на %s не работал второй наблюдатель",
		"systemctl status dearpost-watch и journalctl -u dearpost-watch -n 50; если он работает, то путь к нему через веб-сервер."},
	{checkFacts, "на %s не работает помощник наблюдателя", "на %s не работал помощник наблюдателя",
		"systemctl status dearpost-watch-facts и journalctl -u dearpost-watch-facts -n 50."},
}

func textOf(check string) (text, int) {
	for i, t := range texts {
		if t.check == check {
			return t, i
		}
	}
	return text{check, check + " (%s)", check + " (%s)", ""}, len(texts)
}

func severity(check string) int { _, i := textOf(check); return i }

func nowText(p Problem) string  { t, _ := textOf(p.Check); return fmt.Sprintf(t.now, p.Server) }
func pastText(p Problem) string { t, _ := textOf(p.Check); return fmt.Sprintf(t.past, p.Server) }

// plural picks the form of a noun beside a number: 1 сбой, 2 сбоя, 5 сбоев.
func plural(n int, one, few, many string) string {
	switch {
	case n%100 >= 11 && n%100 <= 14:
		return many
	case n%10 == 1:
		return one
	case n%10 >= 2 && n%10 <= 4:
		return few
	}
	return many
}

func count(n int, one, few, many string) string {
	return fmt.Sprintf("%d %s", n, plural(n, one, few, many))
}

func days(n int) string { return count(n, "день", "дня", "дней") }

// lasting writes a duration in its two largest units.
func lasting(d time.Duration) string {
	m := int(d.Round(time.Minute) / time.Minute)
	switch h := m / 60; {
	case m < 1:
		return "меньше минуты"
	case h == 0:
		return count(m, "минуту", "минуты", "минут")
	case h < 24:
		s := count(h, "час", "часа", "часов")
		if m%60 > 0 {
			s += " " + count(m%60, "минуту", "минуты", "минут")
		}
		return s
	default:
		s := days(h / 24)
		if h%24 > 0 {
			s += " " + count(h%24, "час", "часа", "часов")
		}
		return s
	}
}

var months = [...]string{"января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября", "ноября", "декабря"}

func (w *writer) date(t time.Time) string {
	t = t.In(w.loc)
	return fmt.Sprintf("%d %s", t.Day(), months[t.Month()-1])
}

func (w *writer) clock(t time.Time) string { return t.In(w.loc).Format("15:04") }

// at writes a moment: 24 декабря в 03:10.
func (w *writer) at(t time.Time) string { return w.date(t) + " в " + w.clock(t) }

// since writes a moment after "с" and "по": 03:10 24 декабря.
func (w *writer) since(t time.Time) string { return w.clock(t) + " " + w.date(t) }

// span writes when something was: 24 декабря с 03:10 до 04:25, 1 час 15 минут.
func (w *writer) span(from, to time.Time) string {
	long := ", " + lasting(to.Sub(from))
	if w.date(from) == w.date(to) {
		return fmt.Sprintf("%s с %s до %s", w.date(from), w.clock(from), w.clock(to)) + long
	}
	return fmt.Sprintf("с %s до %s", w.since(from), w.since(to)) + long
}

var weekdays = [...]string{"каждое воскресенье", "каждый понедельник", "каждый вторник", "каждую среду", "каждый четверг", "каждую пятницу", "каждую субботу"}

// writer composes the letters.
type writer struct {
	loc *time.Location
}

const subjectName = "DearPost: "

// Letter is a letter to the owner.
type Letter struct {
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Body    string    `json:"body"`
	At      time.Time `json:"at"`
	// Next is when it is tried again, after Tries failures.
	Next  time.Time `json:"next,omitzero"`
	Tries int       `json:"tries,omitempty"`
	// Trying is set while the letter is handed to sendmail.
	Trying bool `json:"trying,omitempty"`
}

const (
	kindAlarm  = "alarm"
	kindWell   = "well"
	kindLate   = "late"
	kindWeek   = "week"
	kindReview = "review"
	kindTest   = "test"
)

// problems lists what is wrong now.
func (w *writer) problems(now time.Time, ps []Problem) string {
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "%d. %s, с %s (%s).\n", i+1, title(nowText(p)), w.since(p.Since), lasting(now.Sub(p.Since)))
		if p.Detail != "" {
			fmt.Fprintf(&b, "   Что видно: %s\n", p.Detail)
		}
		if len(p.By) > 0 {
			fmt.Fprintf(&b, "   Кто видит: %s\n", strings.Join(p.By, " и "))
		}
		if t, _ := textOf(p.Check); t.look != "" {
			fmt.Fprintf(&b, "   Куда смотреть: %s\n", t.look)
		}
	}
	return b.String()
}

// over lists what has ended.
func (w *writer) over(ps []Problem) string {
	var b strings.Builder
	for _, p := range ps {
		fmt.Fprintf(&b, "- %s: %s.\n", title(pastText(p)), w.span(p.Since, p.Until))
		if p.Detail != "" {
			fmt.Fprintf(&b, "  Что было видно: %s\n", p.Detail)
		}
	}
	return b.String()
}

func title(s string) string {
	for i, r := range s {
		return strings.ToUpper(string(r)) + s[i+len(string(r)):]
	}
	return s
}

// alarm is the letter about everything that is wrong now. again is how
// long the owner has known, for a reminder; next is when the next one goes.
func (w *writer) alarm(now time.Time, ps, over []Problem, again bool, next time.Duration) Letter {
	first := ps[0]
	subject := nowText(first)
	if again {
		subject = "всё ещё " + subject
	}
	if n := len(ps) - 1; n > 0 {
		subject += " и ещё " + count(n, "сбой", "сбоя", "сбоев")
	}
	body := ""
	if len(ps) > 1 {
		body = "Сейчас " + count(len(ps), "сбой", "сбоя", "сбоев") + ":\n\n"
	}
	body += w.problems(now, ps)
	if len(over) > 0 {
		body += "\nБыло и прошло:\n" + w.over(over)
	}
	body += "\nЕсли не пройдёт, напомню через " + lasting(next) + ". Когда всё заработает, напишу.\n"
	return Letter{Kind: kindAlarm, Subject: subjectName + subject, Body: body, At: now}
}

// well says that everything of an alarm is over.
func (w *writer) well(now time.Time, over []Problem) Letter {
	return Letter{Kind: kindWell, Subject: subjectName + "снова всё работает", At: now,
		Body: "Сбоев больше нет.\n\nЧто было:\n" + w.over(over)}
}

// late tells of something that began and ended while this watcher could
// not write: its own server was down, or, with putOff, it had written
// enough for that hour.
func (w *writer) late(now time.Time, over []Problem, by string, putOff bool) Letter {
	first := over[0]
	for _, p := range over {
		if p.Check == checkServer {
			first = p
			break
		}
	}
	subject := pastText(first) + " " + lasting(first.Until.Sub(first.Since)) + ", сейчас работает"
	if first.Check != checkServer {
		subject = "был сбой, сейчас всё работает: " + pastText(first)
	}
	why := "раньше письмо было неоткуда послать"
	if putOff {
		why = "за последний час писем и так было много"
	}
	return Letter{Kind: kindLate, Subject: subjectName + subject, At: now,
		Body: "Пишу только сейчас: " + why + ". Это видел наблюдатель на " + by + ".\n\nЧто было:\n" + w.over(over)}
}

// together makes one letter of those that waited: the newest first, then
// the others in the order they were written.
func (w *writer) together(ls []Letter) Letter {
	l := ls[len(ls)-1]
	if n := len(ls) - 1; n > 0 {
		l.Subject += " (и ещё " + count(n, "письмо", "письма", "писем") + ")"
	}
	for _, o := range ls[:len(ls)-1] {
		l.Body += "\n————————\nНаписано " + w.at(o.At) + ": " + strings.TrimPrefix(o.Subject, subjectName) + "\n\n" + o.Body
	}
	return l
}

// weekServer is what the weekly letter says about one server.
type weekServer struct {
	Name     string
	Down     bool // not working now
	Rounds   int
	Answered int
	Facts    *ServerFacts   // nil: its watcher does not answer
	Refused  map[string]int // by its limits
	CertDays int            // -1: not known
}

type weekLetter struct {
	Now, From time.Time
	First     bool // the first letter: the watch began within the week
	Servers   []weekServer
	Open      []Problem
	Incidents []Problem
	Silent    []silence
	Paused    time.Duration
	Offices   []string // of others in the directory
	Day       time.Weekday
}

type silence struct {
	Server string
	Span
}

// percent writes a share so that it is never better than the truth.
func percent(part, whole int) string {
	if part >= whole {
		return "100%"
	}
	n := part * 10000 / whole
	s := fmt.Sprintf("%d,%02d", n/100, n%100)
	return strings.TrimSuffix(strings.TrimRight(s, "0"), ",") + "%"
}

func (w *writer) week(l weekLetter) Letter {
	n := len(l.Incidents) + len(l.Open)
	whole := len(l.Silent) == 0 && !l.First
	subject := "неделя без сбоев"
	switch {
	case n > 0:
		subject = "неделя, сбоев: " + fmt.Sprint(n)
		if len(l.Open) > 0 {
			subject += ", сейчас не всё работает"
		}
	case !whole:
		subject = "неделя, сбоев не видно, но проверки шли не всё время"
	}
	var b strings.Builder
	if len(l.Open) > 0 {
		b.WriteString("Сейчас не работает:\n\n" + w.problems(l.Now, l.Open) + "\n")
	}
	period := fmt.Sprintf("с %s по %s", w.since(l.From), w.since(l.Now))
	switch {
	case whole:
		fmt.Fprintf(&b, "Проверки шли всё время, %s.", period)
	case l.First && len(l.Silent) == 0:
		fmt.Fprintf(&b, "Проверки начались %s, раньше их не было.", w.at(l.From))
	default:
		fmt.Fprintf(&b, "Проверки шли не всё время, %s.", period)
	}
	if n == 0 {
		b.WriteString(" Сбоев не видели.")
	}
	b.WriteString("\n")
	for _, s := range l.Silent {
		fmt.Fprintf(&b, "- Наблюдатель на %s молчал: %s.\n", s.Server, w.span(s.From, s.Until))
	}
	if l.Paused > 0 {
		fmt.Fprintf(&b, "На время обновлений они стояли %s.\n", lasting(l.Paused))
	}
	b.WriteString("\n")
	for _, s := range l.Servers {
		state := "работает"
		if s.Down {
			state = "сейчас не работает"
		}
		fmt.Fprintf(&b, "%s: %s. ", s.Name, state)
		if s.Rounds > 0 {
			fmt.Fprintf(&b, "За неделю отвечал %s времени.", percent(s.Answered, s.Rounds))
		} else {
			b.WriteString("Как он отвечал за неделю, неизвестно.")
		}
		b.WriteString("\n")
		var facts []string
		if f := s.Facts; f == nil {
			facts = append(facts, "что внутри, неизвестно: наблюдатель на нём не отвечает")
		} else {
			if f.DiskFree > 0 {
				facts = append(facts, fmt.Sprintf("на диске свободно %d%%", f.DiskFree))
			}
			if !f.Backup.IsZero() {
				facts = append(facts, "последняя копия сделана "+lasting(l.Now.Sub(f.Backup))+" назад")
			}
		}
		if s.CertDays >= 0 {
			facts = append(facts, "сертификату осталось "+days(s.CertDays))
		}
		if len(facts) > 0 {
			b.WriteString("  " + title(strings.Join(facts, ", ")) + ".\n")
		}
	}
	b.WriteString(ceilings(l.Servers))
	if len(l.Incidents) > 0 {
		b.WriteString("\nСбои, которые прошли:\n")
		const most = 20
		for i, p := range l.Incidents {
			if i == most {
				fmt.Fprintf(&b, "- и ещё %s\n", count(len(l.Incidents)-most, "сбой", "сбоя", "сбоев"))
				break
			}
			fmt.Fprintf(&b, "- %s: %s\n", title(pastText(p)), w.span(p.Since, p.Until))
		}
	}
	if len(l.Offices) > 0 {
		fmt.Fprintf(&b, "\nОтделения справочника: %s.\n", strings.Join(l.Offices, "; "))
	}
	fmt.Fprintf(&b, "\nЭто письмо приходит %s. Если оно не пришло, проверьте самого наблюдателя.\n", weekdays[l.Day])
	return Letter{Kind: kindWeek, Subject: subjectName + subject, Body: b.String(), At: l.Now}
}

// ceilings is the part of the weekly letter that says how near each server
// is to its ends, and what comes first.
func ceilings(servers []weekServer) string {
	var b strings.Builder
	for _, s := range servers {
		if s.Facts == nil || len(s.Facts.Full) == 0 {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("\nСколько осталось до потолка: самое большое за неделю, 100% значит, что больше некуда.\n")
		}
		fmt.Fprintf(&b, "%s:\n", s.Name)
		first := s.Facts.Full[0]
		for _, f := range s.Facts.Full {
			fmt.Fprintf(&b, "- %s: %s", nameOfFull(f.What), wholePercent(f.High))
			if f.Weeks > 0 {
				b.WriteString(", при таком росте хватит примерно на " + ahead(f.Weeks))
				if first.Weeks == 0 || f.Weeks < first.Weeks {
					first = f
				}
			}
			b.WriteString("\n")
		}
		if first.Weeks > 0 {
			fmt.Fprintf(&b, "  Первым до потолка дойдёт: %s, примерно через %s.\n", nameOfFull(first.What), ahead(first.Weeks))
		} else {
			fmt.Fprintf(&b, "  Ближе всего к потолку: %s. Срок назвать нельзя: ровного роста нет.\n", nameOfFull(first.What))
		}
		if len(s.Refused) > 0 {
			names := slices.SortedFunc(maps.Keys(s.Refused), func(x, y string) int {
				if d := s.Refused[y] - s.Refused[x]; d != 0 {
					return d
				}
				return strings.Compare(x, y)
			})
			var parts []string
			for _, n := range names[:min(5, len(names))] {
				parts = append(parts, fmt.Sprintf("%s, %d", nameOfLimit(n), s.Refused[n]))
			}
			fmt.Fprintf(&b, "  Пределы отказывали: %s.\n", strings.Join(parts, "; "))
		}
	}
	return b.String()
}

var fullNames = map[string]string{
	fullDisk:        "место на диске",
	fullMemory:      "память сервера",
	fullStreams:     "открытые приложения",
	fullConnections: "соединения веб-сервера",
	fullTracked:     "соединения в таблице ядра",
	fullCache:       "кэш писем",
	fullWriter:      "время записи в базу",
}

func nameOfFull(what string) string {
	if box, ok := strings.CutPrefix(what, fullBox); ok {
		return "память контейнера " + box
	}
	if n, ok := fullNames[what]; ok {
		return n
	}
	return what
}

// limitNames says what a limit refused.
var limitNames = map[string]string{
	"firewall-new":   "слишком частые новые соединения с одного адреса",
	"firewall-open":  "слишком много соединений с одного адреса",
	"firewall-out":   "контейнер открывал почтовый порт или закрытую сеть",
	"web-streams":    "больше открытых приложений, чем держит сервер",
	"web-together":   "слишком много запросов разом с одного адреса",
	"web-requests":   "слишком частые запросы с одного адреса",
	"web-full":       "у веб-сервера кончились соединения",
	"network":        "слишком много запросов разом от одного человека или адреса",
	"outbound":       "слишком много вызовов к другим отделениям",
	"cache-sender":   "один отправитель занял свою долю кэша",
	"cache-domain":   "одно чужое отделение заняло свою долю кэша",
	"cache-remote":   "чужие отделения заняли свою долю кэша",
	"cache-total":    "кэш писем полон",
	"cache-physical": "кэш писем полон",
	"cache-busy":     "слишком много писем принималось сразу",
	"cache-memory":   "отделению не хватило памяти на приём",

	"office-signer-rate":                   "слишком много запросов от одного устройства",
	"office-nonces":                        "отделению не хватило памяти на подписанные запросы",
	"office-office-rate":                   "слишком много запросов от одного чужого отделения",
	"office-open-bodies":                   "слишком много регистраций разом из одной сети",
	"office-stream-opens":                  "одно устройство слишком часто открывает соединение",
	"office-uploads":                       "один человек начал слишком много отправок",
	"office-domain-letters":                "слишком много первых писем от одного чужого отделения",
	"office-domain-misses":                 "чужое отделение ищет адреса, которых нет",
	"office-writer-misses":                 "человек чужого отделения ищет адреса, которых нет",
	"office-new-domains":                   "слишком много новых чужих отделений за день",
	"office-descriptor-lookups":            "слишком много новых чужих отделений разом",
	"office-directory":                     "слишком много запросов справочника отделений из одной сети",
	"office-history-memory":                "отделению не хватило памяти на историю ключей",
	"office-decode":                        "запросы, которые дорого разбирать",
	"office-oldmail-share":                 "место для старой почты занято",
	"office-oldmail-hour":                  "слишком много старой почты одному человеку за час",
	"office-oldmail-role-hour":             "слишком много старой почты на служебные адреса за час",
	"office-oldmail-network-hour":          "слишком много старой почты одному человеку из одной сети",
	"office-oldmail-address-share":         "старая почта одного человека заняла свою долю места",
	"office-oldmail-network-share":         "старая почта из одной сети заняла свою долю места",
	"office-oldmail-network-address-share": "старая почта одному человеку из одной сети заняла свою долю места",
}

func nameOfLimit(limit string) string {
	if n, ok := limitNames[limit]; ok {
		return n
	}
	return "предел отделения " + strings.TrimPrefix(limit, "office-")
}

// wholePercent writes a use so that it is never better than the truth.
func wholePercent(p float64) string { return fmt.Sprintf("%d%%", int(math.Ceil(p))) }

// ahead writes about how long something is off.
func ahead(weeks int) string {
	if weeks < 9 {
		return count(weeks, "неделю", "недели", "недель")
	}
	return count(int(math.Round(float64(weeks)*7/30.4)), "месяц", "месяца", "месяцев")
}

// reviewLine is what the weekly letter says about one post office of others.
func (w *writer) reviewLine(r reviewed) string {
	switch {
	case r.Days == 0:
		return r.Office + " в порядке"
	default:
		return fmt.Sprintf("%s не проходит проверку %s подряд (%s)", r.Office, days(r.Days), strings.Join(sortedChecks(r.Failing), ", "))
	}
}

// review is the letter about a post office of others that failed the same
// check for reviewDays days in a row.
func (w *writer) review(now time.Time, r reviewed) Letter {
	var b strings.Builder
	fmt.Fprintf(&b, "Отделение %s из справочника %s подряд не проходит одну и ту же проверку:\n", r.Office, days(reviewDays))
	for _, id := range sortedChecks(r.Failing) {
		if f := r.Failing[id]; f.Days >= reviewDays {
			fmt.Fprintf(&b, "- %s: %s\n", id, f.Detail)
		}
	}
	fmt.Fprintf(&b, "\nПосмотреть самому: dearpost-conformance -domain %s\n", r.Office)
	b.WriteString("\nЯ только смотрю. Справочник не меняется, люди ничего не видят: что делать, решаете вы. Сначала стоит написать тому, кто ведёт отделение.\n")
	return Letter{Kind: kindReview, Subject: subjectName + "отделение " + r.Office + " " + days(reviewDays) + " подряд не проходит проверку", Body: b.String(), At: now}
}

func (w *writer) test(now time.Time, server string) Letter {
	return Letter{Kind: kindTest, Subject: subjectName + "проверка писем наблюдателя", At: now,
		Body: "Наблюдатель на " + server + " умеет писать. Больше ничего не случилось.\n"}
}

// tooLate is added to a letter that waited for the mail to work.
func (w *writer) tooLate(l Letter) string {
	return "\nПисьмо написано " + w.at(l.At) + ": раньше его не удалось отправить.\n"
}

// What the checks saw, for the letters.

func seenStatus(what string, status int) string {
	return fmt.Sprintf("%s: ответ %d", what, status)
}
func seenError(what string, err error) string { return what + ": " + plainError(err) }
func seenCertificate(host string, left time.Duration, end string) string {
	if left <= 0 {
		return fmt.Sprintf("%s: сертификат кончился %s", host, end)
	}
	return fmt.Sprintf("%s: сертификату осталось %s, до %s", host, days(int(left/(24*time.Hour))), end)
}
func seenKey(domain string) string {
	return domain + ": отделение показывает не тот ключ, что в справочнике"
}
func seenAPI(domain, api string) string {
	return domain + ": отделение называет другой адрес своего сервера: " + api
}
func seenHeadAge(log string, age time.Duration) string {
	return fmt.Sprintf("%s: последняя запись сделана %s назад, а должна каждый час", log, lasting(age))
}
func seenNoWitness(log string) string {
	return log + ": последнюю запись не подписал свидетель"
}
func seenDirectoryStale(left time.Duration, late []string) string {
	s := "справочник устарел, и приложения не показывают его при регистрации"
	if left > 0 {
		s = inDays(left) + " справочник устареет, и приложения перестанут показывать его при регистрации"
	}
	return s + ": " + strings.Join(late, ", ")
}
func seenNotConfirmed(domain string, ago time.Duration) string {
	return "отделение " + domain + " не подтверждает его уже " + days(int(ago/(24*time.Hour)))
}
func seenNeverConfirmed(domain string) string {
	return "отделение " + domain + " ещё ни разу его не подтвердило"
}
func seenDirectoryEnds(left time.Duration, end string) string {
	if left <= 0 {
		return "срок действия справочника кончился " + end + ": его нужно подписать заново"
	}
	return "срок действия справочника кончается " + end + ", " + inDays(left) + ": его нужно подписать заново"
}
func inDays(left time.Duration) string {
	if n := int(left / (24 * time.Hour)); n > 0 {
		return "через " + days(n)
	}
	return "меньше чем через день"
}
func seenDisk(path string, used int, inodes bool) string {
	if inodes {
		return fmt.Sprintf("%s: занято %d%% записей о файлах (inodes)", path, used)
	}
	return fmt.Sprintf("%s: занято %d%%", path, used)
}
func seenMemory(free int, mb uint64) string {
	return fmt.Sprintf("свободно %d%% памяти, %d МБ", free, mb)
}
func seenClock(d time.Duration) string {
	if d > 0 {
		return "спешат на " + seconds(d)
	}
	return "отстают на " + seconds(-d)
}
func seconds(d time.Duration) string {
	if d >= time.Minute {
		return lasting(d)
	}
	return count(int(d/time.Second), "секунду", "секунды", "секунд")
}
func seenNotRunning(name, status string) string { return name + ": " + status }
func seenRestart(name string, times int, memory bool) string {
	s := fmt.Sprintf("%s: сам перезапустился, %s", name, count(times, "раз", "раза", "раз"))
	if memory {
		s += ", не хватило памяти"
	}
	return s
}
func seenErrors(n, all int) string {
	return fmt.Sprintf("за пять минут ошибкой сервера кончились %d из %s", n, count(all, "ответа", "ответов", "ответов"))
}
func seenCache(p int) string { return fmt.Sprintf("занято %d%%", p) }
func seenStreams(n, limit int) string {
	return fmt.Sprintf("открыто %d из %d, это %d%%", n, limit, n*100/limit)
}
func seenWeekAgo(percent float64) string {
	return ", неделю назад было " + wholePercent(percent)
}
func seenKilled(times int) string {
	return fmt.Sprintf("ядро остановило программу, которой не хватило памяти, %s", count(times, "раз", "раза", "раз"))
}
func seenTracked(n, most int) string {
	return fmt.Sprintf("ядро помнит %d соединений из %d, это %d%%", n, most, n*100/most)
}
func seenConnections(n, most int) string {
	return fmt.Sprintf("веб-сервер держит %d соединений из %d, это %d%%", n, most, n*100/most)
}
func seenBoxMemory(name string, mb, most uint64) string {
	return fmt.Sprintf("%s: занято %d МБ из %d, это %d%%", name, mb, most, mb*100/most)
}
func seenWriting(p int) string {
	return fmt.Sprintf("база занята записью %d%% времени", p)
}

// seenRefused says how often a limit refused within ten minutes, and what
// it looks like; from is from how many networks, 0 if that is not known.
func seenRefused(limit string, n, from int) string {
	s := fmt.Sprintf("%s, за десять минут %s", nameOfLimit(limit), count(n, "отказ", "отказа", "отказов"))
	switch {
	case limit == "firewall-out" || from == 0:
	case from <= 3:
		s += fmt.Sprintf(" из %s, похоже на натиск", count(from, "сети", "сетей", "сетей"))
	default:
		s += fmt.Sprintf(" из %s, похоже на рост или на натиск со многих сторон", count(from, "сети", "сетей", "сетей"))
	}
	return s
}
func seenWriter(d time.Duration) string {
	return "самые долгие записи ждут " + seconds(d.Round(time.Second))
}
func seenReturns(d time.Duration) string { return "самый старый ждёт " + lasting(d) }
func seenOldEpoch(d time.Duration) string {
	return "новой записи нет уже " + lasting(d)
}
func seenKTTrouble(names []string) string {
	return "отделение само сообщает о неполадке: " + strings.Join(names, ", ")
}
func seenQueue(n int) string {
	return "в очереди " + count(n, "письмо", "письма", "писем")
}
func seenQueueAge(d time.Duration) string {
	return "письмо для отделения ждёт " + lasting(d)
}
func seenBackup(d time.Duration) string { return "последней копии " + lasting(d) }
func seenSignals(failed, sent int) string {
	return fmt.Sprintf("за десять минут не ушло %d, ушло %d", failed, sent)
}
func seenOutside(n, of int) string {
	return fmt.Sprintf("не отвечают %d из %d посторонних сайтов", n, of)
}

const (
	seenNoBackup    = "копий ещё не было"
	seenNoContainer = "такого контейнера нет"
	seenNoFacts     = "нет свежих сведений о контейнерах, почте и копиях"
	seenBadAnswer   = "непонятный ответ"
	seenLost        = "письмо принято, но не пришло"
	seenSilentPeer  = "не приходит за новостями"
	seenStandstill  = "его проверки стоят"
	seenPushKey     = "шлюз подписан не тем ключом, который знают приложения"
	seenNoSTARTTLS  = "нет шифрования (STARTTLS)"
	seenStalledLog  = "свидетель журнала не получает от него изменений"
	seenNoQueue     = "Postfix не отвечает"
	seenNoFirewall  = "правил нет в ядре"
	probeAddress    = "проверочный адрес"
)

func seenLeg(from, what string) string { return "письмо с " + from + ": " + what }

// plainError says in a few words why a request failed.
func plainError(err error) string {
	var (
		dns     *net.DNSError
		verify  *tls.CertificateVerificationError
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
		invalid x509.CertificateInvalidError
		timeout net.Error
		api     *client.APIError
	)
	switch {
	case errors.As(err, &api) && api.Status > 0:
		return fmt.Sprintf("ответ %d", api.Status)
	case errors.As(err, &dns) && dns.IsNotFound:
		return "имени " + dns.Name + " нет в DNS"
	case errors.As(err, &dns):
		return "DNS не отвечает на вопрос о " + dns.Name
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "сертификат просрочен"
	case errors.As(err, &host):
		return "сертификат выдан другому имени"
	case errors.As(err, &unknown), errors.As(err, &verify):
		return "сертификат не проходит проверку"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "соединение не принимают"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "нет ответа"
	case errors.Is(err, syscall.ECONNRESET), strings.Contains(err.Error(), "EOF"):
		return "соединение оборвалось"
	}
	return err.Error()
}
