package watch

import (
	"context"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// two is a world with two post offices and the watcher of each.
type two struct {
	*world
	one, two *watched
	mute     map[string]bool
	standing []string // offices whose log stands still
}

// newTwo makes it. Others are post offices of somebody else in the same
// directory; one of them that is no host of the world does not answer.
func newTwo(t testing.TB, others ...string) *two {
	all := append([]string{"one.test", "two.test"}, others...)
	w := newWorld(t, slices.DeleteFunc(slices.Clone(all), func(d string) bool { return d == "gone.test" })...)
	keys := map[string]dearpost.HybridPublicKey{}
	for _, d := range all {
		if d == "gone.test" {
			k, err := dearpost.NewSigningKey()
			if err != nil {
				t.Fatal(err)
			}
			keys[d] = k.Public()
			continue
		}
		keys[d] = w.descriptor(d).DomainKey
	}
	w.offices["one.test"].extra["/directory"] = serveBytes(w.directory(keys))
	x := &two{world: w, mute: map[string]bool{}}
	x.pass(61 * time.Minute) // the first epoch that a witness cosigns
	x.one, x.two = w.watcher("one", nil), w.watcher("two", nil)
	x.one.register()
	return x
}

func serveBytes(data []byte) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("ETag", `"1"`)
		if r.Header.Get("If-None-Match") == `"1"` {
			rw.WriteHeader(http.StatusNotModified)
			return
		}
		rw.Write(data)
	})
}

// rounds lets n rounds pass, each a time apart.
func (x *two) rounds(n int, apart time.Duration) {
	for range n {
		x.pass(apart, x.standing...)
		if !x.mute["two"] {
			x.two.Round(context.Background())
		}
		if !x.mute["one"] {
			x.one.Round(context.Background())
		}
	}
}

func (x *two) minutes(n int) { x.rounds(n, time.Minute) }

var clockWords = regexp.MustCompile(`с \d\d:\d\d \d+ [а-я]+ до \d\d:\d\d \d+ [а-я]+|\d\d:\d\d \d+ [а-я]+|\d+ [а-я]+ с \d\d:\d\d до \d\d:\d\d|\d+ [а-я]+ в \d\d:\d\d`)
var lastingWords = regexp.MustCompile(`\d+ (минут[аыу]?|час(ов|а)?|дн(я|ей)|день)( \d+ (минут[аыу]?|час(ов|а)?))?|меньше минуты`)

// plain writes TIME and LONG for what depends on when the test runs.
func plain(s string) string {
	s = clockWords.ReplaceAllString(s, "TIME")
	return lastingWords.ReplaceAllString(s, "LONG")
}

func (x *two) want(what string, wants ...string) {
	x.t.Helper()
	got := x.one.mails()
	if len(got) != len(wants) {
		x.t.Fatalf("%s: %d letters, want %d:\n%s", what, len(got), len(wants), strings.Join(got, "\n=====\n"))
	}
	for i := range got {
		same(x.t.(*testing.T), plain(got[i]), wants[i])
	}
}

// The whole of it with two real post offices: one stops, its log stops, a
// disk fills, the mail fails and comes back, and the server that writes
// goes away and returns.
func TestTwoOffices(t *testing.T) {
	x := newTwo(t)
	x.minutes(12)
	x.want("while all is well")
	var out strings.Builder
	if !x.one.Look(context.Background(), &out) {
		t.Fatalf("not well:\n%s", out.String())
	}
	for _, c := range []string{"one          server       ok", "one          certificate  ok", "one          office       ok", "one          lookup       ok", "one          log          ok",
		"one          letters      ok", "one          directory    ok", "one          disk         ok", "one          clock        ok", "one          network      ok",
		"two          server       ok", "two          office       ok", "two          lookup       ok", "two          log          ok", "two          letters      ok", "two          watcher      ok"} {
		if !strings.Contains(out.String(), c+"\n") {
			t.Errorf("no %q in\n%s", c, out.String())
		}
	}

	// A post office stops. Its web server stays.
	o := x.offices["two.test"]
	o.set(func() { o.broken = true })
	x.minutes(2)
	x.want("two failures")
	x.minutes(1)
	x.want("three failures", `DearPost: отделение на two не работает

1. Отделение на two не работает, с TIME (LONG).
   Что видно: two.test: ответ 502
   Кто видит: one и two
   Куда смотреть: docker ps и docker logs --tail 50 контейнера отделения; если контейнер работает, то веб-сервер перед ним и DNS домена.

Если не пройдёт, напомню через LONG. Когда всё заработает, напишу.
`)
	x.minutes(40)
	x.want("before the first reminder")
	o.set(func() { o.broken = false })
	x.minutes(4)
	x.want("it works again", `DearPost: снова всё работает

Сбоев больше нет.

Что было:
- Отделение на two не работало: TIME, LONG.
  Что было видно: two.test: ответ 502
`)

	// Its log stops: nothing publishes a new epoch.
	o.halt()
	x.standing = []string{"two.test"}
	x.rounds(30, 4*time.Minute)
	x.want("the log stands", `DearPost: на two стоит журнал ключей

1. На two стоит журнал ключей, с TIME (LONG).
   Что видно: two.test: последняя запись сделана LONG назад, а должна каждый час
   Кто видит: one
   Куда смотреть: работает ли свидетель (отделение на другом сервере) и видят ли серверы друг друга; docker logs отделения, строки kt.

Если не пройдёт, напомню через LONG. Когда всё заработает, напишу.
`, `DearPost: всё ещё на two стоит журнал ключей

1. На two стоит журнал ключей, с TIME (LONG).
   Что видно: two.test: последняя запись сделана LONG назад, а должна каждый час
   Кто видит: one
   Куда смотреть: работает ли свидетель (отделение на другом сервере) и видят ли серверы друг друга; docker logs отделения, строки kt.

Если не пройдёт, напомню через LONG. Когда всё заработает, напишу.
`)
	o.start()
	x.standing = nil
	x.minutes(5)
	x.want("the log goes on", `DearPost: снова всё работает

Сбоев больше нет.

Что было:
- На two стоял журнал ключей: TIME, LONG.
  Что было видно: two.test: последняя запись сделана LONG назад, а должна каждый час
`)

	// The disk of the other server fills up; its own watcher sees it.
	x.two.full = 88
	x.minutes(4)
	x.want("a disk", `DearPost: на two кончается место на диске

1. На two кончается место на диске, с TIME (LONG).
   Что видно: /: занято 88%
   Кто видит: two
   Куда смотреть: df -h и df -i, затем du -xh --max-depth=2 / | sort -h | tail. Чаще всего это старые образы (docker image prune) и журналы.

Если не пройдёт, напомню через LONG. Когда всё заработает, напишу.
`)
	x.two.full = 40
	x.minutes(4)
	x.want("the disk has room", `DearPost: снова всё работает

Сбоев больше нет.

Что было:
- На two кончалось место на диске: TIME, LONG.
  Что было видно: /: занято 88%
`)

	// The mail fails while something else breaks: the letter waits.
	noMail := filepath.Join(x.one.base, "no-mail")
	if err := os.WriteFile(noMail, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	x.one.full = 96 // certain: told at once
	x.minutes(25)
	x.want("without mail")
	out.Reset()
	if ok, err := Status(x.one.cfg, &out, x.now()); ok || err != nil || !strings.Contains(out.String(), "a letter waits since ") {
		t.Fatalf("status: %v %v\n%s", ok, err, out.String())
	}
	x.one.restart() // the letter outlives a restart
	os.Remove(noMail)
	x.minutes(16)
	x.want("the mail works again", `DearPost: на one кончается место на диске

1. На one кончается место на диске, с TIME (LONG).
   Что видно: /: занято 96%
   Кто видит: one
   Куда смотреть: df -h и df -i, затем du -xh --max-depth=2 / | sort -h | tail. Чаще всего это старые образы (docker image prune) и журналы.

Если не пройдёт, напомню через LONG. Когда всё заработает, напишу.

Письмо написано TIME: раньше его не удалось отправить.
`)
	x.one.full = 40
	x.minutes(4)
	x.want("the fifth letter of the hour waits")
	x.rounds(15, 4*time.Minute)
	x.want("and comes within the hour", `DearPost: снова всё работает

Сбоев больше нет.

Что было:
- На one кончалось место на диске: TIME, LONG.
  Что было видно: /: занято 96%
`)

	// The server that writes goes away with its watcher.
	x.off("one.test", true)
	x.mute["one"] = true
	x.standing = []string{"one.test", "two.test"} // no witness, no cosigned head
	x.minutes(30)
	x.off("one.test", false)
	x.mute["one"], x.standing = false, nil
	x.one.restart()
	x.minutes(8)
	x.want("the server is back", `DearPost: сервер one не отвечал LONG, сейчас работает

Пишу только сейчас: раньше письмо было неоткуда послать. Это видел наблюдатель на two.

Что было:
- Сервер one не отвечал: TIME, LONG.
  Что было видно: one.test: соединение не принимают
`)

	// A restart that is meant is quiet.
	for _, y := range []*watched{x.one, x.two} {
		if _, err := Pause(y.cfg.StateDir, x.now(), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	o.set(func() { o.broken = true })
	x.minutes(14)
	x.want("in a pause")
	x.minutes(5)
	if got := x.one.mails(); len(got) != 1 || !strings.HasPrefix(got[0], "DearPost: отделение на two не работает\n") {
		t.Fatalf("a pause ends by itself after 15 minutes:\n%s", strings.Join(got, "\n"))
	}
}

// Nothing of the letters between the servers stays, and the stock of
// one-time prekeys is never used up.
func TestLettersLeaveNothing(t *testing.T) {
	x := newTwo(t)
	x.rounds(36, 5*time.Minute) // three hours: eighteen letters each way
	x.want("while all is well")
	for _, b := range x.one.letters.boxes {
		if items, err := b.c.Inbox(context.Background()); err != nil || len(items) != 0 {
			t.Fatalf("%s: %d items wait, %v", b.server, len(items), err)
		}
		st, err := b.c.PrekeyStatus(context.Background())
		if err != nil || st.OneTimeLeft < prekeysLow-1 {
			t.Fatalf("%s: %d one-time prekeys left, %v", b.server, st.OneTimeLeft, err)
		}
	}
	// A lost letter is noticed: the office takes it and never gives it out.
	o := x.offices["two.test"]
	o.set(func() {
		o.extra["/v0/inbox"] = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusInternalServerError) })
	})
	x.rounds(8, 4*time.Minute)
	got := x.one.mails()
	if len(got) != 1 || !strings.HasPrefix(got[0], "DearPost: письма не доходят до two\n") || !strings.Contains(got[0], "Что видно: письмо с one: ответ 500\n") {
		t.Fatalf("letters:\n%s", strings.Join(got, "\n"))
	}
	if strings.Contains(got[0], "harbour") {
		t.Fatal("a letter names the standing address")
	}
}

// Whoever does not know the secret learns nothing, not even that there is
// something.
func TestFindingsAreForThePeerOnly(t *testing.T) {
	x := newTwo(t)
	x.minutes(1)
	s := x.two.serveSecret
	ask := func(path, token string) int {
		req, _ := http.NewRequest(http.MethodGet, "https://two.test"+path, nil)
		if token != "" {
			req.Header.Set("Authorization", token)
		}
		resp, err := x.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := ask(s.path(), s.token()); got != http.StatusOK {
		t.Fatalf("with the secret: %d", got)
	}
	for _, token := range []string{"", "Bearer x", "Bearer " + testSecret} {
		if got := ask(s.path(), token); got != http.StatusNotFound {
			t.Errorf("with %q: %d", token, got)
		}
	}
	if strings.Contains(s.path()+s.token(), testSecret) {
		t.Error("the secret itself is shown")
	}
}

// Post offices of others in the directory are looked at once a day, and
// only looked at: one is good, one breaks the protocol, one does not
// answer. Ours are never judged.
func TestPostOfficesOfOthers(t *testing.T) {
	x := newTwo(t, "good.test", "breaks.test", "gone.test")
	x.one.cfg.Review = &Review{Skip: []string{"one.test", "two.test"}}
	x.one.restart()
	b := x.offices["breaks.test"]
	b.set(func() {
		b.extra["/.well-known/dearpost"] = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, "<html>welcome</html>") })
	})
	x.standing = []string{"breaks.test"} // its witness cannot read what it says either
	x.minutes(2)                         // the first brings the directory
	about := func() []string {
		return slices.DeleteFunc(x.one.mails(), func(m string) bool { return !strings.Contains(m, "справочник") })
	}
	if got := slices.Sorted(maps.Keys(x.one.st.Reviewed)); !slices.Equal(got, []string{"breaks.test", "gone.test", "good.test"}) {
		t.Fatalf("looked at %v", got)
	}
	if r := x.one.st.Reviewed["good.test"]; r.Days != 0 {
		t.Fatalf("good.test: %+v %+v", r, r.Failing["run"])
	}
	x.minutes(3)
	n := x.asked["good.test"]
	x.minutes(1)
	if x.asked["good.test"] > n+5 { // its witness asks too
		t.Error("looked at more than once a day")
	}
	x.rounds(1, 24*time.Hour)
	if got := about(); len(got) != 0 {
		t.Fatalf("on the second day:\n%s", strings.Join(got, "\n"))
	}
	x.rounds(1, 24*time.Hour)
	x.minutes(1)
	got := about()
	if len(got) != 1 {
		t.Fatalf("on the third day %d letters:\n%s", len(got), strings.Join(got, "\n"))
	}
	// Both in one email.
	gone, breaks, both := strings.Cut(got[0], "\n————————\n")
	if !both || !strings.HasPrefix(gone, "DearPost: отделение gone.test 3 дня подряд не проходит проверку (и ещё 1 письмо)\n") {
		t.Fatal(got[0])
	}
	same(t, plain(breaks), `Написано TIME: отделение breaks.test LONG подряд не проходит проверку

Отделение breaks.test из справочника LONG подряд не проходит одну и ту же проверку:
- discovery.descriptor: https://breaks.test/.well-known/dearpost?domain=breaks.test: Content-Type "text/html; charset=utf-8", not application/cbor

Посмотреть самому: dearpost-conformance -domain breaks.test

Я только смотрю. Справочник не меняется, люди ничего не видят: что делать, решаете вы. Сначала стоит написать тому, кто ведёт отделение.
`)
	// Ours fail the same way: that is an outage, never a judgement.
	o := x.offices["two.test"]
	o.set(func() { o.extra["/.well-known/dearpost"] = b.extra["/.well-known/dearpost"] })
	x.standing = []string{"one.test", "two.test", "good.test", "breaks.test"}
	x.rounds(4, 24*time.Hour)
	x.minutes(3)
	if got := x.one.mails(); slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, "Отделение two.test") }) || !slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, "отделение на two не работает") }) {
		t.Errorf("ours was judged, or its outage missed:\n%s", strings.Join(got, "\n"))
	}
	if x.one.st.Reviewed["two.test"] != nil || x.one.st.Reviewed["one.test"] != nil {
		t.Error("ours was reviewed")
	}
	for _, d := range []string{"good.test", "breaks.test"} {
		if len(x.writes[d]) != 0 {
			t.Errorf("%s was sent %v", d, x.writes[d])
		}
	}
}

// A listed post office that names no push gateway is told like a failed
// check: the directory asks for one.
func TestPostOfficeWithoutPushGateway(t *testing.T) {
	x := newTwo(t, "mute.test")
	x.one.cfg.Review = &Review{Skip: []string{"one.test", "two.test"}}
	x.one.restart()
	x.minutes(2)
	r := x.one.st.Reviewed["mute.test"]
	if r == nil || len(r.Failing) != 1 || r.Failing["push.gateway"] == nil {
		t.Fatalf("%+v", r)
	}
}
