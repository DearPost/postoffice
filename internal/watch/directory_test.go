package watch

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// The directory is fetched and judged as it is served: in time before it no
// longer counts as the newest, with the names of those who do not confirm
// it, and before its validity ends.
func TestDirectoryCheck(t *testing.T) {
	const day = 24 * time.Hour
	w := newWorld(t, "one.test")
	x := w.watcher("one", nil)
	keys, offices := map[string]*dearpost.SigningKey{}, map[string]dearpost.HybridPublicKey{}
	for _, d := range []string{"one.test", "two.test"} {
		k, err := dearpost.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[d], offices[d] = k, k.Public()
	}
	d, err := dearpost.ParseConfirmedDirectory(w.directory(offices))
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Unix(int64(d.Issued), 0)
	// serve answers with the directory as it was confirmed at these times
	// after it was issued.
	serve := func(times map[string]time.Duration) {
		t.Helper()
		var cs []dearpost.DirectoryConfirmation
		for domain, at := range times {
			c, err := dearpost.ConfirmDirectory(d.Directory, keys[domain], issued.Add(at))
			if err != nil {
				t.Fatal(err)
			}
			cs = append(cs, c)
		}
		w.offices["one.test"].set(func() {
			w.offices["one.test"].extra["/directory"] = serveBytes(confirmed(t, d.Bytes(), cs...))
		})
		x.dir.etag = "" // serveBytes has one ETag for everything
	}
	look := func(what string, at time.Duration, want string) {
		t.Helper()
		r := x.checkDirectory(context.Background(), issued.Add(at))
		if len(r) != 1 || r[0].Server != "one" || (r[0].Outcome == Fail) != (want != "") || r[0].Detail != want {
			t.Errorf("%s: %+v\nwant %q", what, r, want)
		}
	}
	date := func(at time.Duration) string { return x.desk.w.date(issued.Add(at)) }

	serve(nil)
	look("new, confirmed by nobody yet", time.Hour, "")
	look("the same, 16 days old", 16*day-time.Hour, "")
	look("nobody confirms", 17*day, "через 13 дней справочник устареет, и приложения перестанут показывать его при регистрации: отделение two.test ещё ни разу его не подтвердило, отделение one.test ещё ни разу его не подтвердило")
	serve(map[string]time.Duration{"one.test": 196 * day, "two.test": 190 * day})
	look("both confirm", 200*day, "")
	look("the same answer later", 207*day, "через 13 дней справочник устареет, и приложения перестанут показывать его при регистрации: отделение two.test не подтверждает его уже 17 дней")
	look("a day left", 219*day+time.Hour, "меньше чем через день справочник устареет, и приложения перестанут показывать его при регистрации: отделение two.test не подтверждает его уже 29 дней, отделение one.test не подтверждает его уже 23 дня")
	serve(map[string]time.Duration{"one.test": 196 * day})
	look("stale", 200*day, "справочник устарел, и приложения не показывают его при регистрации: отделение two.test ещё ни разу его не подтвердило")

	// Its validity ends, however well it is confirmed.
	serve(map[string]time.Duration{"one.test": 354 * day, "two.test": 354 * day})
	look("46 days left", 354*day, "")
	look("44 days left", 356*day, "срок действия справочника кончается "+date(400*day)+", через 44 дня: его нужно подписать заново")
	serve(map[string]time.Duration{"one.test": 395 * day, "two.test": 395 * day})
	look("4 days left", 396*day, "срок действия справочника кончается "+date(400*day)+", через 4 дня: его нужно подписать заново")
	look("ended, not modified", 401*day, "срок действия справочника кончился "+date(400*day)+": его нужно подписать заново")
	x.dir.etag = ""
	look("ended, fetched again", 401*day, "срок действия справочника кончился "+date(400*day)+": его нужно подписать заново")

	// It cannot be fetched, or is none.
	set := func(h http.Handler) {
		w.offices["one.test"].set(func() { w.offices["one.test"].extra["/directory"] = h })
		x.dir.etag = ""
	}
	set(http.NotFoundHandler())
	look("not there", time.Hour, "one.test: ответ 404")
	for _, c := range []struct {
		what string
		data []byte
	}{{"garbage", []byte("<html>")}, {"the signed file itself", d.Bytes()}} {
		set(serveBytes(c.data))
		if r := x.checkDirectory(context.Background(), issued.Add(time.Hour)); r[0].Outcome != Fail || !strings.HasPrefix(r[0].Detail, "one.test: ") {
			t.Errorf("%s: %+v", c.what, r)
		}
	}

	// What was fetched is there after a restart. A copy of an older
	// version has another form and is fetched again.
	if x.restart(); x.dir.get() == nil {
		t.Error("the directory is not kept")
	}
	if err := os.WriteFile(x.path(directoryFile), d.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if x.restart(); x.dir.get() != nil {
		t.Error("a file of an older version counts")
	}
	serve(nil)
	look("fetched again", time.Hour, "")
	if x.dir.get() == nil {
		t.Error("not held")
	}
}
