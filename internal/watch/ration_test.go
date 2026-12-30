package watch

import (
	"context"
	"fmt"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// storm breaks and mends a check of every kind in turn, each long enough
// to be told, for so many minutes.
func (p *pair) storm(minutes int) {
	checks := []string{checkSite, checkOffice, checkDisk, checkBackup}
	for i := range minutes / 10 {
		c, s := checks[i%len(checks)], "one"
		p.broken[key(c, s)] = Result{Check: c, Server: s, Outcome: Fail, Detail: fmt.Sprintf("в %d раз", i), Certain: true}
		p.minutes(5)
		p.mend(c, s)
		p.minutes(5)
	}
}

// However much comes and goes, the owner gets a few letters an hour, and
// what did not fit is in the next one: nothing is left out.
func TestLettersPerHour(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	p.minutes(10)
	p.storm(6 * 60)
	p.minutes(3 * 60)
	ls := p.letters()
	for i, l := range ls {
		n := 1
		for _, m := range ls[:i] {
			if l.At.Sub(m.At) < time.Hour {
				n++
			}
		}
		if n > lettersPerHour+newsPerHour {
			t.Fatalf("%d letters within an hour:\n%s", n, show(ls))
		}
	}
	all := show(ls)
	for _, c := range []string{checkSite, checkOffice, checkDisk, checkBackup} {
		if want := nowText(Problem{Check: c, Server: "one"}); !strings.Contains(all, want) {
			t.Errorf("nothing about %q", want)
		}
	}
	if last := ls[len(ls)-1]; last.Kind != kindWell {
		t.Errorf("the last letter is not that all is well:\n%s", show(ls[len(ls)-1:]))
	}
	if st := p.one.st; len(st.Over)+len(st.Late)+len(st.Told) != 0 {
		t.Errorf("left untold: %v %v %v", st.Over, st.Late, st.Told)
	}
}

// spent makes the hour's letters used up, as after a storm of problems.
func (p *pair) spent(n int) {
	for i := range n {
		p.one.st.Written = append(p.one.st.Written, p.now.Add(-time.Duration(i)*time.Minute))
	}
}

// A problem that no letter of the hour named is told at once all the same,
// also after a restart of the watcher.
func TestNewProblemIsNotHeldBack(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	p.minutes(10)
	p.spent(lettersPerHour)
	p.restart("one")
	p.fail(checkServer, "two", "нет ответа")
	p.minutes(6)
	if l := p.one1("a server that is down"); l.Kind != kindAlarm {
		t.Fatal(show([]Letter{l}))
	}
}

// What began and ended while no more letters were due is told in the next.
func TestProblemPutOffIsTold(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	p.minutes(10)
	p.spent(lettersPerHour + newsPerHour)
	p.fail(checkServer, "two", "нет ответа")
	p.minutes(10)
	p.mend(checkServer, "two")
	p.minutes(10)
	p.none("the hour's letters are used up")
	p.minutes(60)
	l := p.one1("an hour later")
	if l.Kind != kindLate || !strings.Contains(l.Body, "за последний час писем и так было много") || !strings.Contains(l.Body, "Сервер two не отвечал") {
		t.Fatal(show([]Letter{l}))
	}
	// And one that lasts, as an alarm.
	p.spent(lettersPerHour + newsPerHour)
	p.fail(checkServer, "two", "нет ответа")
	p.minutes(30)
	p.none("the hour's letters are used up again")
	p.minutes(40)
	if l := p.one1("an hour later"); l.Kind != kindAlarm {
		t.Fatal(show([]Letter{l}))
	}
}

// A clock that was ahead and is right again keeps no letter back.
func TestLettersAfterAWrongClock(t *testing.T) {
	p := newPair(t, "2026-12-24 12:00")
	p.minutes(10)
	for range lettersPerHour + newsPerHour {
		p.one.st.Written = append(p.one.st.Written, p.now.Add(48*time.Hour))
	}
	p.fail(checkServer, "two", "нет ответа")
	p.minutes(6)
	p.one1("a server that is down")
}

// Letters that waited for the mail go in one email once it works, the
// weekly letter by itself; until then all of them are kept.
func TestWaitingLettersGoTogether(t *testing.T) {
	x := newInside(t, func(c *Config) {
		c.Mail.Sendmail = filepath.Join(c.StateDir, "sendmail")
		os.WriteFile(c.Mail.Sendmail, []byte("#!/bin/sh\ntest -e "+c.StateDir+"/works || exit 1\ncat >"+c.StateDir+"/out.$$\n"), 0o700)
	})
	x.st.Outbox = []Letter{
		{Kind: kindWell, Subject: subjectName + "well", Body: "first\n", At: x.at},
		{Kind: kindWeek, Subject: subjectName + "week", Body: "of the week\n", At: x.at},
		{Kind: kindLate, Subject: subjectName + "late", Body: "second\n", At: x.at},
		{Kind: kindAlarm, Subject: subjectName + "alarm", Body: "newest\n", At: x.at},
	}
	x.sendOutbox(context.Background())
	if n := len(x.st.Outbox); n != 4 || x.st.Outbox[0].Tries != 1 {
		t.Fatalf("%d letters kept while the mail does not work: %+v", n, x.st.Outbox)
	}
	for _, l := range x.st.Outbox {
		if l.Trying {
			t.Errorf("%s is still marked as being sent", l.Subject)
		}
	}
	os.WriteFile(x.dir+"/works", nil, 0o600)
	x.st.Outbox[0].Next = time.Time{}
	x.sendOutbox(context.Background())
	if len(x.st.Outbox) != 0 {
		t.Fatalf("left: %+v", x.st.Outbox)
	}
	files, _ := filepath.Glob(x.dir + "/out.*")
	if len(files) != 2 {
		t.Fatalf("%d emails, want 2", len(files))
	}
	var together string
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if s := string(data); !strings.Contains(s, "of the week") {
			together = s
		}
	}
	if !strings.Contains(together, "\nSubject: "+mime.BEncoding.Encode("utf-8", subjectName+"alarm (и ещё 2 письма)")+"\n") {
		t.Errorf("the subject does not say that there is more:\n%s", together)
	}
	newest, first, second := strings.Index(together, "newest"), strings.Index(together, "first"), strings.Index(together, "second")
	if newest < 0 || first < newest || second < first {
		t.Errorf("the letters are not all in one, the newest first:\n%s", together)
	}
}
