package watch

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const smallConfig = `{"server": "one", "state_dir": "/var/lib/x", "outside": ["https://a.example/", "https://b.example/"],
 "servers": [{"name": "one", "sites": ["https://one.example/"]}, {"name": "two", "sites": ["https://two.example/"]}],
 "mail": {"addresses": "/etc/x/mail.json"}%s}`

func TestParse(t *testing.T) {
	c, err := Parse(fmt.Appendf(nil, smallConfig, `, "limits": {"disk_percent": 70}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Every != Duration(time.Minute) || c.Mail.Sendmail != "/usr/sbin/sendmail" || c.Mail.Weekly != (Weekly{"monday", "09:00"}) || c.Limits.DiskPercent != 70 || c.Limits.CertificateDays != 14 {
		t.Fatalf("%+v %+v", c, c.Mail)
	}
	// A field of older configurations that nothing reads any more.
	if _, err := Parse(fmt.Appendf(nil, smallConfig, `, "directory": {"url": "https://one.example/v0/directory", "server": "one", "keys": "/k", "max_age": "336h"}`)); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		strings.Replace(smallConfig, `"mail"`, `"male"`, 1):                                                     "unknown field",
		strings.Replace(smallConfig, `"server": "one"`, `"server": "three"`, 1):                                 `"three" is none of servers`,
		strings.Replace(smallConfig, `, "https://b.example/"`, "", 1):                                           "two independent hosts",
		strings.Replace(smallConfig, `https://one.example/`, "http://one.example/", 1):                          "not an https URL",
		strings.Replace(smallConfig, `"mail": {"addresses": "/etc/x/mail.json"}`, `"every":"1m"`, 1):            "needs mail, or serve",
		strings.Replace(smallConfig, "%s", `, "every": "1s"%s`, 1):                                              "at least 20s",
		strings.Replace(smallConfig, "%s", `, "letters": "/x", "letters_every": "2m"%s`, 1):                     "at least 6m",
		strings.Replace(smallConfig, "%s", `, "peer": {"name": "one", "url": "https://x", "secret": "s"}%s`, 1): "another server",
		strings.Replace(smallConfig, "%s", `, "time_zone": "Mars/Base"%s`, 1):                                   "time_zone",
		strings.Replace(smallConfig, `mail.json"`, `mail.json", "weekly": {"day": "someday"}`, 1):               "not a day of the week",
	} {
		if _, err := Parse(fmt.Appendf(nil, text, "")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

// socket answers at a unix socket like Docker and the office's metrics do.
func socket(t *testing.T, h http.HandlerFunc) string {
	dir, err := os.MkdirTemp("", "w") // short: a socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); os.RemoveAll(dir) })
	return p
}

// The helper that runs as root only reads, and gives away nothing but
// figures.
func TestFacts(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	log := "\x01\x00\x00\x00\x00\x00\x00\x10" + `time=` + now.Add(-12*time.Minute).Format(time.RFC3339) + ` level=INFO msg="push gateway" sent=9 failed=0 breaker_open=0` + "\n" +
		"\x01\x00\x00\x00\x00\x00\x00\x10" + `time=` + now.Add(-2*time.Minute).Format(time.RFC3339) + ` level=INFO msg="push gateway" sent=4 failed=7 breaker_open=2` + "\n" +
		"\x01\x00\x00\x00\x00\x00\x00\x10" + `time=` + now.Format(time.RFC3339) + ` level=INFO msg="something else" sent=99` + "\n"
	docker := socket(t, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		switch r.URL.Path {
		case "/containers/office/json":
			io.WriteString(rw, `{"Id":"0123456789abcdef","RestartCount":2,"State":{"Status":"running","Running":true,"OOMKilled":true},"Config":{"Env":["SECRET=x"]}}`)
		case "/containers/dns/json":
			io.WriteString(rw, `{"Id":"ff","RestartCount":0,"State":{"Status":"restarting","Running":true}}`)
		case "/containers/push/logs":
			io.WriteString(rw, log)
		default:
			http.NotFound(rw, r)
		}
	})
	dir := t.TempDir()
	queue := filepath.Join(dir, "postqueue")
	os.WriteFile(queue, []byte(`#!/bin/sh
[ "$1" = -j ] || exit 1
echo '{"queue_name":"deferred","queue_id":"A","arrival_time":`+fmt.Sprint(now.Add(-3*time.Hour).Unix())+`,"sender":"a@x.example","recipients":[{"address":"b@elsewhere.example"}]}'
echo '{"queue_name":"deferred","queue_id":"B","arrival_time":`+fmt.Sprint(now.Add(-2*time.Hour).Unix())+`,"sender":"a@x.example","recipients":[{"address":"b@One.example","delay_reason":"refused"}]}'
`), 0o700)
	backup := filepath.Join(dir, "pushed")
	os.WriteFile(backup, fmt.Appendln(nil, now.Add(-5*time.Hour).Unix()), 0o600)
	cfg := &Facts{Docker: docker, Containers: []string{"office", "dns", "missing"}, PushGateway: "push", Postqueue: queue, QueueDomains: []string{"one.example"}, Backup: backup}
	f, err := (&helper{cfg: cfg, docker: dockerClient(docker)}).collect(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if want := []ContainerFact{{Name: "office", ID: "0123456789ab", Status: "running", Running: true, Restarts: 2, OutOfMemory: true}, {Name: "dns", ID: "ff", Status: "restarting"}}; !slices.Equal(f.Containers, want) {
		t.Errorf("containers %+v", f.Containers)
	}
	if f.Queue == nil || f.Queue.Messages != 2 || !f.Queue.OldestOurs.Equal(now.Add(-2*time.Hour)) {
		t.Errorf("queue %+v", f.Queue)
	}
	if !f.Backup.Equal(now.Add(-5 * time.Hour)) {
		t.Errorf("backup %s", f.Backup)
	}
	if f.Push == nil || f.Push.Sent != 4 || f.Push.Failed != 9 {
		t.Errorf("push %+v", f.Push)
	}

	// Without Docker and Postfix it says so and goes on.
	cfg.Docker, cfg.Postqueue = filepath.Join(dir, "nothing"), filepath.Join(dir, "nothing")
	f, err = (&helper{cfg: cfg, docker: dockerClient(cfg.Docker)}).collect(context.Background(), now)
	if err == nil || f.DockerError == "" || f.Queue != nil || f.Backup.IsZero() {
		t.Errorf("%+v %v", f, err)
	}
}

// insideWorld is a watcher that only looks at its own server.
type insideWorld struct {
	*Watcher
	at  time.Time
	dir string
}

func newInside(t *testing.T, change func(*Config)) *insideWorld {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "mail.json"), []byte(`{"from":"a@one.example","to":["b@one.example"]}`), 0o600)
	c, err := Parse(fmt.Appendf(nil, smallConfig, ""))
	if err != nil {
		t.Fatal(err)
	}
	c.StateDir, c.Mail.Addresses, c.Inside = dir, filepath.Join(dir, "mail.json"), &Inside{}
	change(c)
	w, err := New(c, discard)
	if err != nil {
		t.Fatal(err)
	}
	x := &insideWorld{w, time.Unix(1_800_000_000, 0), dir}
	w.now = func() time.Time { return x.at }
	return x
}

func (x *insideWorld) want(t *testing.T, check string, o Outcome, detail string) {
	t.Helper()
	for _, r := range x.lookInside(context.Background()) {
		if r.Check == check && r.Server == "one" {
			if r.Outcome != o || !strings.Contains(r.Detail, detail) {
				t.Errorf("%s: %v %q, want %v %q", check, r.Outcome, r.Detail, o, detail)
			}
			return
		}
	}
	t.Errorf("%s: no result", check)
}

func TestWhatTheHelperFound(t *testing.T) {
	x := newInside(t, func(c *Config) {
		c.Inside = &Inside{Facts: filepath.Join(c.StateDir, "facts.json"), Containers: []string{"office"}, Queue: true, Backup: true}
	})
	put := func(f FactsReport) {
		f.Time = x.at
		saveFile(x.cfg.Inside.Facts, mustJSON(t, f), 0o600)
	}
	good := func() FactsReport {
		return FactsReport{Containers: []ContainerFact{{Name: "office", ID: "a", Status: "running", Running: true}}, Queue: &QueueFact{}, Backup: x.at.Add(-20 * time.Hour)}
	}
	x.want(t, checkFacts, Fail, "")
	x.want(t, checkBackup, Unknown, "") // one problem, not five
	put(good())
	for _, c := range []string{checkFacts, checkContainer, checkRestarts, checkQueue, checkBackup} {
		x.want(t, c, OK, "")
	}
	f := good()
	f.Containers[0].Restarts = 1
	put(f)
	x.want(t, checkRestarts, Fail, "office")
	x.want(t, checkRestarts, Fail, "office") // until it has run for a while
	x.at = x.at.Add(11 * time.Minute)
	put(f)
	x.want(t, checkRestarts, OK, "")
	f.Containers[0].ID, f.Containers[0].Restarts = "b", 0 // an update
	put(f)
	x.want(t, checkRestarts, OK, "")
	f.Containers = nil
	put(f)
	x.want(t, checkContainer, Fail, "office")
	f = good()
	f.Queue.OldestOurs, f.Queue.Messages = x.at.Add(-90*time.Minute), 3
	f.Backup = x.at.Add(-50 * time.Hour)
	f.Push = &PushFact{At: x.at, Sent: 2, Failed: 40}
	put(f)
	x.want(t, checkQueue, Fail, "1 час 30 минут")
	x.want(t, checkBackup, Fail, "2 дня 2 часа")
	x.want(t, checkSignals, Fail, "40")
	f.Queue = nil
	put(f)
	x.want(t, checkQueue, Fail, "")
	x.at = x.at.Add(10 * time.Minute)
	x.want(t, checkFacts, Fail, "") // the helper has stopped
}

func TestMetrics(t *testing.T) {
	m := map[string]float64{}
	down := false
	addr := socket(t, func(rw http.ResponseWriter, r *http.Request) {
		if down || r.URL.Path != "/metrics" {
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		for k, v := range m {
			fmt.Fprintf(rw, "# HELP x y\n%s %g\n", k, v)
		}
	})
	x := newInside(t, func(c *Config) { c.Inside = &Inside{Metrics: "unix:" + addr}; c.Limits.Streams = 1000 })
	ok, bad := `dearpost_http_requests_total{route="a",status="2xx"}`, `dearpost_http_requests_total{route="a",status="5xx"}`
	calm := func() {
		clear(m)
		m[ok], m[bad], m["dearpost_cache_capacity_bytes"], m["dearpost_kt_published_epoch"] = 1000, 500, 100, 7
	}
	calm()
	all := []string{checkMetrics, checkErrors, checkCache, checkStreams, checkWriter, checkReturns, checkLog}
	for _, c := range all {
		x.want(t, c, OK, "") // errors of before the watcher began say nothing
	}
	step := func(d time.Duration) { x.at = x.at.Add(d) }
	step(time.Minute)
	m[ok], m[bad] = 1100, 519
	x.want(t, checkErrors, OK, "")
	step(time.Minute)
	m[bad] = 521
	x.want(t, checkErrors, Fail, "21")
	step(3 * time.Minute)
	m[ok] = 1150
	x.want(t, checkErrors, Fail, "")
	step(6 * time.Minute)
	x.want(t, checkErrors, OK, "")
	m[ok], m[bad] = 5, 0 // a restart
	x.want(t, checkErrors, OK, "")
	m["dearpost_cache_used_bytes"], m["dearpost_cache_held_bytes"] = 50, 19
	x.want(t, checkCache, OK, "")
	m["dearpost_cache_held_bytes"] = 20
	x.want(t, checkCache, Fail, "70")
	m["dearpost_streams_open"] = 699
	x.want(t, checkStreams, OK, "")
	m["dearpost_streams_open"] = 700
	x.want(t, checkStreams, Fail, "700 из 1000")
	m["dearpost_writer_p999_seconds"] = 6
	x.want(t, checkWriter, Fail, "")
	m["dearpost_returns_oldest_pending_seconds"] = 49 * 3600
	x.want(t, checkReturns, Fail, "2 дня 1 час")
	calm()
	step(80 * time.Minute)
	x.want(t, checkLog, Fail, "")
	m["dearpost_kt_published_epoch"] = 8
	x.want(t, checkLog, OK, "")
	m["dearpost_kt_behind"] = 1
	x.want(t, checkLog, Fail, "dearpost_kt_behind")
	down = true
	x.want(t, checkMetrics, Fail, "503")
	x.want(t, checkCache, Unknown, "")
	x.want(t, checkStreams, Unknown, "")
}

// The disk of this machine has blocks and inodes.
func TestDiskUsage(t *testing.T) {
	u, err := diskUsage(t.TempDir())
	if err != nil || u.Blocks <= 0 || u.Blocks > 100 || u.Inodes < 0 || u.Inodes > 100 {
		t.Fatalf("%+v %v", u, err)
	}
	// One disk by two paths is one line of a letter.
	x := newInside(t, func(c *Config) { c.Inside = &Inside{Disks: []string{"/a", "/b", "/c"}} })
	x.usage = func(p string) (usage, error) {
		return usage{Blocks: 90, Device: map[string]uint64{"/a": 1, "/b": 1, "/c": 2}[p]}, nil
	}
	x.want(t, checkDisk, Fail, "/a: занято 90%; /c: занято 90%")
}

func TestMailAddresses(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mail.json")
	for text, good := range map[string]bool{
		`{"from":"a@x.example","to":["b@x.example"]}`:           true,
		`{"from":"a@x.example","to":[]}`:                        false,
		`{"from":"a@x.example","to":["-oQ/tmp@x.example"]}`:     false,
		`{"from":"A <a@x.example>","to":["b@x.example"]}`:       false,
		`{"from":"a@x.example","to":["b@x.example\nBcc: c@x"]}`: false,
		`{"from":"a@x.example\r\nX: y","to":["b@x.example"]}`:   false,
	} {
		os.WriteFile(p, []byte(text), 0o600)
		if _, err := newMailer(&Mail{Addresses: p}, "one"); (err == nil) != good {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// A watcher cut off while it sent: a problem is told again, the weekly
// letter is not.
func TestCutOffWhileSending(t *testing.T) {
	x := newInside(t, func(c *Config) {
		c.Mail.Sendmail = filepath.Join(c.StateDir, "sendmail")
		os.WriteFile(c.Mail.Sendmail, []byte("#!/bin/sh\ncat >>"+c.StateDir+"/out\n"), 0o700)
	})
	x.st.Outbox = []Letter{{Kind: kindWeek, Subject: "week", Body: "w\n", At: x.at, Trying: true}}
	x.sendOutbox(context.Background())
	if _, err := os.Stat(x.dir + "/out"); err == nil || len(x.st.Outbox) != 0 {
		t.Fatal("the weekly letter went twice")
	}
	x.st.Outbox = []Letter{{Kind: "alarm", Subject: "alarm", Body: "a\n", At: x.at, Trying: true}}
	x.sendOutbox(context.Background())
	if data, err := os.ReadFile(x.dir + "/out"); err != nil || len(x.st.Outbox) != 0 || !strings.Contains(string(data), "\n\na\n") {
		t.Fatalf("%s %v", data, err)
	}
}

var discard = slog.New(slog.DiscardHandler)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// smtpServer is an MX that offers STARTTLS or does not.
func smtpServer(t *testing.T, cert *tls.Certificate) (port string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(c, "220 mx ESMTP\r\n")
			for r := bufio.NewReader(c); ; {
				line, err := r.ReadString('\n')
				if err != nil {
					break
				}
				switch word := strings.ToUpper(strings.TrimSpace(line)); {
				case strings.HasPrefix(word, "EHLO") && cert != nil:
					fmt.Fprint(c, "250-mx\r\n250 STARTTLS\r\n")
				case word == "STARTTLS":
					fmt.Fprint(c, "220 go\r\n")
					s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
					c, r = s, bufio.NewReader(s)
				case word == "QUIT":
					fmt.Fprint(c, "221 bye\r\n")
				case strings.HasPrefix(word, "EHLO"):
					fmt.Fprint(c, "250 mx\r\n")
				default: // no letter is ever begun
					t.Errorf("the MX was told %q", line)
				}
			}
			c.Close()
		}
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port
}

func TestOldEmailIsTaken(t *testing.T) {
	x := newInside(t, func(c *Config) { c.Servers[1].Mail = []string{"a.example", "b.example"} })
	x.at = time.Now()
	asked := 0
	x.mx = func(_ context.Context, name string) ([]*net.MX, error) {
		asked++
		return []*net.MX{{Host: "localhost."}}, nil
	}
	want := func(o Outcome, detail string) {
		t.Helper()
		rs := x.checkMail(context.Background(), x.at)
		if len(rs) != 1 || rs[0].Server != "two" || rs[0].Outcome != o || !strings.Contains(rs[0].Detail, detail) || strings.Count(rs[0].Detail, "localhost") > 1 {
			t.Errorf("%+v, want %v %q", rs, o, detail)
		}
	}
	cert, _ := testCertificate(t, "localhost")
	x.smtpPort = smtpServer(t, &cert)
	want(OK, "")
	if asked != 2 {
		t.Errorf("%d domains asked for", asked)
	}
	x.at = x.at.Add(80 * 24 * time.Hour)
	want(Fail, "localhost")
	x.smtpPort = smtpServer(t, nil)
	want(Fail, "STARTTLS")
	x.smtpPort = "1"
	want(Fail, "localhost")
	x.mx = func(context.Context, string) ([]*net.MX, error) { return nil, nil }
	want(Fail, "a.example")
}
