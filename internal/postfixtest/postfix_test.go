package postfixtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/smtpd"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// The differential test runs a real Postfix in Docker in front of a post
// office, configured as docs/old-email.md says, sends it messages with the
// header quirks that matter (bare CRs, odd and long field names, long
// lines, mass mail signs), and checks that the post office and its
// clients see the header section of every message the post office takes
// as Postfix and its filters saw it, and that it refuses what it cannot
// see alike. Postfix logs every header and body line it reads
// (header_checks and body_checks with WARN).
//
// It is opt-in, since it builds a Docker image from Debian packages:
//
//	DEARPOST_POSTFIX=1 go test ./internal/postfixtest
//
// DEARPOST_POSTFIX_IMAGE names an image built from testdata/Dockerfile
// to use instead of building one. DEARPOST_DOCKER_OFFLINE=1 makes the
// build fail rather than download anything: it then only uses the
// builder's cache.

// The same test binary runs inside the container as the sender of the
// cases and as the client of the recipient.
func TestMain(m *testing.M) {
	switch os.Getenv("DEARPOST_POSTFIX_ROLE") {
	case "send":
		os.Exit(sendMain(os.Args[1:]))
	case "client":
		os.Exit(clientMain(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// A case is one message; its first fields are From and "X-Case: <name>".
type testCase struct {
	name string
	data string // the header lines after X-Case, as sent, without the final CRLF
	// refused tells that the post office refuses the message, as it
	// should: Postfix sees a header line longer than 998 characters, it
	// is mass mail, or it names two senders.
	refused bool
}

func cases() []testCase {
	long := func(c string, n int) string { return strings.Repeat(c, n) }
	return []testCase{
		{"cr-in-field", "Subject: a\rb", false},
		{"cr-at-start", "\rX-Bare: 1", false},
		{"cr-in-name", "X\r-Bare: 1", false},
		{"cr-before-colon", "X-Bare \r: 1", false},
		{"space-before-colon", "X-Sp : 1", false},
		{"del-in-name", "X-Bad\x7fName: 1", false},
		{"utf8-in-name", "X-B\xc3\xa4d: 1", false},
		{"name-2100", long("A", 2100) + ": 1", false}, // Postfix ends the header section
		{"value-3000", "X-Long: " + long("v", 3000), true},
		{"cr-in-continuation", " cont\rinued", false},
		{"cr-between-fields", "X-A: 1\rX-B: 2", false},
		{"mbox-from", "From nobody", false},
		{"empty-name", ": empty name", false},
		{"tab-before-colon", "X-Tab\t: 1", false},
		{"tab-continuation", "\tX-Lead-Tab: 1", false},
		{"crs-before-lf", "X-E: 1\r\r\r", false},
		{"cr-line", "\r", false},
		{"spaces-line", "   ", false},
		{"name-2035", "X-Name-At-Limit" + long("B", 2020) + ": 1", true},
		{"name-2047", long("C", 2047) + ": 1", true},
		{"name-2046", long("D", 2046) + ": 1", true},
		{"value-998", "X-At-Limit: " + long("w", 998-len("X-At-Limit: ")), false},
		{"nosp-998", "X-NoSp:" + long("w", 998-len("X-NoSp:")), false},
		{"tab-998", "X-Tab:\t" + long("w", 998-len("X-Tab:\t")), false},
		{"twosp-999", "X-Two:  " + long("w", 999-len("X-Two:  ")), true},
		{"lu-folded", "List-Unsubscribe:\r\n <mailto:u@n.test>", true},
		{"lid-dup", "list-id: a\r\nList-ID: b", true},
		{"prec-folded", "Precedence:\r\n bulk", true},
		{"prec-comment", "Precedence: bulk (auto)", true},
		{"autosub", "Auto-Submitted: auto-generated", true},
		{"lu-sp-colon", "List-Unsubscribe : <mailto:u@n.test>", true},
		{"lu-after-cr", "X-A: 1\rList-Unsubscribe: <mailto:u@n.test>", false},
		// Postfix takes the white space out before the colon of a field
		// name, so the line the milter and the post office see is one
		// octet shorter: a long line only before Postfix.
		{"sp-colon-999", "X-Sp :" + long("w", 999-len("X-Sp :")), false},
		{"sp-colon-998", "X-Sp :" + long("w", 998-len("X-Sp :")), false},
		{"tab-colon-999", "X-Tab\t:" + long("w", 999-len("X-Tab\t:")), false},
		{"autosub-empty", "Auto-Submitted:", true},
		{"autosub-no-comment", "Auto-Submitted: No (human)", false},
		{"autosub-folded-no", "Auto-Submitted:\r\n no", false},
		{"autosub-nobody", "Auto-Submitted: nobody", true},
		{"prec-upper", "PRECEDENCE: BULK", true},
		{"prec-sp-colon", "Precedence : bulk", true},
		{"prec-junky", "Precedence: junky", false},
		{"prec-list-dot", "Precedence: list.x", false},
		{"prec-list-slash", "Precedence: list/x", false},
		{"prec-bulk-plus", "Precedence: bulk+1", false},
		{"prec-dup", "Precedence: first-class\r\nPrecedence: bulk", true},
		{"ct-report-folded", "Content-Type:\r\n\tmultipart/report; report-type=delivery-status", true},
		{"prec-folded-comment", "Precedence:\r\n bulk\r\n (x)", true},
		// [[:space:]] in header_checks holds vertical tab and form feed.
		{"prec-vt-after", "Precedence: bulk\vx", true},
		{"prec-ff-after", "Precedence: bulk\fx", true},
		{"prec-vt-before", "Precedence: \vbulk", true},
		{"prec-ff-before", "Precedence: \fjunk", true},
		{"prec-vt-inside", "Precedence: x\vbulk", false},
		{"autosub-no-vt", "Auto-Submitted: no\v(human)", false},
		{"bulk", "List-Unsubscribe: <mailto:unsub@news.test>\r\nPrecedence: bulk", true},
		{"bulk-long-name", "X-" + long("a", 1100) + ": 1\r\nList-Unsubscribe: <mailto:unsub@news.test>\r\nPrecedence: bulk", true},
		{"from-two", "From: other@sender.test", true},
	}
}

func (c testCase) message() string {
	return "From: friend@sender.test\r\nX-Case: " + c.name + "\r\n" + c.data + "\r\nX-After: " + c.name + "\r\n\r\nBODY " + c.name + "\r\n"
}

func TestPostfixReadsAsTheOffice(t *testing.T) {
	if os.Getenv("DEARPOST_POSTFIX") == "" {
		t.Skip("set DEARPOST_POSTFIX=1 to run Postfix in Docker in front of a post office")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("no docker")
	}
	arch, err := docker("version", "-f", "{{.Server.Arch}}")
	if err != nil {
		t.Skipf("docker is not running: %v", err)
	}
	image := os.Getenv("DEARPOST_POSTFIX_IMAGE")
	if image == "" {
		image = "dearpost-postfixtest"
		args := []string{"build", "--pull=false", "-q", "-t", image}
		if os.Getenv("DEARPOST_DOCKER_OFFLINE") != "" {
			// A dead proxy: a step that is not cached fails instead of
			// downloading. Proxy arguments are not part of the cache key.
			for _, k := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
				args = append(args, "--build-arg", k+"=http://127.0.0.1:9")
			}
		}
		if out, err := docker(append(args, "testdata")...); err != nil {
			t.Fatalf("docker build: %v\n%s", err, out)
		}
	}

	// The post office and this test, as the sender and the client, for
	// the container's Linux.
	dir := t.TempDir()
	for _, f := range []string{"main.cf", "vmailbox", "dearpost_transport", "hc", "bc", "reserved", "start.sh"} {
		b, err := os.ReadFile(filepath.Join("testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	goBuild(t, strings.TrimSpace(arch), "build", "-o", filepath.Join(dir, "postoffice"), "../../cmd/postoffice")
	goBuild(t, strings.TrimSpace(arch), "test", "-c", "-o", filepath.Join(dir, "postfixtest"), ".")
	for _, c := range append(cases(), testCase{name: "postmaster"}) {
		if err := os.WriteFile(filepath.Join(dir, "case-"+c.name), []byte(c.message()), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	name := "dearpost-postfixtest-" + randomHex(4)
	if out, err := docker("create", "--name", name, image, "/pf/start.sh"); err != nil {
		t.Fatalf("docker create: %v\n%s", err, out)
	}
	t.Cleanup(func() { docker("rm", "-f", name) })
	if out, err := docker("cp", dir+"/.", name+":/pf"); err != nil {
		t.Fatalf("docker cp: %v\n%s", err, out)
	}
	if out, err := docker("start", name); err != nil {
		t.Fatalf("docker start: %v\n%s", err, out)
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := docker(append([]string{"exec", name}, args...)...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	waitFor(t, func() bool { _, err := docker("exec", name, "postfix", "status"); return err == nil })
	version := run("postconf", "-h", "mail_version")
	t.Logf("Postfix %s", strings.TrimSpace(version))

	office := "/pf/postoffice -domains example.org -api http://127.0.0.1:8080 -listen 127.0.0.1:8080 -data /var/lib/dearpost" +
		" -registration open -reserved-file /pf/reserved -lmtp-listen 127.0.0.1:2424 -policy-listen 127.0.0.1:2526" +
		" -socketmap-listen 127.0.0.1:2527 -milter-listen 127.0.0.1:2528 -oldmail-domains example.org" +
		" -oldmail-postmaster anna@example.org -cache 1GiB"
	run("sh", "-c", "mkdir -p /var/lib/dearpost && nohup "+office+" > /var/log/office.log 2>&1 &")
	waitFor(t, func() bool {
		_, err := docker("exec", name, "sh", "-c", "nc -z 127.0.0.1 8080 && nc -z 127.0.0.1 2527")
		return err == nil
	})
	run("sh", "-c", "DEARPOST_POSTFIX_ROLE=client nohup /pf/postfixtest http://127.0.0.1:8080 anna@example.org /pf/opened > /var/log/client.log 2>&1 &")
	waitFor(t, func() bool { _, err := docker("exec", name, "test", "-e", "/pf/opened"); return err == nil })

	// Send every case and the role address; Postfix answers in the session.
	answers := map[string]string{}
	for _, c := range append(cases(), testCase{name: "postmaster"}) {
		to := "anna@example.org"
		if c.name == "postmaster" {
			to = "postmaster@example.org"
		}
		answers[c.name] = strings.TrimSpace(run("env", "DEARPOST_POSTFIX_ROLE=send", "/pf/postfixtest", "127.0.0.1:25", "friend@sender.test", to, "/pf/case-"+c.name))
	}
	// Wait until Postfix has handed everything over.
	waitFor(t, func() bool {
		out, _ := docker("exec", name, "postqueue", "-p")
		return strings.Contains(out, "Mail queue is empty")
	})
	time.Sleep(3 * time.Second) // the client polls every second

	postfix := postfixView(run("cat", "/var/log/postfix.log"))
	opened := map[string]openedMail{}
	for _, line := range strings.Split(strings.TrimSpace(run("cat", "/pf/opened")), "\n") {
		if line == "" {
			continue
		}
		var m openedMail
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("client output %q: %v", line, err)
		}
		opened[m.Case] = m
	}

	if a := answers["postmaster"]; !strings.Contains(a, "RCPT 250") {
		t.Errorf("postmaster@: %s", a)
	} else if _, ok := opened["postmaster"]; !ok {
		t.Errorf("postmaster@ was not delivered to the postmaster: %s", a)
	}
	for _, c := range cases() {
		got, delivered := opened[c.name]
		pf := postfix[c.name]
		switch {
		case c.refused && delivered:
			t.Errorf("%s: delivered, want refused; the post office saw %v, Postfix %v", c.name, got.Fields, pf.fields)
		case c.refused && !strings.Contains(answers[c.name], "END 5"):
			t.Errorf("%s: not refused in the session, so a notice could go to a forged sender: %s", c.name, answers[c.name])
		case c.refused:
			t.Logf("%s: refused (%s)", c.name, answers[c.name])
		case !delivered:
			t.Errorf("%s: not delivered: %s", c.name, answers[c.name])
		default:
			if !sameFields(got.Fields, pf.fields) {
				t.Errorf("%s: the post office sees the fields %q, Postfix %q", c.name, got.Fields, pf.fields)
			}
			if !strings.HasPrefix(got.Body, pf.body) {
				t.Errorf("%s: the post office's body starts %.60q, Postfix's %.60q", c.name, got.Body, pf.body)
			}
		}
	}
	if t.Failed() {
		t.Logf("office log:\n%s", run("tail", "-50", "/var/log/office.log"))
	}
}

// The fields Postfix adds, or the post office does, are left out.
var added = map[string]bool{"received": true, "return-path": true, "message-id": true, "date": true, "from": true}

// view is how one side reads a message: its field names, in order, and
// its first body line.
type view struct {
	fields []string
	body   string
}

// postfixView reads, per case, the lines Postfix logged as header and
// body lines. Postfix shortens what it logs, so a field name may be the
// start of a longer one.
func postfixView(log string) map[string]view {
	byQueue := map[string]*view{}
	caseOf := map[string]string{}
	for _, line := range strings.Split(log, "\n") {
		i := strings.Index(line, "postfix/cleanup[")
		if i < 0 {
			continue
		}
		rest := line[i:]
		parts := strings.SplitN(rest, ": ", 3)
		if len(parts) < 3 {
			continue
		}
		queue, msg := parts[1], parts[2]
		var kind string
		switch {
		case strings.HasPrefix(msg, "warning: header "):
			kind, msg = "header", strings.TrimPrefix(msg, "warning: header ")
		case strings.HasPrefix(msg, "warning: body "):
			kind, msg = "body", strings.TrimPrefix(msg, "warning: body ")
		default:
			continue
		}
		if j := strings.LastIndex(msg, " from localhost[127.0.0.1];"); j >= 0 {
			msg = msg[:j]
		}
		v := byQueue[queue]
		if v == nil {
			v = &view{}
			byQueue[queue] = v
		}
		if kind == "header" {
			name, _, _ := strings.Cut(msg, ":")
			if c, ok := strings.CutPrefix(msg, "X-Case: "); ok && len(v.fields) == 0 {
				caseOf[queue] = caseName(c)
			}
			if n := strings.TrimRight(name, " \t"); !added[strings.ToLower(n)] {
				v.fields = append(v.fields, n)
			}
		} else if v.body == "" {
			v.body = msg
		}
	}
	out := map[string]view{}
	for q, c := range caseOf {
		out[c] = *byQueue[q]
	}
	return out
}

// sameFields compares field names; a name Postfix logged shortened only
// has to start the post office's.
func sameFields(office, postfix []string) bool {
	if len(office) != len(postfix) {
		return false
	}
	for i := range office {
		if office[i] != postfix[i] && !strings.HasPrefix(office[i], strings.TrimSuffix(postfix[i], "...")) {
			return false
		}
	}
	return true
}

func docker(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return string(out), err
}

// goBuild runs the go command for linux/arch, from the module's own
// sources and module cache only.
func goBuild(t *testing.T, arch string, args ...string) {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0", "GOPROXY=off", "GOFLAGS=-mod=readonly")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out")
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// sendMain sends one message over SMTP with its data exactly as given,
// bare CRs included, and prints the replies: send host:port from to file.
func sendMain(args []string) int {
	c, err := net.DialTimeout("tcp", args[0], 10*time.Second)
	if err != nil {
		fmt.Println("dial:", err)
		return 1
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(200 * time.Second))
	r := bufio.NewReader(c)
	reply := func() string {
		var all []string
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return strings.Join(append(all, "read: "+err.Error()), " | ")
			}
			all = append(all, strings.TrimRight(l, "\r\n"))
			if len(l) < 4 || l[3] != '-' {
				return strings.Join(all, " | ")
			}
		}
	}
	cmd := func(s string) string {
		fmt.Fprintf(c, "%s\r\n", s)
		return reply()
	}
	reply()
	cmd("EHLO sender.test")
	fmt.Println("MAIL", cmd("MAIL FROM:<"+args[1]+">"))
	fmt.Println("RCPT", cmd("RCPT TO:<"+args[2]+">"))
	if rr := cmd("DATA"); !strings.HasPrefix(rr, "354") {
		fmt.Println("DATA", rr)
		return 0
	}
	data, err := os.ReadFile(args[3])
	if err != nil {
		fmt.Println("read:", err)
		return 1
	}
	c.Write(data)
	c.Write([]byte(".\r\n"))
	fmt.Println("END", reply())
	cmd("QUIT")
	return 0
}

// openedMail is an old email as the client opened it.
type openedMail struct {
	Case   string   `json:"case"`
	Fields []string `json:"fields"`
	Body   string   `json:"body"`
}

// clientMain registers an address and writes, for every old email it
// gets, the header section as clients read it (dearpost.SplitOldEmail):
// client base address file. It runs until it is stopped.
func clientMain(args []string) int {
	ctx := context.Background()
	d, err := dearpost.NewDevice(args[1], nil, time.Now())
	if err != nil {
		fmt.Println(err)
		return 1
	}
	c := client.New(args[0], d)
	if _, err := c.Register(ctx, 5); err != nil {
		fmt.Println("register:", err)
		return 1
	}
	if _, err := c.UploadPrekeys(ctx, 0, true); err != nil {
		fmt.Println("last resort:", err)
		return 1
	}
	keys, err := c.OfficeKeys(ctx)
	if err != nil {
		fmt.Println("office key:", err)
		return 1
	}
	out, err := os.Create(args[2])
	if err != nil {
		fmt.Println(err)
		return 1
	}
	for {
		items, err := c.Inbox(ctx)
		if err != nil {
			fmt.Println("inbox:", err)
		}
		for _, it := range items {
			if it.Envelope == nil {
				continue
			}
			if m, err := d.OpenOldEmail(*it.Envelope, keys[0]); err != nil {
				fmt.Println("open:", err)
			} else if !m.Undelivered {
				b, _ := json.Marshal(read(m.Message))
				out.Write(append(b, '\n'))
				out.Sync()
			}
			c.Ack(ctx, it)
		}
		time.Sleep(time.Second)
	}
}

// read is how the post office and clients read a message: the fields of
// its header section (dearpost.SplitOldEmail), less those Postfix or the
// post office added, and its first body line.
func read(msg []byte) openedMail {
	var m openedMail
	head, body := dearpost.SplitOldEmail(msg)
	if h, err := smtpd.ParseHeader(head, 1000, 1<<20); err == nil {
		if v, ok := h.Get("x-case"); ok {
			m.Case = caseName(string(v))
		}
	}
	for _, l := range bytes.Split(bytes.TrimSuffix(head, []byte("\r\n")), []byte("\r\n")) {
		if len(l) == 0 || l[0] == ' ' || l[0] == '\t' {
			continue
		}
		name, _, _ := bytes.Cut(l, []byte(":"))
		if n := strings.TrimRight(string(name), " \t"); !added[strings.ToLower(n)] {
			m.Fields = append(m.Fields, n)
		}
	}
	first, _, _ := bytes.Cut(body, []byte("\r\n"))
	m.Body = logged(first)
	return m
}

// caseName is the name of a case at the start of the value of X-Case.
func caseName(v string) string {
	i := 0
	for i < len(v) && (v[i] >= 'a' && v[i] <= 'z' || v[i] >= '0' && v[i] <= '9' || v[i] == '-') {
		i++
	}
	return v[:i]
}

// logged is text as Postfix logs it: control characters become "?".
func logged(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		if c < ' ' || c == 0x7f {
			c = '?'
		}
		out[i] = c
	}
	return string(out)
}
