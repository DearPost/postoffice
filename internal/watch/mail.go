package watch

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// mailer hands letters to the server's own sendmail.
type mailer struct {
	program  string
	From     string   `json:"from"`
	To       []string `json:"to"`
	hostname string
}

func newMailer(cfg *Mail, server string) (mailer, error) {
	m := mailer{program: cfg.Sendmail}
	data, err := os.ReadFile(cfg.Addresses)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, fmt.Errorf("%s: %w", cfg.Addresses, err)
	}
	if len(m.To) == 0 {
		return m, fmt.Errorf("%s: no recipient", cfg.Addresses)
	}
	for _, a := range append([]string{m.From}, m.To...) {
		if p, err := mail.ParseAddress(a); err != nil || p.Address != a || strings.HasPrefix(a, "-") {
			return m, fmt.Errorf("%s: %q is not a plain address", cfg.Addresses, a)
		}
	}
	_, m.hostname, _ = strings.Cut(m.From, "@")
	return m, nil
}

// message writes a letter as an email.
func (m mailer) message(l Letter, extra string, now time.Time) []byte {
	var b bytes.Buffer
	h := func(k, v string) { fmt.Fprintf(&b, "%s: %s\n", k, v) }
	h("From", (&mail.Address{Name: "DearPost", Address: m.From}).String())
	h("To", strings.Join(m.To, ", "))
	h("Subject", mime.BEncoding.Encode("utf-8", l.Subject))
	h("Date", now.Format(time.RFC1123Z))
	h("Message-ID", fmt.Sprintf("<%s@%s>", strings.ToLower(rand.Text()), m.hostname))
	h("Auto-Submitted", "auto-generated")
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\n")
	q := quotedprintable.NewWriter(&b)
	q.Write([]byte(l.Body + extra))
	q.Close()
	return bytes.ReplaceAll(b.Bytes(), []byte("\r\n"), []byte("\n"))
}

// send hands an email to sendmail. It has a minute, and a watcher that
// stops meanwhile waits for it: a letter cut off here would go twice.
func (m mailer) send(msg []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.program, append([]string{"-i", "-f", m.From, "--"}, m.To...)...)
	cmd.Stdin = bytes.NewReader(msg)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) > 0 {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out[:min(len(out), 300)])))
	}
	return err
}

// lateMail is from when on a letter says that it waited.
const lateMail = 10 * time.Minute

// sendOutbox sends what waits, all in one email but for the weekly letter.
// What cannot be sent stays and is tried again after 1, 2, 4, 8 and then
// every 15 minutes.
func (w *Watcher) sendOutbox(ctx context.Context) {
	if w.cfg.Mail == nil {
		return
	}
	for ctx.Err() == nil {
		now := w.now()
		w.mu.Lock()
		out := w.st.Outbox
		if len(out) > 0 && out[0].Trying {
			// The watcher was cut off while it sent this one. A weekly
			// letter has most likely gone, and must not go twice; the
			// others are worth it.
			if out[0].Trying = false; out[0].Kind == kindWeek {
				w.st.Outbox = out[1:]
				w.mu.Unlock()
				continue
			}
		}
		if len(out) == 0 || now.Before(out[0].Next) {
			w.mu.Unlock()
			return
		}
		var ls []Letter
		for i := range out {
			if i == 0 || out[0].Kind != kindWeek && out[i].Kind != kindWeek {
				out[i].Trying = true
				ls = append(ls, out[i])
			}
		}
		l := w.desk.w.together(ls)
		err := w.st.save(w.path(stateFile))
		w.mu.Unlock()

		if err == nil {
			extra := ""
			if now.Sub(l.At) > lateMail {
				extra = w.desk.w.tooLate(l)
			}
			err = w.mailed.send(w.mailed.message(l, extra, now))
		}

		w.mu.Lock()
		if err == nil {
			w.st.Outbox = slices.DeleteFunc(w.st.Outbox, func(o Letter) bool { return o.Trying })
		} else {
			for i := range w.st.Outbox {
				w.st.Outbox[i].Trying = false
			}
			o := &w.st.Outbox[0]
			o.Next = now.Add(min(time.Minute<<min(o.Tries, 4), 15*time.Minute))
			o.Tries++
			w.log.Error("a letter cannot be sent; it is kept and tried again", "err", err, "tries", o.Tries)
		}
		serr := w.st.save(w.path(stateFile))
		w.mu.Unlock()
		if err != nil || serr != nil {
			return
		}
	}
}

// SendTest sends a letter that says that letters go out.
func (w *Watcher) SendTest() error {
	if w.cfg.Mail == nil {
		return errors.New("this watcher writes no letters: its configuration has no mail")
	}
	now := w.now()
	return w.mailed.send(w.mailed.message(w.desk.w.test(now, w.cfg.Server), "", now))
}
