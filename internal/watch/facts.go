package watch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// The state of the containers, the mail queue and the time of the last
// backup are for root only. A helper of its own finds them out and writes
// a few figures into a file; the watcher, which talks to the network, runs
// without any right to them (docs/watch.md).

// FactsReport is what the helper writes: no names but those of containers,
// and nothing of any message.
type FactsReport struct {
	Time        time.Time       `json:"time"`
	Containers  []ContainerFact `json:"containers,omitempty"`
	DockerError string          `json:"docker_error,omitempty"`
	Queue       *QueueFact      `json:"queue,omitempty"` // nil: Postfix does not answer
	Backup      time.Time       `json:"backup,omitzero"`
	Push        *PushFact       `json:"push,omitempty"`
}

type ContainerFact struct {
	Name        string `json:"name"`
	ID          string `json:"id"`
	Status      string `json:"status"`
	Running     bool   `json:"running"`
	Restarts    int    `json:"restarts"`
	OutOfMemory bool   `json:"out_of_memory,omitempty"`
}

type QueueFact struct {
	Messages   int       `json:"messages"`
	OldestOurs time.Time `json:"oldest_ours,omitzero"` // of those for Facts.QueueDomains
}

// PushFact is the last line of counters in the push gateway's log.
type PushFact struct {
	At     time.Time `json:"at"`
	Sent   int       `json:"sent"`
	Failed int       `json:"failed"`
}

// RunFacts writes the figures every minute until ctx is done.
func RunFacts(ctx context.Context, cfg *Facts, log *slog.Logger) {
	h := &helper{cfg: cfg, docker: dockerClient(cfg.Docker)}
	last := ""
	for {
		f, err := h.collect(ctx, time.Now())
		if data, e := json.Marshal(f); e != nil || ctx.Err() != nil {
			return
		} else if e := saveFile(cfg.File, data, 0o640); e != nil {
			err = e
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != last && msg != "" {
			log.Warn("something cannot be read", "err", err)
		}
		last = msg
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

type helper struct {
	cfg    *Facts
	docker *http.Client
}

func dockerClient(socket string) *http.Client {
	return &http.Client{Timeout: requestTime, Transport: &http.Transport{MaxIdleConns: 1, IdleConnTimeout: 2 * time.Minute,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}}
}

func (h *helper) collect(ctx context.Context, now time.Time) (FactsReport, error) {
	f := FactsReport{Time: now}
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	if h.cfg.Docker != "" {
		for _, name := range h.cfg.Containers {
			c, found, err := h.container(ctx, name)
			if err != nil {
				f.DockerError = plainError(err)
				keep(err)
				break
			}
			if found {
				f.Containers = append(f.Containers, c)
			}
		}
		if h.cfg.PushGateway != "" {
			p, err := h.push(ctx, now)
			f.Push = p
			keep(err)
		}
	}
	if h.cfg.Postqueue != "" {
		q, err := h.queue(ctx)
		f.Queue = q
		keep(err)
	}
	if h.cfg.Backup != "" {
		// The time in the file, if it has one, and else the file's own.
		if fi, err := os.Stat(h.cfg.Backup); err == nil {
			f.Backup = fi.ModTime()
			if data, err := os.ReadFile(h.cfg.Backup); err == nil && len(data) < 64 {
				if n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err == nil && n > 0 {
					f.Backup = time.Unix(n, 0)
				}
			}
		} else if !os.IsNotExist(err) {
			keep(err)
		}
	}
	return f, first
}

// ask sends one GET request to Docker, whose API the helper only reads.
func (h *helper) ask(ctx context.Context, path string, limit int64) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := h.docker.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return resp.StatusCode, data, err
}

func (h *helper) container(ctx context.Context, name string) (ContainerFact, bool, error) {
	c := ContainerFact{Name: name}
	status, data, err := h.ask(ctx, "/containers/"+url.PathEscape(name)+"/json", 1<<20)
	switch {
	case err != nil:
		return c, false, err
	case status == http.StatusNotFound:
		return c, false, nil
	case status != http.StatusOK:
		return c, false, fmt.Errorf("docker: %d", status)
	}
	var d struct {
		ID           string `json:"Id"`
		RestartCount int
		State        struct {
			Status    string
			Running   bool
			OOMKilled bool
		}
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return c, false, err
	}
	c.ID, c.Status, c.Restarts, c.OutOfMemory = d.ID[:min(12, len(d.ID))], d.State.Status, d.RestartCount, d.State.OOMKilled
	c.Running = d.State.Running && d.State.Status == "running"
	return c, true, nil
}

// push reads the counters the push gateway logs every ten minutes. Nothing
// else of its log is kept.
func (h *helper) push(ctx context.Context, now time.Time) (*PushFact, error) {
	q := url.Values{"stdout": {"1"}, "stderr": {"1"}, "tail": {"200"}, "since": {strconv.FormatInt(now.Add(-25*time.Minute).Unix(), 10)}}
	status, data, err := h.ask(ctx, "/containers/"+url.PathEscape(h.cfg.PushGateway)+"/logs?"+q.Encode(), 1<<20)
	if err != nil || status != http.StatusOK {
		return nil, err
	}
	var out *PushFact
	for line := range bytes.Lines(data) {
		s := string(line)
		if !strings.Contains(s, `msg="push gateway" `) {
			continue
		}
		p := &PushFact{}
		for f := range strings.FieldsSeq(s) {
			k, v, _ := strings.Cut(f, "=")
			// Docker puts eight bytes before each line of a log.
			if strings.HasSuffix(k, "time") {
				p.At, _ = time.Parse(time.RFC3339, v)
			}
			n, _ := strconv.Atoi(v)
			switch k {
			case "sent":
				p.Sent = n
			case "failed", "breaker_open":
				p.Failed += n
			}
		}
		out = p
	}
	return out, nil
}

// queue counts the messages in the Postfix queue. Of a message it looks at
// the time it came and at the domains it is for, and keeps neither.
func (h *helper) queue(ctx context.Context) (*QueueFact, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.cfg.Postqueue, "-j")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	q, err := readQueue(out, h.cfg.QueueDomains)
	io.Copy(io.Discard, out)
	if werr := cmd.Wait(); err == nil && werr != nil {
		err = fmt.Errorf("postqueue: %w", werr)
	}
	if err != nil {
		return nil, err
	}
	return q, nil
}

func readQueue(r io.Reader, domains []string) (*QueueFact, error) {
	q := &QueueFact{}
	dec := json.NewDecoder(bufio.NewReader(r))
	for {
		var m struct {
			Arrival    int64 `json:"arrival_time"`
			Recipients []struct {
				Address string `json:"address"`
			} `json:"recipients"`
		}
		err := dec.Decode(&m)
		if err == io.EOF {
			return q, nil
		}
		if err != nil {
			return nil, fmt.Errorf("postqueue: %w", err)
		}
		q.Messages++
		at := time.Unix(m.Arrival, 0)
		for _, to := range m.Recipients {
			_, domain, _ := strings.Cut(to.Address, "@")
			for _, d := range domains {
				if strings.EqualFold(domain, d) && (q.OldestOurs.IsZero() || at.Before(q.OldestOurs)) {
					q.OldestOurs = at
				}
			}
		}
	}
}
