package watch

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// secret is what two watchers share. Neither the path nor the token shows
// it: both are made from it, each for its own use.
type secret struct{ key []byte }

const minSecret = 32

func readSecret(path string) (*secret, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(data))
	if len(s) < minSecret {
		return nil, fmt.Errorf("%s: a secret has at least %d characters", path, minSecret)
	}
	return &secret{[]byte(s)}, nil
}

func (s *secret) derive(use string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("dearpost-watch " + use))
	return hex.EncodeToString(m.Sum(nil))
}

// path is where the findings are: nobody who does not know the secret
// finds it.
func (s *secret) path() string  { return "/watch-" + s.derive("path")[:32] }
func (s *secret) token() string { return "Bearer " + s.derive("token") }

// SecretPath returns the path at which a watcher with this secret serves
// its findings, for the web server in front of it.
func SecretPath(file string) (string, error) {
	s, err := readSecret(file)
	if err != nil {
		return "", err
	}
	return s.path(), nil
}

// maxReport bounds the answer of the other watcher.
const maxReport = 1 << 20

// Handler answers the other watcher, and anybody else with 404.
func (w *Watcher) Handler() http.Handler {
	path, token := w.serveSecret.path(), []byte(w.serveSecret.token())
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != path || !hmac.Equal([]byte(r.Header.Get("Authorization")), token) {
			http.NotFound(rw, r)
			return
		}
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		week, _ := strconv.ParseInt(r.URL.Query().Get("week"), 10, 64)
		w.mu.Lock()
		data, err := json.Marshal(w.desk.report(w.now(), after, week))
		w.mu.Unlock()
		if err != nil {
			http.NotFound(rw, r)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("Cache-Control", "no-store")
		rw.Write(data)
	})
}

// fetch asks the other watcher what it found, nil if it does not answer.
func (w *Watcher) fetch(ctx context.Context) *Report {
	if w.cfg.Peer == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, requestTime)
	defer cancel()
	w.mu.Lock()
	after, week := w.st.PeerEnded, w.st.Week.ID
	w.mu.Unlock()
	u := strings.TrimRight(w.cfg.Peer.URL, "/") + w.secret.path() + fmt.Sprintf("?after=%d&week=%d", after, week)
	resp, data, err := w.get(ctx, u, http.Header{"Authorization": {w.secret.token()}}, maxReport)
	rep := &Report{}
	why := ""
	switch {
	case err != nil:
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the path, which is the secret's
		}
		why = err.Error()
	case resp.StatusCode != http.StatusOK:
		why = resp.Status
	case json.Unmarshal(data, rep) != nil || rep.Server != w.cfg.Peer.Name:
		why = "the answer is not a report of " + w.cfg.Peer.Name
	}
	if why != w.noPeer && why != "" {
		w.log.Warn("the other watcher does not answer", "why", why)
	}
	if w.noPeer = why; why != "" {
		return nil
	}
	return rep
}
