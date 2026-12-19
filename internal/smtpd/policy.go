package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The Postfix policy delegation protocol (Postfix SMTPD_POLICY_README):
// the mail server sends one request as "name=value" lines ended by an empty
// line, the policy server answers "action=..." and an empty line, and the
// connection stays open for further requests.

// Policy actions.
const (
	PolicyDunno = "DUNNO" // no opinion: the mail server's other restrictions decide
)

// PolicyHandler answers one request with an action: "DUNNO", or an access
// table reply such as "550 5.7.1 text" or "450 4.7.1 text".
type PolicyHandler func(ctx context.Context, attrs map[string]string) string

// PolicyConfig configures a PolicyServer.
type PolicyConfig struct {
	Handler     PolicyHandler
	Trusted     []netip.Prefix // client networks allowed to connect; empty: unix sockets only
	MaxConns    int            // connections at the same time; default 256 (Postfix runs up to 100 smtpd processes by default, each with one connection)
	IdleTimeout time.Duration  // between requests; Postfix keeps connections up to 300 s idle by default
	ReadTimeout time.Duration  // for the rest of a request once it started
}

// Limits of one policy request.
const (
	maxPolicyLine    = 8192
	maxPolicyAttrs   = 256
	maxPolicyRequest = 64 << 10
	maxPolicyAction  = 500
)

// PolicyServer is a Postfix policy delegation server.
type PolicyServer struct {
	cfg PolicyConfig
	l   *listener
}

// NewPolicyServer checks the configuration and fills in defaults.
func NewPolicyServer(cfg PolicyConfig) (*PolicyServer, error) {
	if cfg.Handler == nil {
		return nil, errors.New("smtpd: policy Handler is required")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMapConns
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 330 * time.Second
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 30 * time.Second
	}
	return &PolicyServer{cfg: cfg, l: newListener(cfg.MaxConns, 0, true, cfg.Trusted, nil)}, nil
}

// Serve accepts connections on ln until Shutdown.
func (p *PolicyServer) Serve(ln net.Listener) error { return p.l.serve(ln, p.handle) }

// Shutdown stops the server; idle connections are closed at once.
func (p *PolicyServer) Shutdown(ctx context.Context) error { return p.l.shutdown(ctx) }

// ErrPolicySyntax is returned for a malformed policy request.
var ErrPolicySyntax = errors.New("smtpd: malformed policy request")

// ReadPolicyRequest reads one request. It returns io.EOF when the
// connection ends between requests.
func ReadPolicyRequest(r *bufio.Reader) (map[string]string, error) {
	attrs := map[string]string{}
	size, lines := 0, 0
	for {
		line, err := readLimitedLine(r, maxPolicyLine)
		if err != nil {
			if len(attrs) > 0 && errors.Is(err, io.EOF) {
				return nil, ErrPolicySyntax
			}
			return nil, err
		}
		size += len(line) + 1
		if size > maxPolicyRequest {
			return nil, ErrPolicySyntax
		}
		if len(line) == 0 {
			if len(attrs) == 0 {
				return nil, ErrPolicySyntax
			}
			return attrs, nil
		}
		name, value, ok := bytes.Cut(line, []byte("="))
		if !ok || len(name) == 0 {
			return nil, ErrPolicySyntax
		}
		if lines++; lines > maxPolicyAttrs {
			return nil, ErrPolicySyntax
		}
		attrs[string(name)] = string(value)
	}
}

// readLimitedLine reads a line ending in LF (an optional CR before it is
// removed) of at most max bytes. It returns io.EOF only when the input ends
// before the line starts.
func readLimitedLine(r *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(line)+len(frag) > max+2 {
			return nil, ErrPolicySyntax
		}
		line = append(line, frag...)
		if err == nil {
			break
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(line) == 0:
			return nil, io.EOF
		case errors.Is(err, io.EOF):
			return nil, ErrPolicySyntax
		default:
			return nil, err
		}
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	if bytes.ContainsAny(line, "\r\n\x00") {
		return nil, ErrPolicySyntax
	}
	return line, nil
}

// FormatPolicyAction renders an answer. The action is kept to one line of
// printable US-ASCII.
func FormatPolicyAction(action string) []byte {
	action = replyText(strings.ReplaceAll(action, "\n", " "))
	if action == "" {
		action = PolicyDunno
	}
	if len(action) > maxPolicyAction {
		action = action[:maxPolicyAction]
	}
	return []byte("action=" + action + "\n\n")
}

// idleConn lets Shutdown wake a connection that waits for a request.
type idleConn struct {
	c       net.Conn
	mu      sync.Mutex
	idle    bool
	closing bool
}

func (ic *idleConn) interrupt() {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	ic.closing = true
	if ic.idle {
		ic.c.SetReadDeadline(time.Now())
	}
}

// wait waits up to timeout for the next request to start. It returns false
// when the connection ended or shutdown started.
func (ic *idleConn) wait(r interface{ Peek(int) ([]byte, error) }, timeout time.Duration) bool {
	ic.c.SetReadDeadline(time.Now().Add(timeout))
	ic.mu.Lock()
	ic.idle = true
	closing := ic.closing
	ic.mu.Unlock()
	if closing {
		return false
	}
	_, err := r.Peek(1)
	ic.mu.Lock()
	ic.idle = false
	closing = ic.closing
	ic.mu.Unlock()
	return err == nil && !closing
}

func (p *PolicyServer) handle(c net.Conn, _ netip.Addr, register func(func())) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ic := &idleConn{c: c}
	register(ic.interrupt)
	r := bufio.NewReaderSize(c, 4096)
	for ic.wait(r, p.cfg.IdleTimeout) {
		c.SetReadDeadline(time.Now().Add(p.cfg.ReadTimeout))
		attrs, err := ReadPolicyRequest(r)
		if err != nil {
			return
		}
		action := PolicyDunno
		if attrs["request"] == "smtpd_access_policy" {
			action = p.cfg.Handler(ctx, attrs)
		}
		c.SetWriteDeadline(time.Now().Add(p.cfg.ReadTimeout))
		if _, err := c.Write(FormatPolicyAction(action)); err != nil {
			return
		}
	}
}

// PolicyReply turns a Reply into a policy action: 2xx becomes DUNNO, so
// that the mail server's own restrictions still apply; 4xx and 5xx become
// access table replies.
func PolicyReply(r Reply) string {
	if r.OK() || r.Code == 0 {
		return PolicyDunno
	}
	return strings.TrimSpace(r.String())
}
