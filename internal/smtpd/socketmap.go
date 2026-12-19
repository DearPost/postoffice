package smtpd

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// The Postfix socketmap lookup protocol (socketmap_table(5)): each request
// is the netstring "name key", each answer the netstring "OK value",
// "NOTFOUND ", "TEMP reason", "TIMEOUT reason" or "PERM reason". A post
// office behind Postfix uses it to tell Postfix which addresses are its
// mailboxes and where to deliver them, without static map files.

// Socketmap answer statuses.
const (
	SocketmapOK       = "OK"
	SocketmapNotFound = "NOTFOUND"
	SocketmapTemp     = "TEMP"
	SocketmapPerm     = "PERM"
)

// SocketmapHandler looks up key in the map called name. It returns a status
// and, for OK, the value or, for TEMP and PERM, a reason.
type SocketmapHandler func(ctx context.Context, name, key string) (status, value string)

// SocketmapConfig configures a SocketmapServer.
type SocketmapConfig struct {
	Handler     SocketmapHandler
	Trusted     []netip.Prefix // client networks allowed to connect; empty: unix sockets only
	MaxConns    int            // connections at the same time; default 256
	IdleTimeout time.Duration
	ReadTimeout time.Duration
}

// defaultMapConns bounds policy and socketmap connections by default: above
// the default process limit of Postfix (100), so a busy front server is not
// cut off, and small enough for any host.
const defaultMapConns = 256

// maxNetstring bounds requests and answers; Postfix allows 100000 bytes.
const maxNetstring = 100000

// SocketmapServer is a Postfix socketmap server.
type SocketmapServer struct {
	cfg SocketmapConfig
	l   *listener
}

// NewSocketmapServer checks the configuration and fills in defaults.
func NewSocketmapServer(cfg SocketmapConfig) (*SocketmapServer, error) {
	if cfg.Handler == nil {
		return nil, errors.New("smtpd: socketmap Handler is required")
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
	return &SocketmapServer{cfg: cfg, l: newListener(cfg.MaxConns, 0, true, cfg.Trusted, nil)}, nil
}

// Serve accepts connections on ln until Shutdown.
func (s *SocketmapServer) Serve(ln net.Listener) error { return s.l.serve(ln, s.handle) }

// Shutdown stops the server; idle connections are closed at once.
func (s *SocketmapServer) Shutdown(ctx context.Context) error { return s.l.shutdown(ctx) }

// ErrNetstring is returned for a malformed netstring.
var ErrNetstring = errors.New("smtpd: malformed netstring")

// ReadNetstring reads one netstring of at most max bytes (len ":" data ",").
// It returns io.EOF when the input ends before the netstring starts.
func ReadNetstring(r *bufio.Reader, max int) ([]byte, error) {
	n := 0
	digits := 0
	for {
		c, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && digits == 0 {
				return nil, io.EOF
			}
			if errors.Is(err, io.EOF) {
				return nil, ErrNetstring
			}
			return nil, err
		}
		if c == ':' && digits > 0 {
			break
		}
		if c < '0' || c > '9' || digits > 0 && n == 0 {
			return nil, ErrNetstring // not a digit, or a leading zero
		}
		n = n*10 + int(c-'0')
		digits++
		if n > max {
			return nil, ErrNetstring
		}
	}
	data := make([]byte, n+1)
	if _, err := io.ReadFull(r, data); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrNetstring
		}
		return nil, err
	}
	if data[n] != ',' {
		return nil, ErrNetstring
	}
	return data[:n], nil
}

// Netstring encodes data as a netstring.
func Netstring(data string) []byte {
	return []byte(strconv.Itoa(len(data)) + ":" + data + ",")
}

// ParseSocketmapRequest splits "name key".
func ParseSocketmapRequest(b []byte) (name, key string, err error) {
	name, key, ok := strings.Cut(string(b), " ")
	if !ok || name == "" || key == "" || strings.ContainsAny(string(b), "\r\n\x00") {
		return "", "", ErrNetstring
	}
	return name, key, nil
}

// FormatSocketmapAnswer renders an answer as a netstring.
func FormatSocketmapAnswer(status, value string) []byte {
	switch status {
	case SocketmapOK, SocketmapTemp, SocketmapPerm, "TIMEOUT":
	default:
		status, value = SocketmapNotFound, ""
	}
	value = replyText(value)
	if len(value) > maxNetstring-16 {
		value = value[:maxNetstring-16]
	}
	return Netstring(status + " " + value)
}

func (s *SocketmapServer) handle(c net.Conn, _ netip.Addr, register func(func())) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ic := &idleConn{c: c}
	register(ic.interrupt)
	r := bufio.NewReaderSize(c, 4096)
	for ic.wait(r, s.cfg.IdleTimeout) {
		c.SetReadDeadline(time.Now().Add(s.cfg.ReadTimeout))
		req, err := ReadNetstring(r, maxNetstring)
		if err != nil {
			return
		}
		name, key, err := ParseSocketmapRequest(req)
		var answer []byte
		if err != nil {
			answer = FormatSocketmapAnswer(SocketmapPerm, "malformed request")
		} else {
			answer = FormatSocketmapAnswer(s.cfg.Handler(ctx, name, key))
		}
		c.SetWriteDeadline(time.Now().Add(s.cfg.ReadTimeout))
		if _, err := c.Write(answer); err != nil {
			return
		}
	}
}
