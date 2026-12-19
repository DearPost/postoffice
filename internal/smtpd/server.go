package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Mode selects the protocol a Server speaks.
type Mode int

// Protocols.
const (
	SMTP Mode = iota // RFC 5321, a final destination reached over the internet
	LMTP             // RFC 2033, behind a mail server on the same host or network
)

// Session describes the client of one connection. ClientIP is held in
// memory for limits only; it must never be logged or stored.
type Session struct {
	ClientIP netip.Addr // zero for unix sockets
	Helo     string     // EHLO, HELO or LHLO argument
	TLS      bool
	LMTP     bool
}

// Transaction is one mail transaction (RFC 5321, section 3.3).
type Transaction struct {
	Session *Session
	From    Path
	UTF8    bool  // SMTPUTF8 requested on MAIL
	Size    int64 // SIZE declared on MAIL, 0 if none
	Rcpts   []Path
	// State is the backend's own state of the transaction.
	State any

	onEnd []func()
}

// OnEnd registers f to run once when the transaction ends: after DATA, on
// RSET, a new greeting, STARTTLS or the end of the connection. Backends
// use it to give back what they reserved for the transaction.
func (t *Transaction) OnEnd(f func()) { t.onEnd = append(t.onEnd, f) }

func (t *Transaction) end() {
	for _, f := range t.onEnd {
		f()
	}
	t.onEnd = nil
}

// Discarded is the LMTP answer for a message that is not delivered for a
// reason the front mail server should not report: it has accepted the
// message already, and a refusal now would make it write a delivery
// notice, often to a forged sender. The reason stays in the text.
func Discarded(why Reply) Reply {
	return Reply{Code: 250, Status: "2.0.0", Text: "Not delivered: " + why.Text}
}

// Message is the content of a transaction.
type Message struct {
	// Raw is the message as it will be delivered: the trace fields the
	// server added (Return-Path and Received, RFC 5321 section 4.4)
	// followed by Data.
	Raw []byte
	// Data is the message as the client sent it, after removal of
	// dot-stuffing and of any Return-Path fields, which only the final
	// delivery adds (RFC 5321, section 4.4); a suffix of Raw.
	Data []byte
}

// Backend decides on senders and recipients and takes delivered messages.
// It is called from many sessions at once.
type Backend interface {
	// Mail is called for MAIL FROM. A nil reply accepts the sender.
	Mail(ctx context.Context, s *Session, from Path, utf8 bool) *Reply
	// Rcpt is called for every RCPT TO. A 2xx reply accepts the
	// recipient; the transaction holds the recipients accepted so far.
	Rcpt(ctx context.Context, t *Transaction, to Path) Reply
	// Data delivers the message to every accepted recipient and returns
	// one reply per recipient, in order. The buffers of m are cleared and
	// reused after Data returns; Data must not keep them.
	Data(ctx context.Context, t *Transaction, m Message) []Reply
}

// UnkeptBackend is a Backend that also decides on LMTP messages the server
// could not keep in memory. Without it they are deferred with a temporary
// failure, which a front server repeats until it gives up and writes a
// notice of its own.
type UnkeptBackend interface {
	Backend
	// Unkept returns one reply per recipient for a message that was read
	// but not kept: head is its start, at most 64 KiB, which holds the
	// trace fields of the front server; why is the temporary failure the
	// server would answer. head is cleared after Unkept returns.
	Unkept(ctx context.Context, t *Transaction, head []byte, why Reply) []Reply
}

// Config configures a Server.
type Config struct {
	Mode     Mode
	Hostname string      // announced in the greeting and in Received fields
	TLS      *tls.Config // SMTP only: offer STARTTLS (RFC 3207) with these certificates
	Backend  Backend
	Memory   *Budget // shared limit on message buffers; required
	Now      func() time.Time

	MaxMessageBytes  int64         // largest message accepted (SIZE, RFC 1870)
	MaxRecipients    int           // per transaction; at least 100 (RFC 5321, section 4.5.3.1.8)
	MaxSessions      int           // open connections
	MaxSessionsPerIP int           // SMTP only: open connections per client network
	MaxTransactions  int           // messages per connection
	MaxErrors        int           // SMTP only: protocol errors before the connection is closed
	MaxRejected      int           // SMTP only: rejected recipients per connection before it is closed
	MaxJunk          int           // SMTP only: NOOP, RSET, VRFY, HELP and greetings before each one counts as an error
	CommandTimeout   time.Duration // waiting for a command (RFC 5321, section 4.5.3.2.7: at least 5 minutes)
	BusyTimeout      time.Duration // waiting for a command while more than 3/4 of MaxSessions are open
	DataTimeout      time.Duration // waiting for the next part of DATA
	MinDataRate      int64         // bytes per second a client must keep up during DATA after the first minute
	MaxSessionTime   time.Duration // whole connection
	// Trusted are the client networks allowed to connect. LMTP serves
	// trusted clients only, and an empty list then allows unix sockets
	// only; an SMTP server with an empty list serves everyone.
	Trusted []netip.Prefix
}

func (c *Config) defaults() error {
	if c.Backend == nil || c.Memory == nil {
		return errors.New("smtpd: Backend and Memory are required")
	}
	if c.Hostname == "" || !validDomain(c.Hostname, false) {
		return errors.New("smtpd: Hostname must be a domain name")
	}
	if c.Mode == LMTP && c.TLS != nil {
		return errors.New("smtpd: STARTTLS is offered on SMTP only")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.MaxMessageBytes <= 0 {
		c.MaxMessageBytes = 25 << 20
	}
	if c.MaxRecipients <= 0 {
		c.MaxRecipients = 100
	}
	if c.MaxRecipients < 100 {
		return errors.New("smtpd: MaxRecipients must be at least 100 (RFC 5321, section 4.5.3.1.8)")
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 200
	}
	if c.MaxSessionsPerIP <= 0 && c.Mode == SMTP {
		c.MaxSessionsPerIP = 10
	}
	if c.Mode == LMTP {
		c.MaxSessionsPerIP = 0 // one front mail server
	}
	if c.MaxTransactions <= 0 {
		c.MaxTransactions = 100
	}
	if c.MaxErrors <= 0 {
		c.MaxErrors = 10
	}
	if c.MaxRejected <= 0 {
		c.MaxRejected = 20
	}
	if c.MaxJunk <= 0 {
		c.MaxJunk = 100
	}
	if c.CommandTimeout <= 0 {
		c.CommandTimeout = 5 * time.Minute
	}
	if c.BusyTimeout <= 0 {
		c.BusyTimeout = 30 * time.Second
	}
	if c.DataTimeout <= 0 {
		c.DataTimeout = 5 * time.Minute
	}
	if c.MinDataRate <= 0 {
		c.MinDataRate = 500
	}
	if c.MaxSessionTime <= 0 {
		c.MaxSessionTime = time.Hour
	}
	return nil
}

// Server is an SMTP or LMTP server.
type Server struct {
	cfg Config
	l   *listener
}

// NewServer checks the configuration and fills in defaults.
func NewServer(cfg Config) (*Server, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg}
	restricted := cfg.Mode == LMTP || len(cfg.Trusted) > 0
	s.l = newListener(cfg.MaxSessions, cfg.MaxSessionsPerIP, restricted, cfg.Trusted, func(c net.Conn) {
		c.SetWriteDeadline(time.Now().Add(time.Second))
		c.Write(replyBusy.format(true))
	})
	return s, nil
}

// Serve accepts connections on ln until Shutdown.
func (s *Server) Serve(ln net.Listener) error { return s.l.serve(ln, s.handle) }

// Shutdown stops accepting, tells idle clients that the service is
// closing, lets running transactions finish until ctx is done, then closes
// every connection.
func (s *Server) Shutdown(ctx context.Context) error { return s.l.shutdown(ctx) }

// Active returns the number of open connections.
func (s *Server) Active() int { return s.l.active() }

const (
	maxCommandLine = 4096 // RFC 5321 allows 512; extensions add parameters
	readBufferSize = 64 << 10
	growStep       = 256 << 10
)

type session struct {
	srv   *Server
	cfg   *Config
	conn  net.Conn
	r     *wipingReader
	w     *bufio.Writer
	info  Session
	ehlo  bool // extensions are on (EHLO or LHLO)
	tx    *Transaction
	end   time.Time
	ctx   context.Context
	count struct{ errors, messages, rejected, junk int }

	mu      sync.Mutex
	idle    bool
	closing bool
}

func (s *Server) handle(c net.Conn, ip netip.Addr, register func(func())) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ss := &session{
		srv:  s,
		cfg:  &s.cfg,
		conn: c,
		r:    newWipingReader(c, readBufferSize),
		w:    bufio.NewWriter(c),
		info: Session{ClientIP: ip, LMTP: s.cfg.Mode == LMTP},
		end:  time.Now().Add(s.cfg.MaxSessionTime),
		ctx:  ctx,
	}
	register(ss.interrupt)
	defer ss.endTx()
	defer func() { ss.r.Wipe() }()
	ss.run()
}

// endTx ends the open transaction, if any.
func (ss *session) endTx() {
	if ss.tx != nil {
		ss.tx.end()
		ss.tx = nil
	}
}

// interrupt is called on shutdown. An idle session is woken at once; a
// busy one notices at its next command.
func (ss *session) interrupt() {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.closing = true
	if ss.idle {
		ss.conn.SetReadDeadline(time.Now())
	}
}

func (ss *session) setIdle(idle bool) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.idle = idle
	return ss.closing
}

func (ss *session) reply(r Reply) {
	ss.w.Write(r.format(ss.ehlo))
}

func (ss *session) flush() error {
	ss.conn.SetWriteDeadline(time.Now().Add(ss.cfg.CommandTimeout))
	return ss.w.Flush()
}

// fail counts a protocol error; it returns false when the connection must
// be closed. The trusted front server of LMTP is never cut off.
func (ss *session) fail(r Reply) bool {
	ss.reply(r)
	return ss.countError()
}

func (ss *session) countError() bool {
	if ss.info.LMTP {
		return true
	}
	ss.count.errors++
	if ss.count.errors >= ss.cfg.MaxErrors {
		ss.reply(replyTooManyErrors)
		return false
	}
	return true
}

// junk counts a command that moves no mail. Past MaxJunk, each one counts
// as an error, so a client cannot hold a connection with NOOPs; the count
// starts again after a delivered message.
func (ss *session) junk() bool {
	if ss.info.LMTP {
		return true
	}
	ss.count.junk++
	if ss.count.junk <= ss.cfg.MaxJunk {
		return true
	}
	return ss.countError()
}

func (ss *session) commandTimeout() time.Duration {
	t := ss.cfg.CommandTimeout
	if ss.srv.l.active()*4 > ss.cfg.MaxSessions*3 {
		t = ss.cfg.BusyTimeout
	}
	return t
}

func (ss *session) deadline(d time.Duration) time.Time {
	t := time.Now().Add(d)
	if t.After(ss.end) {
		t = ss.end
	}
	return t
}

func (ss *session) run() {
	greeting := "ESMTP"
	if ss.info.LMTP {
		greeting = "LMTP"
	}
	ss.reply(Reply{220, "", ss.cfg.Hostname + " " + greeting + " DearPost post office ready"})
	if ss.flush() != nil {
		return
	}
	for {
		if ss.r.Buffered() == 0 {
			// Pipelined commands are answered together (RFC 2920).
			if ss.flush() != nil {
				return
			}
		}
		// The deadline is set before the session is marked idle, so that
		// an interrupt from Shutdown always wins.
		ss.conn.SetReadDeadline(ss.deadline(ss.commandTimeout()))
		if ss.setIdle(true) {
			ss.reply(replyShutdown)
			ss.flush()
			return
		}
		line, err := readCommand(ss.r)
		closing := ss.setIdle(false)
		if closing {
			ss.reply(replyShutdown)
			ss.flush()
			return
		}
		if errors.Is(err, errLineTooLong) {
			if !ss.fail(replyLineTooLong) {
				ss.flush()
				return
			}
			continue
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				ss.reply(replyTimeout)
				ss.flush()
			}
			return
		}
		if !ss.command(line) {
			ss.flush()
			return
		}
	}
}

var errLineTooLong = errors.New("smtpd: line too long")

// readCommand reads one command line. Lines end with CRLF; a bare LF is
// tolerated at the end of a command, a CR anywhere else is not.
func readCommand(r *wipingReader) (string, error) {
	var line []byte
	tooLong := false
	for {
		frag, err := r.ReadSlice('\n')
		if err == nil {
			if !tooLong {
				line = append(line, frag...)
			}
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
		if !tooLong {
			line = append(line, frag...)
			if len(line) > maxCommandLine {
				tooLong, line = true, nil
			}
		}
	}
	if tooLong || len(line) > maxCommandLine {
		return "", errLineTooLong
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	if bytes.IndexByte(line, '\r') >= 0 || bytes.IndexByte(line, 0) >= 0 {
		return "\x00", nil // never a valid command
	}
	return string(line), nil
}

// parseCommand splits a command line into an upper-case verb and the rest.
func parseCommand(line string) (verb, arg string) {
	verb, arg, _ = strings.Cut(line, " ")
	return strings.ToUpper(verb), arg
}

// command handles one command line; it returns false to close.
func (ss *session) command(line string) bool {
	verb, arg := parseCommand(line)
	switch verb {
	case "EHLO", "HELO":
		if ss.info.LMTP {
			return ss.fail(replyUnknownCommand) // RFC 2033, section 4.1
		}
		return ss.hello(arg, verb == "EHLO") && ss.junk()
	case "LHLO":
		if !ss.info.LMTP {
			return ss.fail(replyUnknownCommand)
		}
		return ss.hello(arg, true)
	case "MAIL":
		return ss.mail(arg)
	case "RCPT":
		return ss.rcpt(arg)
	case "DATA":
		return ss.data(arg)
	case "RSET":
		if arg != "" {
			return ss.fail(replySyntax)
		}
		ss.endTx()
		ss.reply(replyOK)
		return ss.junk()
	case "NOOP":
		ss.reply(replyOK)
		return ss.junk()
	case "QUIT":
		ss.reply(replyBye)
		return false
	case "VRFY":
		// Do not reveal whether an address exists (RFC 5321, section 3.5.3).
		ss.reply(replyVrfy)
		return ss.junk()
	case "HELP":
		ss.reply(replyHelp)
		return ss.junk()
	case "STARTTLS":
		return ss.startTLS(arg)
	case "EXPN", "BDAT", "AUTH", "ETRN", "TURN", "ATRN", "BURL", "XCLIENT", "XFORWARD":
		return ss.fail(replyNotImplemented)
	default:
		return ss.fail(replyUnknownCommand)
	}
}

// validHelo accepts a domain or an address literal. Underscores, common
// in host names of Windows machines, are tolerated in a greeting.
func validHelo(arg string) bool {
	return validDomain(strings.ReplaceAll(arg, "_", "x"), false) || validAddressLiteral(arg)
}

func (ss *session) hello(arg string, extended bool) bool {
	arg = strings.TrimSpace(arg)
	if arg == "" || !validHelo(arg) {
		return ss.fail(replySyntax)
	}
	ss.info.Helo = arg
	ss.ehlo = extended
	ss.endTx() // a new greeting resets the transaction (RFC 5321, section 4.1.4)
	if !extended {
		ss.reply(Reply{250, "", ss.cfg.Hostname})
		return true
	}
	lines := []string{ss.cfg.Hostname + " greets " + arg, "PIPELINING", "SIZE " + strconv.FormatInt(ss.cfg.MaxMessageBytes, 10), "8BITMIME", "SMTPUTF8", "ENHANCEDSTATUSCODES"}
	if ss.cfg.TLS != nil && !ss.info.TLS {
		lines = append(lines, "STARTTLS")
	}
	// EHLO replies carry no enhanced status codes (RFC 2034, section 4).
	ss.w.Write(Reply{250, "", strings.Join(lines, "\n")}.format(false))
	return true
}

// cutPrefixFold removes a case-insensitive prefix.
func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

func (ss *session) mail(arg string) bool {
	if ss.info.Helo == "" {
		if ss.info.LMTP {
			return ss.fail(replyNeedLhlo)
		}
		return ss.fail(replyNeedHelo)
	}
	if ss.tx != nil {
		return ss.fail(replyNestedMail)
	}
	if ss.count.messages >= ss.cfg.MaxTransactions {
		ss.reply(replyTooManyMessages)
		return false
	}
	rest, ok := cutPrefixFold(arg, "FROM:")
	if !ok {
		return ss.fail(replySyntax)
	}
	var (
		path   Path
		params map[string]string
		err    error
	)
	if ss.info.LMTP {
		// The front mail server accepted the sender and has the message
		// already: a refusal here would make it write a notice, so the
		// sender is read leniently and parameters it should not send are
		// ignored (section 12.7).
		path, rest = lenientReversePath(strings.TrimLeft(rest, " "))
		if params, err = parseParams(rest, true); err != nil {
			params = nil
		}
	} else {
		path, rest, err = parsePath(strings.TrimLeft(rest, " "), true, true)
		if err != nil || (rest != "" && rest[0] != ' ') {
			return ss.fail(replyBadPath)
		}
		if params, err = parseParams(rest, true); err != nil {
			return ss.fail(replySyntax)
		}
	}
	if len(params) > 0 && !ss.ehlo {
		return ss.fail(replyBadParam) // no extensions after HELO (RFC 5321, section 4.1.1.11)
	}
	tx := &Transaction{Session: &ss.info, From: path}
	for k, v := range params {
		switch k {
		case "SIZE":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 || len(v) > 20 {
				if ss.info.LMTP {
					continue
				}
				return ss.fail(replySyntax)
			}
			if n > ss.cfg.MaxMessageBytes && !ss.info.LMTP {
				ss.reply(replyTooBig)
				return true
			}
			// Over LMTP the front server has accepted the message already:
			// it is read and dropped at DATA, without a refusal that would
			// make the front server write a notice.
			tx.Size = n
		case "BODY":
			if !strings.EqualFold(v, "7BIT") && !strings.EqualFold(v, "8BITMIME") && !ss.info.LMTP {
				return ss.fail(replyBadParam)
			}
		case "SMTPUTF8":
			if v != "" && !ss.info.LMTP {
				return ss.fail(replySyntax)
			}
			tx.UTF8 = true
		default:
			if !ss.info.LMTP {
				return ss.fail(replyBadParam)
			}
		}
	}
	if path.UTF8 && !tx.UTF8 && !ss.info.LMTP {
		ss.reply(replyNeedUTF8Mail)
		return true
	}
	// Over LMTP the message is there already: a lack of memory is decided
	// at DATA, where a message queued for long is not deferred forever.
	if !ss.info.LMTP && min(tx.Size, ss.cfg.MaxMessageBytes) > ss.cfg.Memory.Available() {
		ss.reply(replyNoMemory)
		return true
	}
	if r := ss.cfg.Backend.Mail(ss.ctx, &ss.info, path, tx.UTF8); r != nil && !r.OK() {
		ss.reply(*r)
		return true
	}
	ss.tx = tx
	ss.reply(replySenderOK)
	return true
}

func (ss *session) rcpt(arg string) bool {
	if ss.tx == nil {
		return ss.fail(replyNeedMail)
	}
	rest, ok := cutPrefixFold(arg, "TO:")
	if !ok {
		return ss.fail(replySyntax)
	}
	path, rest, err := parsePath(strings.TrimLeft(rest, " "), false, true)
	if err != nil || (rest != "" && rest[0] != ' ') {
		return ss.fail(replyBadPath)
	}
	if params, err := parseParams(rest, ss.tx.UTF8); err != nil {
		return ss.fail(replySyntax)
	} else if len(params) > 0 {
		return ss.fail(replyBadParam)
	}
	if path.UTF8 && !ss.tx.UTF8 {
		ss.reply(replyNeedUTF8Rcpt)
		return true
	}
	if len(ss.tx.Rcpts) >= ss.cfg.MaxRecipients {
		ss.reply(replyTooManyRcpts)
		return true
	}
	r := ss.cfg.Backend.Rcpt(ss.ctx, ss.tx, path)
	if !r.OK() {
		ss.reply(r)
		if ss.info.LMTP {
			return true // the front server already applied its own limits
		}
		ss.count.rejected++
		if ss.count.rejected >= ss.cfg.MaxRejected {
			ss.reply(Reply{421, "4.7.0", "Too many rejected recipients, closing connection"})
			return false
		}
		return true
	}
	ss.tx.Rcpts = append(ss.tx.Rcpts, path)
	ss.reply(r)
	return true
}

// protocolName is the "with" clause of the Received field (RFC 3848,
// RFC 6531 section 3.7.3).
func (ss *session) protocolName() string {
	p := "SMTP"
	switch {
	case ss.info.LMTP:
		p = "LMTP"
	case ss.ehlo:
		p = "ESMTP"
	}
	if ss.tx.UTF8 {
		p = "UTF8" + strings.TrimPrefix(p, "E")
	}
	if ss.info.TLS {
		p += "S"
	}
	return p
}

// trace builds the Return-Path and Received fields (RFC 5321, section
// 4.4). The Received field names the client by its greeting only: the
// client's IP address is deliberately left out, also when the client
// greets with an address literal.
func (ss *session) trace() []byte {
	from := ss.tx.From.Address()
	if ss.tx.From.Postmaster {
		from = "postmaster"
	}
	helo := ss.info.Helo
	if strings.HasPrefix(helo, "[") {
		helo = "unknown"
	}
	return fmt.Appendf(nil, "Return-Path: <%s>\r\nReceived: from %s by %s with %s;\r\n\t%s\r\n",
		from, helo, ss.cfg.Hostname, ss.protocolName(), ss.cfg.Now().UTC().Format(time.RFC1123Z))
}

func (ss *session) data(arg string) bool {
	if arg != "" {
		return ss.fail(replySyntax)
	}
	if ss.tx == nil {
		return ss.fail(replyNeedMail)
	}
	if len(ss.tx.Rcpts) == 0 {
		if ss.info.LMTP {
			return ss.fail(replyNoRecipientsLMTP) // RFC 2033, section 4.2
		}
		return ss.fail(replyNoRecipients)
	}
	ss.reply(replyStartData)
	if ss.flush() != nil {
		return false
	}
	tx, trace := ss.tx, ss.trace()
	ss.tx = nil
	defer tx.end()
	ss.count.messages++
	res, err := ss.readData(trace, tx.Size)
	defer res.release(ss.cfg.Memory)
	defer ss.r.Wipe() // the message passed through the receiving buffer
	if err != nil {
		if errors.Is(err, errSlowData) || isTimeout(err) {
			ss.reply(replyTimeout)
		}
		return false
	}
	var replies []Reply
	switch {
	case res.badEOL && ss.info.LMTP:
		replies = repeat(Discarded(replyBareNewline), len(tx.Rcpts))
	case res.badEOL:
		replies = repeat(replyBareNewline, len(tx.Rcpts))
	case res.tooBig && ss.info.LMTP:
		replies = repeat(Discarded(replyTooBig), len(tx.Rcpts))
	case res.tooBig:
		replies = repeat(replyTooBig, len(tx.Rcpts))
	case res.noMemory && ss.info.LMTP:
		replies = repeat(replyNoMemory, len(tx.Rcpts))
		if b, ok := ss.cfg.Backend.(UnkeptBackend); ok {
			replies = b.Unkept(ss.ctx, tx, res.head, replyNoMemory)
			for len(replies) < len(tx.Rcpts) {
				replies = append(replies, replyNoMemory)
			}
			replies = replies[:len(tx.Rcpts)]
		}
	case res.noMemory:
		replies = repeat(replyNoMemory, len(tx.Rcpts))
	default:
		res.stripReturnPath()
		replies = ss.cfg.Backend.Data(ss.ctx, tx, Message{Raw: res.buf, Data: res.buf[res.prefix:]})
		for len(replies) < len(tx.Rcpts) {
			replies = append(replies, replyLocalError)
		}
		replies = replies[:len(tx.Rcpts)]
	}
	if ss.info.LMTP {
		// One reply per accepted recipient (RFC 2033, section 4.2).
		for _, r := range replies {
			ss.reply(r)
		}
		return true
	}
	r := aggregate(replies)
	if r.OK() {
		ss.count.junk = 0
	}
	ss.reply(r)
	return true
}

func repeat(r Reply, n int) []Reply {
	out := make([]Reply, n)
	for i := range out {
		out[i] = r
	}
	return out
}

// aggregate turns per-recipient outcomes into the single SMTP reply to
// DATA. Any temporary failure makes the whole message temporary: the
// client sends it again, and the recipients that already have it are not
// served twice, because the backend remembers the messages it delivered.
// Backends check what they can at RCPT time, so this is rare. A mix of
// delivered and permanently refused recipients is also
// answered with a temporary failure, so that the refusal is repeated at
// the RCPT stage of the retry, where it reaches the sender per recipient.
func aggregate(replies []Reply) Reply {
	var ok, perm, temp *Reply
	for i := range replies {
		r := &replies[i]
		switch {
		case r.OK() && ok == nil:
			ok = r
		case r.Temporary() && temp == nil:
			temp = r
		case r.Permanent() && perm == nil:
			perm = r
		}
	}
	switch {
	case temp != nil:
		return *temp
	case perm != nil && ok != nil:
		return Reply{451, "4.3.0", "Not delivered to every recipient, try again"}
	case perm != nil:
		return *perm
	case ok != nil:
		return *ok
	}
	return replyLocalError
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (ss *session) startTLS(arg string) bool {
	switch {
	case arg != "":
		return ss.fail(replySyntax)
	case ss.cfg.TLS == nil || ss.info.LMTP:
		return ss.fail(replyTLSUnavailable)
	case ss.info.TLS:
		return ss.fail(replyTLSActive)
	}
	ss.reply(replyStartTLS)
	if ss.flush() != nil {
		return false
	}
	// Anything the client pipelined after STARTTLS arrived in plain text
	// and is thrown away (RFC 3207, section 4.2; CVE-2011-0411).
	tc := tls.Server(ss.conn, ss.cfg.TLS)
	ss.conn.SetDeadline(ss.deadline(min(ss.commandTimeout(), time.Minute)))
	if err := tc.HandshakeContext(ss.ctx); err != nil {
		return false
	}
	ss.conn.SetDeadline(time.Time{})
	ss.mu.Lock()
	ss.conn = tc
	ss.mu.Unlock()
	ss.r.Wipe()
	ss.r = newWipingReader(tc, readBufferSize)
	ss.w = bufio.NewWriter(tc)
	// The client starts over with EHLO (RFC 3207, section 4.2).
	ss.info.TLS = true
	ss.info.Helo = ""
	ss.ehlo = false
	ss.endTx()
	return true
}
