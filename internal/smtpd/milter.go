package smtpd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

// The Sendmail milter protocol, version 6, as Postfix speaks it
// (MILTER_README): the mail server sends each step of an SMTP session as
// a packet, a 4-byte big-endian length followed by a command byte and its
// data, and the milter answers the steps it asked for. A post office
// behind Postfix uses it to refuse, during the SMTP session and before
// the message is queued, what can only be decided once the message is
// there: the connecting server then writes any notice, and nothing has to
// be dropped later (PROTOCOL.md, section 12.7).

// Milter commands.
const (
	milterAbort   = 'A'
	milterBody    = 'B'
	milterConnect = 'C'
	milterMacro   = 'D'
	milterEOB     = 'E'
	milterHelo    = 'H'
	milterQuitNC  = 'K'
	milterHeader  = 'L'
	milterMail    = 'M'
	milterEOH     = 'N'
	milterOptNeg  = 'O'
	milterQuit    = 'Q'
	milterRcpt    = 'R'
	milterData    = 'T'
	milterUnknown = 'U'
)

// Milter replies.
const (
	milterContinue  = 'c'
	milterReplyCode = 'y'
)

// Protocol flags of the option negotiation: steps the milter does not
// want, and steps it does not answer.
const (
	milterNoConnect = 0x1
	milterNoHelo    = 0x2
	milterNoEOH     = 0x40
	milterNRHeader  = 0x80
	milterNoUnknown = 0x100
	milterNoData    = 0x200
	milterNRConn    = 0x1000
	milterNRHelo    = 0x2000
	milterNRMail    = 0x4000
	milterNRRcpt    = 0x8000
	milterNRData    = 0x10000
	milterNRUnknown = 0x20000
	milterNREOH     = 0x40000
	milterNRBody    = 0x80000
	milterLeadSpace = 0x100000 // header values as they are, with the space after the colon
)

// milterWanted are the flags asked for: no connect, greeting, DATA or
// unknown-command steps, no answer to any step but the end of the
// message, and header values exactly as they came. Only flags the mail
// server offers are taken.
const milterWanted = milterNoConnect | milterNoHelo | milterNoEOH | milterNoUnknown | milterNoData |
	milterNRHeader | milterNRConn | milterNRHelo | milterNRMail | milterNRRcpt | milterNRData |
	milterNRUnknown | milterNREOH | milterNRBody | milterLeadSpace

const milterVersion = 6

// Limits of the milter.
const (
	maxMilterPacket = 1 << 20 // Postfix sends body chunks of 64 KiB; headers can be longer
	maxMilterRcpts  = 1000
	// smallMilterPacket is the size up to which a packet is read into the
	// session's own buffer; larger ones take memory from the budget. Body
	// chunks take none: only their length counts.
	smallMilterPacket = 4 << 10
	maxQueueID        = 64
)

// MilterMessage is a message a front mail server is receiving, as the
// milter sees it at the end of the message.
type MilterMessage struct {
	From    Path
	Rcpts   []Path
	Header  []byte // the header section with CRLF line ends, without the blank line; valid during the call only
	Size    int64  // bytes of the header section and the body
	QueueID string // the mail server's queue id (macro "i"), if it sent one
}

// MilterHandler decides on a message at its end. A reply with Code 0 or
// 2xx lets it through; 4xx and 5xx refuse it during the SMTP session.
type MilterHandler func(ctx context.Context, m *MilterMessage) Reply

// MilterConfig configures a MilterServer.
type MilterConfig struct {
	Handler MilterHandler
	// Abort, if set, is called with the queue id of a message the mail
	// server aborts before its end, if it sent one.
	Abort          func(queueID string)
	Trusted        []netip.Prefix // client networks allowed to connect; empty: unix sockets only
	MaxConns       int            // connections at the same time; default 256, Postfix opens one per SMTP session
	Memory         *Budget        // shared limit on header buffers; required
	MaxHeaderBytes int            // a larger header section is let through undecided; default 1 MiB
	Timeout        time.Duration  // waiting for the next step; default 10 minutes
}

// MilterServer is a milter for a front Postfix.
type MilterServer struct {
	cfg MilterConfig
	l   *listener
}

// NewMilterServer checks the configuration and fills in defaults.
func NewMilterServer(cfg MilterConfig) (*MilterServer, error) {
	if cfg.Handler == nil || cfg.Memory == nil {
		return nil, errors.New("smtpd: milter Handler and Memory are required")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMapConns
	}
	if cfg.MaxHeaderBytes <= 0 {
		cfg.MaxHeaderBytes = 1 << 20
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Minute
	}
	return &MilterServer{cfg: cfg, l: newListener(cfg.MaxConns, 0, true, cfg.Trusted, nil)}, nil
}

// Serve accepts connections on ln until Shutdown.
func (m *MilterServer) Serve(ln net.Listener) error { return m.l.serve(ln, m.handle) }

// Shutdown stops the server; idle connections are closed at once.
func (m *MilterServer) Shutdown(ctx context.Context) error { return m.l.shutdown(ctx) }

func (m *MilterServer) handle(c net.Conn, _ netip.Addr, register func(func())) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ic := &idleConn{c: c}
	register(ic.interrupt)
	s := &milterSession{cfg: &m.cfg, r: newWipingReader(c, 64<<10), w: c, ctx: ctx}
	defer s.abort() // a message cut off with the connection is not queued
	for ic.wait(s.r, m.cfg.Timeout) {
		c.SetReadDeadline(time.Now().Add(m.cfg.Timeout))
		c.SetWriteDeadline(time.Now().Add(m.cfg.Timeout))
		ok := s.step()
		s.r.Wipe() // the packet passed through the receiving buffer
		if !ok {
			return
		}
	}
}

// milterSession is one connection: the negotiated flags and the message
// in progress.
type milterSession struct {
	cfg   *MilterConfig
	r     *wipingReader
	w     io.Writer
	ctx   context.Context
	flags uint32 // negotiated protocol flags
	ready bool   // options negotiated

	msg       MilterMessage
	header    []byte // the header section so far, within reserved
	reserved  int64  // header bytes taken from the budget
	undecided bool   // the message cannot be judged here: let it through
	inMessage bool   // between MAIL and the end of the message
	queueID   string
	small     [smallMilterPacket]byte
}

// reset forgets the message in progress.
func (s *milterSession) reset() {
	clear(s.header[:cap(s.header)])
	s.header = nil
	s.cfg.Memory.Release(s.reserved)
	s.reserved = 0
	s.msg = MilterMessage{}
	s.undecided = false
	s.inMessage = false
}

// abort ends a message before its end.
func (s *milterSession) abort() {
	if s.inMessage && s.queueID != "" && s.cfg.Abort != nil {
		s.cfg.Abort(s.queueID)
	}
	s.reset()
	s.queueID = ""
}

// step reads and handles one packet; it returns false to close.
func (s *milterSession) step() bool {
	var head [4]byte
	if _, err := io.ReadFull(s.r, head[:]); err != nil {
		return false
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > maxMilterPacket {
		return false
	}
	cmd, err := s.r.ReadByte()
	if err != nil {
		return false
	}
	if !s.ready && cmd != milterOptNeg {
		return false
	}
	size := int(n) - 1
	if cmd == milterBody || cmd == milterEOB {
		// Only the length of the body counts: it is read and dropped.
		if _, err := s.r.Discard(size); err != nil {
			return false
		}
		s.msg.Size += int64(size)
		if cmd == milterBody {
			return s.answer(milterNRBody)
		}
		return s.endOfMessage()
	}
	var data []byte
	if size <= len(s.small) {
		data = s.small[:size]
	} else if s.cfg.Memory.TryAcquire(int64(size)) {
		data = make([]byte, size)
		defer s.cfg.Memory.Release(int64(size))
	} else {
		// No memory for it: the message is let through undecided.
		if _, err := s.r.Discard(size); err != nil {
			return false
		}
		s.undecided = true
		return s.skipped(cmd)
	}
	if _, err := io.ReadFull(s.r, data); err != nil {
		return false
	}
	defer clear(data)
	switch cmd {
	case milterOptNeg:
		return s.optneg(data)
	case milterMacro:
		s.macros(data)
		return true
	case milterConnect:
		return s.answer(milterNRConn)
	case milterHelo:
		return s.answer(milterNRHelo)
	case milterMail:
		s.reset()
		s.inMessage = true
		s.msg.From = milterSender(data)
		return s.answer(milterNRMail)
	case milterRcpt:
		p, ok := milterPath(data, false)
		if !ok || len(s.msg.Rcpts) >= maxMilterRcpts {
			s.undecided = true
		} else {
			s.msg.Rcpts = append(s.msg.Rcpts, p)
		}
		return s.answer(milterNRRcpt)
	case milterData:
		return s.answer(milterNRData)
	case milterHeader:
		s.addHeader(data)
		return s.answer(milterNRHeader)
	case milterEOH:
		return s.answer(milterNREOH)
	case milterAbort, milterQuitNC:
		s.abort()
		return true
	case milterQuit:
		return false
	case milterUnknown:
		return s.answer(milterNRUnknown)
	}
	return false // not a milter command
}

// skipped answers a step whose packet was not read for lack of memory.
func (s *milterSession) skipped(cmd byte) bool {
	switch cmd {
	case milterConnect:
		return s.answer(milterNRConn)
	case milterHelo:
		return s.answer(milterNRHelo)
	case milterMail:
		s.reset()
		s.inMessage, s.undecided = true, true
		return s.answer(milterNRMail)
	case milterRcpt:
		return s.answer(milterNRRcpt)
	case milterData:
		return s.answer(milterNRData)
	case milterHeader:
		return s.answer(milterNRHeader)
	case milterEOH:
		return s.answer(milterNREOH)
	case milterUnknown:
		return s.answer(milterNRUnknown)
	case milterMacro:
		return true
	case milterAbort, milterQuitNC:
		s.abort()
		return true
	}
	return false // the negotiation, which is small, or not a milter command
}

// endOfMessage asks the handler about the message and answers.
func (s *milterSession) endOfMessage() bool {
	r := Reply{}
	if !s.undecided && len(s.msg.Rcpts) > 0 {
		s.msg.Header = s.header
		s.msg.Size += int64(len(s.msg.Header)) + 2 // and the blank line
		s.msg.QueueID = s.queueID
		r = s.cfg.Handler(s.ctx, &s.msg)
	}
	s.reset()
	s.queueID = ""
	return s.reply(r)
}

// macros reads the macros the mail server sends before a step: the
// command they belong to, then name NUL value NUL pairs. Only the queue
// id, "i", is kept.
func (s *milterSession) macros(data []byte) {
	if len(data) < 1 {
		return
	}
	fields := bytes.Split(data[1:], []byte{0})
	for i := 0; i+1 < len(fields); i += 2 {
		if name := string(fields[i]); name == "i" || name == "{i}" {
			if id := string(fields[i+1]); id != "" && len(id) <= maxQueueID && isQueueID(id) {
				s.queueID = id
			}
		}
	}
}

// isQueueID accepts the characters of Postfix queue ids, short and long.
func isQueueID(id string) bool {
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// optneg answers the option negotiation: version 6, no changes to
// messages, and the steps of milterWanted that the mail server offers.
func (s *milterSession) optneg(data []byte) bool {
	if len(data) < 12 {
		return false
	}
	version := binary.BigEndian.Uint32(data[0:4])
	offered := binary.BigEndian.Uint32(data[8:12])
	if version < 2 {
		return false
	}
	s.flags = milterWanted & offered
	s.ready = true
	out := make([]byte, 13)
	out[0] = milterOptNeg
	binary.BigEndian.PutUint32(out[1:5], min(version, milterVersion))
	binary.BigEndian.PutUint32(out[5:9], 0) // no actions: the message is never changed
	binary.BigEndian.PutUint32(out[9:13], s.flags)
	return s.send(out)
}

// answer continues a step unless the mail server expects no answer to it.
func (s *milterSession) answer(noReply uint32) bool {
	if s.flags&noReply != 0 {
		return true
	}
	return s.send([]byte{milterContinue})
}

// reply answers the end of a message: continue, or a refusal with its
// SMTP reply.
func (s *milterSession) reply(r Reply) bool {
	if r.Code < 400 || r.Code > 599 {
		return s.send([]byte{milterContinue})
	}
	text := r.String()
	if len(text) > maxPolicyAction {
		text = text[:maxPolicyAction]
	}
	return s.send(append(append([]byte{milterReplyCode}, text...), 0))
}

func (s *milterSession) send(pkt []byte) bool {
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(pkt)))
	_, err := s.w.Write(append(head[:], pkt...))
	return err == nil
}

// addHeader adds one field, given as name NUL value NUL, with LF line ends
// in folded values; the field is rebuilt with CRLF line ends. With the
// flag milterLeadSpace the value is everything after the colon, and the
// field is rebuilt byte for byte, so that a line of 998 characters stays
// 998 (section 12.5). Without it the mail server removes one space after
// the colon (Postfix, Sendmail) and the field is rebuilt with ": ", one
// character longer than it was if the colon had no space after it.
func (s *milterSession) addHeader(data []byte) {
	if s.undecided {
		return
	}
	name, rest, ok := bytes.Cut(data, []byte{0})
	if !ok {
		s.undecided = true
		return
	}
	value, _, _ := bytes.Cut(rest, []byte{0})
	need := len(name) + len(value) + 4 + bytes.Count(value, []byte("\n"))
	if len(s.header)+need > s.cfg.MaxHeaderBytes {
		s.undecided = true // judged after queueing, from the whole message
		return
	}
	if s.reserved < int64(len(s.header)+need) {
		grow := max(int64(need), 16<<10)
		if !s.cfg.Memory.TryAcquire(grow) {
			s.undecided = true
			return
		}
		s.reserved += grow
	}
	// The buffer grows only into the reservation, and the old one is wiped:
	// no copy of the header section is left behind.
	if cap(s.header) < len(s.header)+need {
		h := make([]byte, len(s.header), s.reserved)
		copy(h, s.header)
		clear(s.header[:cap(s.header)])
		s.header = h
	}
	s.header = append(s.header, name...)
	s.header = append(s.header, ':')
	if s.flags&milterLeadSpace == 0 {
		s.header = append(s.header, ' ')
	}
	for i, c := range value {
		if c == '\n' && (i == 0 || value[i-1] != '\r') {
			s.header = append(s.header, '\r')
		}
		s.header = append(s.header, c)
	}
	s.header = append(s.header, '\r', '\n')
}

// milterSender reads the sender of MAIL leniently, like ParseSender.
func milterSender(data []byte) Path {
	arg, _, _ := bytes.Cut(data, []byte{0})
	s := strings.TrimSpace(string(arg))
	s = strings.TrimSuffix(strings.TrimPrefix(s, "<"), ">")
	return ParseSender(s)
}

// milterPath reads the address of RCPT: the first NUL-terminated
// argument, in angle brackets. Postfix sends the SMTP form.
func milterPath(data []byte, allowNull bool) (Path, bool) {
	arg, _, ok := bytes.Cut(data, []byte{0})
	if !ok {
		return Path{}, false
	}
	s := strings.TrimSpace(string(arg))
	if !strings.HasPrefix(s, "<") {
		s = "<" + s + ">"
	}
	p, rest, err := parsePath(s, allowNull, true)
	if err != nil || rest != "" {
		return Path{}, false
	}
	return p, true
}
