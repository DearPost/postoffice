package smtpd

import (
	"bufio"
	"bytes"
	"errors"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// dataResult is a message read after DATA. The buffer lives in memory
// only and counts against the shared Budget until released.
type dataResult struct {
	buf      []byte // trace prefix + data
	prefix   int    // length of the trace prefix
	reserved int64  // bytes taken from the budget
	tooBig   bool   // over MaxMessageBytes; the rest was read and dropped
	badEOL   bool   // a bare CR (SMTP only) or LF was seen
	noMemory bool   // the budget ran out; the rest was read and dropped
	// head is the start of the data, at most headCapture bytes, kept over
	// LMTP when the budget ran out (captureHead).
	head        []byte
	captureHead bool
}

// headCapture is how much of a message the LMTP server keeps when the
// budget runs out, outside the budget: the start of the header section,
// with the trace fields of the front server, so that the backend can still
// decide on a message the front server has queued for long. Sessions are
// few over LMTP, so this stays small.
const headCapture = 64 << 10

// release wipes the buffers, best effort, and returns their bytes to the
// budget. The message is plain text and must not linger in memory.
func (d *dataResult) release(b *Budget) {
	d.releaseBuf(b)
	clear(d.head)
	d.head = nil
}

func (d *dataResult) releaseBuf(b *Budget) {
	clear(d.buf[:cap(d.buf)])
	d.buf = nil
	b.Release(d.reserved)
	d.reserved = 0
}

// capture keeps the start of the data once the budget ran out.
func (d *dataResult) capture(frag []byte) {
	if !d.captureHead || len(d.head) >= headCapture {
		return
	}
	if d.head == nil {
		d.head = make([]byte, 0, headCapture)
	}
	d.head = append(d.head, frag[:min(len(frag), headCapture-len(d.head))]...)
}

var errSlowData = errors.New("smtpd: client sends data too slowly")

// Bounds of the first buffer reservation for a message.
const (
	minReserve      = 64 << 10
	maxFirstReserve = 1 << 20
)

// grow makes room for n more bytes, taking them from the budget. On
// failure the result is marked noMemory and the buffer is dropped, after
// its start is kept if asked for.
func (d *dataResult) grow(b *Budget, n int, limit int) bool {
	if len(d.buf)+n <= cap(d.buf) {
		return true
	}
	newCap := min(max(2*cap(d.buf), len(d.buf)+n, cap(d.buf)+growStep), limit)
	if newCap < len(d.buf)+n {
		return false
	}
	extra := int64(newCap - cap(d.buf))
	if !b.TryAcquire(extra) {
		d.noMemory = true
		d.capture(d.buf[d.prefix:])
		d.releaseBuf(b)
		return false
	}
	nb := make([]byte, len(d.buf), newCap)
	copy(nb, d.buf)
	clear(d.buf[:cap(d.buf)])
	d.buf = nb
	d.reserved += extra
	return true
}

// dataText follows where the header section of a message ends, by the rule
// shared with clients (dearpost.HeaderLine), and, over LMTP, treats bare
// CRs as Postfix does before it passes a message on (measured with Postfix
// 3.7): CRs right before the LF of a line are dropped, however many, and
// every other CR becomes a space. Where the header section ends then
// follows from the text as changed, as it does for Postfix. A Postfix in
// front never passes a bare CR on; another front server gets the same
// reading. Text that needs a change is copied into out, which is reused
// and wiped.
type dataText struct {
	lmtp   bool
	header bool // still in the header section
	line   dearpost.HeaderLine
	crs    int // CRs held back over LMTP: dropped before LF, spaces otherwise
	out    []byte
}

// maxHeldCRs bounds the CRs held back over LMTP, so that the copy of a
// fragment stays bounded: CRs beyond it become spaces at once, even if an
// LF follows. Postfix never passes on a run of CRs this long.
const maxHeldCRs = 1024

func newDataText(lmtp bool) *dataText { return &dataText{lmtp: lmtp, header: lmtp} }

// fix returns frag as the message keeps it. Over SMTP heldCR tells that a
// CR held back at the end of the fragment before is the CR of a CRLF; over
// LMTP fix holds back CRs itself.
func (t *dataText) fix(frag []byte, heldCR bool) []byte {
	if !t.lmtp {
		if !heldCR {
			return frag
		}
		t.reserve(len(frag) + 1)
		out := append(append(t.out[:0], '\r'), frag...)
		t.out = out
		return out
	}
	if t.crs == 0 && !t.header && !hasBareCR(frag) {
		return frag
	}
	t.reserve(len(frag) + t.crs)
	out := t.out[:0]
	for i, c := range frag {
		switch c {
		case '\r':
			if t.crs == maxHeldCRs {
				out = t.space(out)
			} else {
				t.crs++
			}
			continue
		case '\n':
			if t.crs > 0 {
				out = append(out, '\r')
			}
			t.crs = 0
			out = append(out, '\n')
			if t.header {
				if t.line.Kind() == dearpost.HeaderLineEnd {
					t.header = false
				} else {
					t.line.Reset(true)
				}
			}
			continue
		}
		for ; t.crs > 0; t.crs-- {
			out = t.space(out)
		}
		out = append(out, c)
		if t.header {
			t.line.Write(frag[i : i+1])
		}
	}
	t.out = out
	return out
}

// space adds a space that stands for a bare CR.
func (t *dataText) space(out []byte) []byte {
	if t.header {
		t.line.Write([]byte{' '})
	}
	return append(out, ' ')
}

// reserve makes room for n bytes in out, so that no copy is left behind
// unwiped.
func (t *dataText) reserve(n int) {
	if cap(t.out) < n {
		t.wipe()
		t.out = make([]byte, 0, max(n, 4<<10))
	}
}

// wipe clears the copies of message text.
func (t *dataText) wipe() {
	clear(t.out[:cap(t.out)])
	t.out = nil
}

// crInLine tells whether frag has a CR that is followed by anything but
// LF; a CR at its end may still be followed by one.
func crInLine(frag []byte) bool {
	for i := 0; i+1 < len(frag); i++ {
		if frag[i] == '\r' && frag[i+1] != '\n' {
			return true
		}
	}
	return false
}

// hasBareCR tells whether frag has a CR that is not the one right before
// its LF, a CR at its end included.
func hasBareCR(frag []byte) bool {
	for i, c := range frag {
		if c == '\r' && (i+1 == len(frag) || frag[i+1] != '\n') {
			return true
		}
	}
	return false
}

// readData reads the message after the 354 reply up to the line that
// holds a single dot (RFC 5321, section 4.1.1.4). The end of data is
// recognised only as CRLF "." CRLF. Over SMTP a bare LF or CR anywhere
// marks the message as bad, which closes the door to SMTP smuggling. Over
// LMTP the front mail server has accepted the message already: a bare CR
// is read as Postfix reads it (see dataText); a bare LF, which Postfix
// never sends, still marks the message as bad. Dot-stuffing is removed (section
// 4.5.2). The message is kept only up to MaxMessageBytes and only while
// the budget lasts; the rest is read and dropped so that the client gets
// a proper reply.
func (ss *session) readData(prefix []byte, declared int64) (dataResult, error) {
	lmtp := ss.info.LMTP
	maxBytes := ss.cfg.MaxMessageBytes
	limit := len(prefix) + int(maxBytes) + 2
	d := dataResult{prefix: len(prefix), captureHead: lmtp}
	// The declared SIZE is only a hint: the first reservation is capped,
	// so that idle clients declaring large messages cannot hold the budget;
	// the buffer grows as data really arrives.
	initial := len(prefix) + int(min(maxBytes, min(max(declared, minReserve), maxFirstReserve)))
	if ss.cfg.Memory.TryAcquire(int64(initial)) {
		d.reserved = int64(initial)
		d.buf = make([]byte, 0, initial)
		d.buf = append(d.buf, prefix...)
	} else {
		d.noMemory = true
	}

	start := time.Now()
	var total int64
	atLineStart := true // the reply 354 counts as the end of a line
	prevCRLF := true    // the previous line ended with CRLF
	pendingCR := false  // the previous fragment ended with CR, held back
	text := newDataText(lmtp)
	defer text.wipe()
	for {
		ss.conn.SetReadDeadline(ss.deadline(ss.cfg.DataTimeout))
		frag, err := ss.r.ReadSlice('\n')
		complete := err == nil
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return d, err
		}
		if elapsed := time.Since(start); elapsed > time.Minute && total < int64(elapsed.Seconds())*ss.cfg.MinDataRate {
			return d, errSlowData
		}
		lineEndsCRLF := false
		if complete {
			n := len(frag)
			lineEndsCRLF = n >= 2 && frag[n-2] == '\r' || n == 1 && pendingCR
		}
		if atLineStart && complete && prevCRLF && len(frag) == 3 && frag[0] == '.' && frag[1] == '\r' {
			return d, nil // CRLF "." CRLF
		}
		// Over SMTP a CR is allowed only right before LF.
		heldCR := pendingCR && frag[0] == '\n' // the CR held back from the previous fragment
		if !lmtp && (pendingCR && !heldCR || crInLine(frag)) {
			d.badEOL = true
		}
		if complete && !lineEndsCRLF {
			d.badEOL = true // bare LF
		}
		pendingCR = !complete && frag[len(frag)-1] == '\r'
		if atLineStart && frag[0] == '.' {
			frag = frag[1:] // dot-stuffing
		}
		if pendingCR && !lmtp {
			frag = frag[:len(frag)-1]
		}
		frag = text.fix(frag, heldCR)
		atLineStart = complete
		if complete {
			prevCRLF = lineEndsCRLF
		}
		total += int64(len(frag))
		if total > maxBytes {
			d.tooBig = true
		}
		if d.tooBig || d.badEOL {
			continue
		}
		if d.noMemory {
			d.capture(frag)
			continue
		}
		if !d.grow(ss.cfg.Memory, len(frag), limit) {
			if d.noMemory {
				d.capture(frag)
			} else {
				d.tooBig = true
			}
			continue
		}
		d.buf = append(d.buf, frag...)
	}
}

// stripReturnPath removes Return-Path fields, with their continuation
// lines, from the header section of the message: the final delivery adds
// the only one (RFC 5321, section 4.4), and a field the client sent would
// claim a reverse-path that was never used. The buffer is compacted in
// place and the freed tail is cleared.
func (d *dataResult) stripReturnPath() {
	msg := d.buf[d.prefix:]
	out, in := 0, 0
	dropping, afterField := false, false
	for in < len(msg) {
		end := in
		for end < len(msg) && msg[end] != '\n' {
			end++
		}
		if end < len(msg) {
			end++ // keep the LF
		}
		line := msg[in:end]
		text := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		// The header section ends as clients see it (dearpost.HeaderLine).
		kind := dearpost.HeaderLineKind(text, afterField)
		if kind == dearpost.HeaderLineEnd {
			break
		}
		if kind == dearpost.HeaderLineField {
			name := bytes.TrimRight(text[:bytes.IndexByte(text, ':')], " \t")
			dropping = bytes.EqualFold(name, []byte("Return-Path"))
		}
		afterField = true
		if !dropping {
			out += copy(msg[out:], line)
		}
		in = end
	}
	if out == in {
		return
	}
	n := copy(msg[out:], msg[in:])
	clear(msg[out+n:])
	d.buf = d.buf[:d.prefix+out+n]
}
