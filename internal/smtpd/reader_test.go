package smtpd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// The wiping reader reads as bufio.Reader does, whatever the reads of the
// connection return.
func TestWipingReaderReadsAsBufio(t *testing.T) {
	text := []byte(strings.Repeat("line one\r\n", 50) + strings.Repeat("x", 300) + "\r\nlast")
	ops := func(r interface {
		ReadSlice(byte) ([]byte, error)
		ReadByte() (byte, error)
		Discard(int) (int, error)
		Peek(int) ([]byte, error)
		Read([]byte) (int, error)
	}) string {
		var out strings.Builder
		p := make([]byte, 7)
		for i := 0; ; i++ {
			var err error
			switch i % 5 {
			case 0:
				var s []byte
				s, err = r.ReadSlice('\n')
				out.WriteString("S" + string(s))
			case 1:
				var c byte
				c, err = r.ReadByte()
				out.WriteString("B" + string(c))
			case 2:
				var n int
				n, err = r.Discard(3)
				out.WriteString("D" + string(rune('0'+n)))
			case 3:
				var s []byte
				s, err = r.Peek(2)
				out.WriteString("P" + string(s))
			case 4:
				var n int
				n, err = r.Read(p)
				out.WriteString("R" + string(p[:n]))
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				out.WriteString("|full|")
				continue
			}
			if err != nil {
				out.WriteString("|" + err.Error())
				return out.String()
			}
		}
	}
	for _, wrap := range []func(io.Reader) io.Reader{
		func(r io.Reader) io.Reader { return r },
		iotest.OneByteReader,
		iotest.HalfReader,
		iotest.DataErrReader,
	} {
		want := ops(bufio.NewReaderSize(wrap(bytes.NewReader(text)), 64))
		got := ops(newWipingReader(wrap(bytes.NewReader(text)), 64))
		if got != want {
			t.Errorf("wiping reader:\n%q\nbufio:\n%q", got, want)
		}
	}
}

// What was read is gone from the buffer after Wipe; what is unread stays.
func TestWipingReaderWipes(t *testing.T) {
	r := newWipingReader(strings.NewReader("SECRET line\r\nnext\r\n"), 4096)
	if _, err := r.ReadSlice('\n'); err != nil {
		t.Fatal(err)
	}
	r.Wipe()
	if bytes.Contains(r.buf, []byte("SECRET")) {
		t.Error("read text left in the buffer")
	}
	if s, err := r.ReadSlice('\n'); err != nil || string(s) != "next\r\n" {
		t.Errorf("unread text: %q %v", s, err)
	}
}

// An LMTP session leaves no text of a message in its receiving buffer
// once the message is handled.
func TestSessionWipesReceivingBuffer(t *testing.T) {
	srv, err := NewServer(Config{Mode: LMTP, Hostname: "b.test", Backend: &fakeBackend{rcpt: map[string]Reply{}}, Memory: NewBudget(1 << 20), CommandTimeout: time.Second, DataTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	ss := &session{srv: srv, cfg: &srv.cfg, conn: server, r: newWipingReader(server, readBufferSize), w: bufio.NewWriter(server),
		info: Session{LMTP: true}, end: time.Now().Add(time.Minute), ctx: context.Background()}
	done := make(chan struct{})
	go func() {
		ss.run()
		server.Close()
		close(done)
	}()
	go io.Copy(io.Discard, client)
	client.Write([]byte("LHLO front.b.test\r\nMAIL FROM:<a@example.org>\r\nRCPT TO:<x@b.test>\r\nDATA\r\n" +
		"Subject: SECRET\r\n\r\nSECRET body\r\n.\r\nQUIT\r\n"))
	<-done
	client.Close()
	if bytes.Contains(ss.r.buf, []byte("SECRET")) {
		t.Error("message text left in the receiving buffer")
	}
}

// A milter session clears the body packets it drops, and the header
// packets it read, from its receiving buffer.
func TestMilterWipesReceivingBuffer(t *testing.T) {
	opt := make([]byte, 12)
	binary.BigEndian.PutUint32(opt[0:4], 6)
	binary.BigEndian.PutUint32(opt[8:12], postfixOffer)
	in := bytes.Join([][]byte{
		milterPacket(milterOptNeg, opt),
		milterPacket(milterMail, cstr("<a@b.test>")),
		milterPacket(milterRcpt, cstr("<c@d.test>")),
		milterPacket(milterHeader, cstr("Subject", "SECRET subject")),
		milterPacket(milterBody, []byte("SECRET body")),
		milterPacket(milterEOB),
	}, nil)
	cfg := &MilterConfig{
		Handler: func(context.Context, *MilterMessage) Reply { return Reply{} },
		Memory:  NewBudget(1 << 20),
	}
	var out bytes.Buffer
	s := &milterSession{cfg: cfg, r: newWipingReader(bytes.NewReader(in), 4096), w: &out, ctx: context.Background()}
	for s.step() {
		s.r.Wipe()
	}
	s.r.Wipe()
	if bytes.Contains(s.r.buf, []byte("SECRET")) {
		t.Error("message text left in the receiving buffer")
	}
}
