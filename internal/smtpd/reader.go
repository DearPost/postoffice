package smtpd

import (
	"bufio"
	"bytes"
	"io"
)

// wipingReader is a buffered reader over a connection with the methods of
// bufio.Reader the servers use. Unlike bufio.Reader, it clears what was
// read from its buffer: when data moves within the buffer, and on Wipe.
// Messages are plain text and must not linger in memory after they are
// handled; bufio.Reader keeps the last 64 KiB read until it is overwritten.
type wipingReader struct {
	rd    io.Reader
	buf   []byte
	r, w  int // read and write positions in buf
	wiped int // buf[:wiped] holds nothing read that Wipe has not cleared
	err   error
}

func newWipingReader(rd io.Reader, size int) *wipingReader {
	return &wipingReader{rd: rd, buf: make([]byte, size)}
}

// Buffered returns the number of bytes that can be read from the buffer.
func (b *wipingReader) Buffered() int { return b.w - b.r }

// fill moves the unread bytes to the start of the buffer, clearing what is
// left behind, and reads more.
func (b *wipingReader) fill() {
	if b.r > 0 {
		n := copy(b.buf, b.buf[b.r:b.w])
		clear(b.buf[n:b.w])
		b.r, b.w, b.wiped = 0, n, 0
	}
	for range 100 {
		n, err := b.rd.Read(b.buf[b.w:])
		b.w += n
		if err != nil {
			b.err = err
			return
		}
		if n > 0 {
			return
		}
	}
	b.err = io.ErrNoProgress
}

func (b *wipingReader) readErr() error {
	err := b.err
	b.err = nil
	return err
}

// ReadSlice reads until the first delim, like bufio.Reader.ReadSlice. The
// bytes point into the buffer and stay valid until the next read or Wipe.
func (b *wipingReader) ReadSlice(delim byte) ([]byte, error) {
	search := 0
	for {
		if i := bytes.IndexByte(b.buf[b.r+search:b.w], delim); i >= 0 {
			line := b.buf[b.r : b.r+search+i+1]
			b.r += search + i + 1
			return line, nil
		}
		if b.err != nil {
			line := b.buf[b.r:b.w]
			b.r = b.w
			return line, b.readErr()
		}
		if b.Buffered() == len(b.buf) {
			b.r = b.w
			return b.buf, bufio.ErrBufferFull
		}
		search = b.w - b.r
		b.fill()
	}
}

// Peek returns the next n bytes without reading them, like
// bufio.Reader.Peek.
func (b *wipingReader) Peek(n int) ([]byte, error) {
	if n > len(b.buf) {
		return b.buf[b.r:b.w], bufio.ErrBufferFull
	}
	for b.w-b.r < n && b.err == nil {
		b.fill()
	}
	if b.w-b.r < n {
		return b.buf[b.r:b.w], b.readErr()
	}
	return b.buf[b.r : b.r+n], nil
}

// Read reads into p, like bufio.Reader.Read.
func (b *wipingReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.r == b.w {
		if b.err != nil {
			return 0, b.readErr()
		}
		b.fill()
		if b.r == b.w {
			return 0, b.readErr()
		}
	}
	n := copy(p, b.buf[b.r:b.w])
	b.r += n
	return n, nil
}

// ReadByte reads one byte.
func (b *wipingReader) ReadByte() (byte, error) {
	for b.r == b.w {
		if b.err != nil {
			return 0, b.readErr()
		}
		b.fill()
	}
	c := b.buf[b.r]
	b.r++
	return c, nil
}

// Discard skips the next n bytes and clears them at once.
func (b *wipingReader) Discard(n int) (int, error) {
	done := 0
	for done < n {
		if b.r == b.w {
			if b.err != nil {
				return done, b.readErr()
			}
			b.fill()
			continue
		}
		k := min(n-done, b.w-b.r)
		clear(b.buf[b.r : b.r+k])
		b.r += k
		done += k
	}
	return done, nil
}

// Wipe clears the bytes read since the last Wipe; unread bytes stay.
func (b *wipingReader) Wipe() {
	if b.r > b.wiped {
		clear(b.buf[b.wiped:b.r])
	}
	b.wiped = b.r
}
