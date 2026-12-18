package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// The cache area is one preallocated file. The first block is a header that
// names the area; envelope bodies occupy whole blocks after it. A body may
// span several extents (scatter-gather), so a fragmented area still holds
// an envelope as long as enough free blocks exist.
//
// Every body is sealed with its own random key, kept in SQLite next to the
// item. Freed blocks are not overwritten: once the item row and its key are
// deleted (SQLite runs with secure_delete), the ciphertext left in the area
// cannot be read by anyone. The seal also detects a torn or corrupted body.
const (
	blockSize  = 4096
	areaHeader = blockSize // offset of the first data block
	areaMagic  = "DPCACHE1"

	sealTag = 16
	bodyKey = 32
)

// Bodies are sealed in chunks, so that no body is ever held in memory
// whole to seal or open it, and a body can be written and read from any
// chunk on. items.seal says how a body is sealed:
const (
	// sealV1: chunks of 1 MiB bound to the item's kind and id; bodies
	// written before uploads were streamed.
	sealV1 = 1
	// sealV2: chunks of ChunkSize bound to the item's ref, so a body is
	// sealed as it arrives, before its envelope id is known.
	sealV2 = 2
)

// ChunkSize is the plaintext size of one sealed chunk of a new body. An
// upload keeps whole chunks; a read starts at a chunk.
const ChunkSize = 64 << 10

// MinAreaBytes is the smallest area: the header and one maximum-size
// envelope with room to spare.
const MinAreaBytes = 64 << 20

// extent is a run of whole blocks in the area, in bytes.
type extent struct {
	off, len int64
}

func (e extent) end() int64 { return e.off + e.len }

func roundUp(n, to int64) int64 { return (n + to - 1) / to * to }

// chunkLen is the plaintext size of a chunk of seal version v.
func chunkLen(v int) int64 {
	if v == sealV1 {
		return 1 << 20
	}
	return ChunkSize
}

// sealedLenV is the size of a body of n bytes sealed with version v.
func sealedLenV(v int, n int64) int64 {
	c := chunkLen(v)
	chunks := max(1, (n+c-1)/c)
	return n + chunks*sealTag
}

// sealedLen is the size of a new body of n bytes once sealed.
func sealedLen(n int) int64 { return sealedLenV(sealV2, int64(n)) }

// sealer seals and opens the chunks of one body.
type sealer struct {
	v    int
	ref  int64
	kind string // sealV1 only
	id   []byte // sealV1 only
	aead cipher.AEAD
}

func newSealer(v int, key []byte, ref int64, kind string, id []byte) (*sealer, error) {
	if v != sealV1 && v != sealV2 {
		return nil, fmt.Errorf("store: unknown seal version %d", v)
	}
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return &sealer{v: v, ref: ref, kind: kind, id: id, aead: g}, nil
}

func (s *sealer) chunk() int64 { return chunkLen(s.v) }

// stride is the size of a sealed chunk in the area.
func (s *sealer) stride() int64 { return s.chunk() + sealTag }

// aad binds a chunk to its body, its position and whether it is the last
// one, so chunks cannot be swapped, reordered or cut off.
func (s *sealer) aad(c int64, last bool) []byte {
	if s.v == sealV1 {
		return bodyAAD(s.kind, s.id, uint32(c), last)
	}
	b := make([]byte, 0, 40)
	b = append(b, "dearpost-cache-body-v2\x00"...)
	b = binary.BigEndian.AppendUint64(b, uint64(s.ref))
	b = binary.BigEndian.AppendUint32(b, uint32(c))
	if last {
		return append(b, 1)
	}
	return append(b, 0)
}

// seal seals chunk c in place: p holds its plaintext and must have room
// for the tag.
func (s *sealer) seal(p []byte, c int64, last bool) []byte {
	return s.aead.Seal(p[:0], chunkNonce(uint32(c)), p, s.aad(c, last))
}

// open opens a sealed chunk in place.
func (s *sealer) open(ct []byte, c int64, last bool) ([]byte, error) {
	pt, err := s.aead.Open(ct[:0], chunkNonce(uint32(c)), ct, s.aad(c, last))
	if err != nil {
		return nil, ErrBodyDamaged
	}
	return pt, nil
}

// writeAtExtents writes p at offset off of the sealed bytes that the
// extents hold.
func writeAtExtents(f io.WriterAt, exts []extent, p []byte, off int64) error {
	for _, e := range exts {
		if len(p) == 0 {
			return nil
		}
		if off >= e.len {
			off -= e.len
			continue
		}
		k := min(int64(len(p)), e.len-off)
		if _, err := f.WriteAt(p[:k], e.off+off); err != nil {
			return err
		}
		p = p[k:]
		off = 0
	}
	if len(p) > 0 {
		return errors.New("store: body larger than its extents")
	}
	return nil
}

// readAtExtents fills p from offset off of the sealed bytes that the
// extents hold. A body that ends outside the area reads as ErrBodyDamaged.
func readAtExtents(f io.ReaderAt, exts []extent, p []byte, off int64) error {
	for _, e := range exts {
		if len(p) == 0 {
			return nil
		}
		if off >= e.len {
			off -= e.len
			continue
		}
		k := min(int64(len(p)), e.len-off)
		n, err := f.ReadAt(p[:k], e.off+off)
		if err != nil && !(errors.Is(err, io.EOF) && int64(n) == k) {
			if errors.Is(err, io.EOF) {
				return ErrBodyDamaged // the area ends inside the body
			}
			return fmt.Errorf("store: read cache area: %w", err)
		}
		p = p[k:]
		off = 0
	}
	if len(p) > 0 {
		return ErrBodyDamaged
	}
	return nil
}

// area is the open area file.
type area struct {
	f    *os.File
	path string
	id   [16]byte
	sync groupSync
	// chunkDelay is Options.ChunkDelay.
	chunkDelay time.Duration
}

// pace waits, in tests that model a slow machine, as long as reading n
// chunks takes there.
func (a *area) pace(n int64) {
	if a.chunkDelay > 0 && n > 0 {
		time.Sleep(time.Duration(n) * a.chunkDelay)
	}
}

func openArea(path string) (*area, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("store: %s is in use by another post office: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	if errors.Is(statErr, os.ErrNotExist) {
		// Make the new directory entry durable.
		if d, err := os.Open(filepath.Dir(path)); err == nil {
			d.Sync()
			d.Close()
		}
	}
	a := &area{f: f, path: path}
	a.sync.init(func() error { return syncData(f) })
	return a, nil
}

func (a *area) close() error { return a.f.Close() }

// fileSize returns the logical size of the area file.
func (a *area) fileSize() (int64, error) {
	fi, err := a.f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// reserve makes the area exactly size bytes long with every block
// allocated, failing with a clear message when the disk is too small.
func (a *area) reserve(size int64) error {
	cur, err := a.fileSize()
	if err != nil {
		return err
	}
	if size > cur {
		if free, err := freeDiskBytes(a.f); err == nil && free < size-cur {
			return fmt.Errorf("store: cannot reserve %d bytes for the envelope cache at %s: only %d bytes free on that disk; free space or lower the cache size", size, a.path, free)
		}
	}
	if err := reserveSpace(a.f, size); err != nil {
		return fmt.Errorf("store: cannot reserve %d bytes for the envelope cache at %s: %w", size, a.path, err)
	}
	return syncData(a.f)
}

// truncate shrinks the area file to size bytes, releasing the disk space.
func (a *area) truncate(size int64) error {
	if err := a.f.Truncate(size); err != nil {
		return err
	}
	return syncData(a.f)
}

// readHeader returns the area id written in the header, or ok=false if the
// file has no valid header.
func (a *area) readHeader() (id [16]byte, ok bool, err error) {
	var h [len(areaMagic) + 16]byte
	n, err := a.f.ReadAt(h[:], 0)
	if errors.Is(err, io.EOF) || n < len(h) {
		return id, false, nil
	}
	if err != nil {
		return id, false, err
	}
	if string(h[:len(areaMagic)]) != areaMagic {
		return id, false, nil
	}
	copy(id[:], h[len(areaMagic):])
	return id, true, nil
}

// writeHeader names the area with a new random id.
func (a *area) writeHeader() error {
	if _, err := rand.Read(a.id[:]); err != nil {
		return err
	}
	h := make([]byte, areaHeader)
	copy(h, areaMagic)
	copy(h[len(areaMagic):], a.id[:])
	if _, err := a.f.WriteAt(h, 0); err != nil {
		return err
	}
	return syncData(a.f)
}

// bodyAAD binds a sealed chunk to its item, its position and whether it is
// the last chunk, so chunks cannot be swapped, reordered or cut off.
func bodyAAD(kind string, id []byte, chunk uint32, last bool) []byte {
	var b bytes.Buffer
	b.WriteString("dearpost-cache-body-v1\x00")
	b.WriteString(kind)
	b.WriteByte(0)
	b.Write(id)
	var n [5]byte
	binary.BigEndian.PutUint32(n[:4], chunk)
	if last {
		n[4] = 1
	}
	b.Write(n[:])
	return b.Bytes()
}

// chunkNonce is unique per chunk of one body; every body has its own key.
func chunkNonce(chunk uint32) []byte {
	var n [12]byte
	binary.BigEndian.PutUint32(n[8:], chunk)
	return n[:]
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// ErrBodyDamaged means a body in the cache area does not read back as it
// was written.
var ErrBodyDamaged = errors.New("store: cache body does not authenticate")

// readBody reads a body of size bytes from the extents and opens it in
// place: one buffer of the sealed size, no second copy.
func readBody(f *os.File, exts []extent, size int64, sl *sealer) ([]byte, error) {
	sealed := sealedLenV(sl.v, size)
	buf := make([]byte, sealed)
	if err := readAtExtents(f, exts, buf, 0); err != nil {
		return nil, err
	}
	stride := sl.stride()
	chunks := (sealed + stride - 1) / stride
	out := 0
	for c := int64(0); c < chunks; c++ {
		lo := c * stride
		hi := min(lo+stride, sealed)
		pt, err := sl.open(buf[lo:hi], c, c == chunks-1)
		if err != nil {
			return nil, err
		}
		out += copy(buf[out:], pt)
	}
	return buf[:out:out], nil
}

// groupSync coalesces concurrent fsync calls: one sync that starts after a
// caller's writes covers every caller waiting at that time. After a failed
// sync the area is considered broken: on Linux a failed fsync may drop dirty
// pages, so no later write can be trusted to be durable.
type groupSync struct {
	fn      func() error
	mu      sync.Mutex
	cond    *sync.Cond
	started uint64
	done    uint64
	running bool
	broken  error
}

func (g *groupSync) init(fn func() error) {
	g.fn = fn
	g.cond = sync.NewCond(&g.mu)
}

// Sync returns once all writes issued before the call are durable.
func (g *groupSync) Sync() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	want := g.started + 1
	for g.broken == nil && g.done < want {
		if g.running {
			g.cond.Wait()
			continue
		}
		g.running = true
		g.started++
		gen := g.started
		g.mu.Unlock()
		err := g.fn()
		g.mu.Lock()
		g.running = false
		g.done = gen
		if err != nil && g.broken == nil {
			g.broken = fmt.Errorf("%w: sync failed: %w", ErrAreaBroken, err)
		}
		g.cond.Broadcast()
	}
	return g.broken
}

// Broken returns the error that broke the area, if any.
func (g *groupSync) Broken() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.broken
}
