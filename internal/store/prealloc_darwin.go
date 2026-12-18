//go:build darwin

package store

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// reserveSpace makes the file exactly size bytes long with every block
// allocated on disk. F_PREALLOCATE allocates relative to the physical end
// of the file; ftruncate then sets the logical size over the allocation.
func reserveSpace(f *os.File, size int64) error {
	alloc, err := allocatedBytes(f)
	if err != nil {
		return err
	}
	if need := size - alloc; need > 0 {
		st := unix.Fstore_t{Flags: unix.F_ALLOCATECONTIG | unix.F_ALLOCATEALL, Posmode: unix.F_PEOFPOSMODE, Length: need}
		if err := unix.FcntlFstore(f.Fd(), unix.F_PREALLOCATE, &st); err != nil {
			// No contiguous run that large: accept fragmented allocation.
			st = unix.Fstore_t{Flags: unix.F_ALLOCATEALL, Posmode: unix.F_PEOFPOSMODE, Length: need}
			if err := unix.FcntlFstore(f.Fd(), unix.F_PREALLOCATE, &st); err != nil {
				return fmt.Errorf("F_PREALLOCATE: %w", err)
			}
		}
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() != size {
		return f.Truncate(size)
	}
	return nil
}

// syncData flushes written data to stable storage. On macOS fsync leaves
// data in the drive cache; F_FULLFSYNC flushes it.
func syncData(f *os.File) error {
	if _, err := unix.FcntlInt(f.Fd(), unix.F_FULLFSYNC, 0); err != nil {
		return f.Sync()
	}
	return nil
}
