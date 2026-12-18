//go:build linux

package store

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// reserveSpace makes the file at least size bytes long with every block up
// to size allocated on disk. fallocate with mode 0 allocates the range, fills holes
// and extends the file; it is a no-op for blocks already allocated.
func reserveSpace(f *os.File, size int64) error {
	for {
		err := unix.Fallocate(int(f.Fd()), 0, 0, size)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EOPNOTSUPP) {
			return fmt.Errorf("the file system does not support fallocate; put the cache on ext4 or xfs: %w", err)
		}
		if err != nil {
			return fmt.Errorf("fallocate: %w", err)
		}
		return nil
	}
}

// syncData flushes written data to stable storage.
func syncData(f *os.File) error {
	for {
		err := unix.Fdatasync(int(f.Fd()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}
