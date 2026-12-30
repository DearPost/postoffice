//go:build darwin

package store

import (
	"os"

	"golang.org/x/sys/unix"
)

// fullFsyncPragmas makes SQLite flush commits and checkpoints with
// F_FULLFSYNC: on macOS a plain fsync leaves them in the drive's cache,
// where a power loss can take them.
func fullFsyncPragmas(off bool) string {
	if off {
		return ""
	}
	return "&_pragma=fullfsync(1)&_pragma=checkpoint_fullfsync(1)"
}

// walSyncer flushes the log as the commits of the database do.
func walSyncer(off bool) func(*os.File) error {
	if off {
		return func(f *os.File) error { return unix.Fsync(int(f.Fd())) }
	}
	return syncData
}
