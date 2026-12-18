//go:build darwin

package store

// fullFsyncPragmas makes SQLite flush commits and checkpoints with
// F_FULLFSYNC: on macOS a plain fsync leaves them in the drive's cache,
// where a power loss can take them.
func fullFsyncPragmas(off bool) string {
	if off {
		return ""
	}
	return "&_pragma=fullfsync(1)&_pragma=checkpoint_fullfsync(1)"
}
