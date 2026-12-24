//go:build linux || darwin

package watch

import "syscall"

// diskUsage counts what a program without privileges may still use as
// free, as df does.
func diskUsage(path string) (usage, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return usage{}, err
	}
	var f syscall.Stat_t
	if err := syscall.Stat(path, &f); err != nil {
		return usage{}, err
	}
	used := uint64(s.Blocks) - uint64(s.Bfree)
	return usage{
		Blocks: share(used, used+uint64(s.Bavail)),
		Inodes: share(uint64(s.Files)-uint64(s.Ffree), uint64(s.Files)),
		Device: uint64(f.Dev),
	}, nil
}
