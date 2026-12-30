//go:build !darwin

package store

import "os"

// fullFsyncPragmas is empty: elsewhere fsync reaches the disk.
func fullFsyncPragmas(bool) string { return "" }

func walSyncer(bool) func(*os.File) error { return syncData }
