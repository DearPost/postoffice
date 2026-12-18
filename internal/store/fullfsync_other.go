//go:build !darwin

package store

// fullFsyncPragmas is empty: elsewhere fsync reaches the disk.
func fullFsyncPragmas(bool) string { return "" }
