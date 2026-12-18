//go:build !linux && !darwin

package store

import (
	"errors"
	"os"
)

// errNoPrealloc stops the store at start on systems where the cache area
// cannot be reserved: a post office runs on Linux (or macOS for
// development).
var errNoPrealloc = errors.New("store: reserving the cache area is supported on Linux and macOS only")

func reserveSpace(*os.File, int64) error { return errNoPrealloc }

func syncData(f *os.File) error { return f.Sync() }

func allocatedBytes(*os.File) (int64, error) { return 0, errNoPrealloc }

func freeDiskBytes(*os.File) (int64, error) { return 0, errNoPrealloc }
