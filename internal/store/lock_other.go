//go:build !linux && !darwin && !windows

package store

import "os"

func lockFile(*os.File) error { return errNoPrealloc }
