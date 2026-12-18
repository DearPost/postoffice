//go:build unix

package pushgw

import (
	"errors"
	"os"
	"syscall"
)

// lockFile takes an exclusive lock on path, a directory or a file that is
// created if missing, until unlock is called or the process ends. It fails
// with errLocked if another holder has it.
func lockFile(path string, create bool) (unlock func(), err error) {
	var f *os.File
	if create {
		f, err = os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600)
	} else {
		f, err = os.Open(path)
	}
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errLocked
		}
		return nil, err
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
