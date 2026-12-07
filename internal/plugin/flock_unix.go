//go:build unix

package plugin

import (
	"errors"
	"os"
	"syscall"
)

// flock takes an exclusive, non-blocking advisory lock. The kernel drops it
// when the process dies, so a crashed install never leaves a stale lock.
func flock(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return errors.New("lock is held by another process")
	}
	return err
}
