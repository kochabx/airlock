//go:build unix

package plugin

import (
	"os"
	"syscall"
)

// signalGroup signals the hook's whole process group (it runs with
// Setpgid), then the hook itself.
func signalGroup(p *os.Process, sig syscall.Signal) error {
	_ = syscall.Kill(-p.Pid, sig)
	return p.Signal(sig)
}
