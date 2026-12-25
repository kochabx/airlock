//go:build linux

package plugin

import "syscall"

// hookProcAttr starts a hook in its own process group and kills it when
// the gateway dies, so a crash never leaves a hook (or its children) behind.
func hookProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
