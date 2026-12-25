//go:build unix && !linux

package plugin

import "syscall"

// hookProcAttr starts a hook in its own process group (no parent-death
// signal outside Linux).
func hookProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }
