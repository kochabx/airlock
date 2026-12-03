//go:build linux && amd64

package connector

import "golang.org/x/sys/unix"

const auditArch = unix.AUDIT_ARCH_X86_64

var archDenied = []uintptr{unix.SYS_IOPL, unix.SYS_IOPERM}
