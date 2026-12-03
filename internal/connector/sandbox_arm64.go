//go:build linux && arm64

package connector

import "golang.org/x/sys/unix"

const auditArch = unix.AUDIT_ARCH_AARCH64

var archDenied = []uintptr{}
