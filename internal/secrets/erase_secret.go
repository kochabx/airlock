//go:build goexperiment.runtimesecret

package secrets

import "runtime/secret"

// protect runs credential handling under runtime/secret: the stack and
// registers f used are erased when it returns, and heap values it created
// are erased once they become unreachable (linux/amd64 and linux/arm64).
func protect(f func()) { secret.Do(f) }

// eraseSupported reports whether this build erases credential memory.
const eraseSupported = true
