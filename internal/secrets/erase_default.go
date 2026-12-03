//go:build !goexperiment.runtimesecret

package secrets

// protect runs f directly. Without GOEXPERIMENT=runtimesecret the broker
// only zeroes the byte buffers it controls (see wipe).
func protect(f func()) { f() }

const eraseSupported = false
