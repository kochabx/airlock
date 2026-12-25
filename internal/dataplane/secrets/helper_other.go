//go:build !unix

package secrets

import "os/exec"

func configureHelperProcess(*exec.Cmd) func() { return func() {} }
