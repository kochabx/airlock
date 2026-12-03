//go:build !linux

package connector

import (
	"errors"
	"os/exec"
)

func isolate(*exec.Cmd, *Sandbox) error {
	return errors.New("sandboxing local MCP servers requires Linux")
}

func confineAndExec(limits, []string) error {
	return errors.New("sandboxing local MCP servers requires Linux")
}
