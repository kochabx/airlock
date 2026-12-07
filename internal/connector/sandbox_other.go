//go:build !linux

package connector

import (
	"errors"
	"os"
	"os/exec"
)

func isolate(*exec.Cmd, *Sandbox) error {
	return errors.New("sandboxing local MCP servers requires Linux")
}

func confineAndExec(limits, []string) error {
	return errors.New("sandboxing local MCP servers requires Linux")
}

func killGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}
