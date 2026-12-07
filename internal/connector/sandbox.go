// Sandboxing isolates local stdio MCP servers. The gateway starts the
// server through a small re-exec helper ("airlock sandbox-exec") that applies
// resource limits, no_new_privs and a seccomp filter, then execs the server,
// all inside fresh Linux namespaces with an empty environment.

package connector

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strconv"
)

// SandboxHelper is the CLI subcommand that runs Main.
const SandboxHelper = "sandbox-exec"

// SandboxSelf is the executable that contains the helper; tests override it.
var SandboxSelf = os.Executable

// Command returns an exec.Cmd that runs command under cfg. With a nil
// config it runs the command directly.
func SandboxCommand(cfg *Sandbox, command string, args []string) (*exec.Cmd, error) {
	//nolint:gosec,noctx // G204: operator-configured upstream command; long-lived process
	if cfg == nil {
		return exec.Command(command, args...), nil
	}
	self, err := SandboxSelf()
	if err != nil {
		return nil, err
	}
	argv := []string{SandboxHelper,
		"--nofile=" + strconv.Itoa(cfg.MaxOpenFiles), "--nproc=" + strconv.Itoa(cfg.MaxProcesses),
		"--memory-mb=" + strconv.Itoa(cfg.MaxMemoryMB), "--dir=" + cfg.WorkDir, "--"}
	target := append([]string{command}, args...)
	if len(cfg.Wrapper) > 0 {
		// An external wrapper such as bwrap or runsc provides the filesystem view.
		target = append(append([]string{}, cfg.Wrapper...), target...)
	}
	//nolint:gosec,noctx // G204: re-executes self sandbox helper; long-lived process
	cmd := exec.Command(self, append(argv, target...)...)
	if err := isolate(cmd, cfg); err != nil {
		return nil, err
	}
	return cmd, nil
}

// Main is the helper entry point: it confines itself and execs the target.
func SandboxMain(args []string) error {
	flags := flag.NewFlagSet(SandboxHelper, flag.ContinueOnError)
	nofile := flags.Int("nofile", 0, "")
	nproc := flags.Int("nproc", 0, "")
	memory := flags.Int("memory-mb", 0, "")
	dir := flags.String("dir", "", "")
	if err := flags.Parse(args); err != nil {
		return err
	}
	target := flags.Args()
	if len(target) == 0 {
		return errors.New("sandbox-exec needs a command")
	}
	if *dir != "" {
		if err := os.Chdir(*dir); err != nil {
			return fmt.Errorf("sandbox work dir: %w", err)
		}
	}
	return confineAndExec(limits{files: *nofile, processes: *nproc, memoryMB: *memory}, target)
}

type limits struct {
	files, processes, memoryMB int
}
