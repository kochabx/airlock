//go:build linux

package connector

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestMain lets the test binary act as both the helper and the probe.
func TestMain(m *testing.M) {
	switch {
	case len(os.Args) > 1 && os.Args[1] == SandboxHelper:
		if err := SandboxMain(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
	case os.Getenv("SANDBOX_PROBE") == "1":
		probe()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// probe reports what the confined process can do.
func probe() {
	var limit unix.Rlimit
	_ = unix.Getrlimit(unix.RLIMIT_NOFILE, &limit)
	mountErr := unix.Mount("none", "/tmp", "tmpfs", 0, "")
	keyErr := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) // cannot be cleared
	_, ptraceErr := unix.PtracePeekData(1, 0, make([]byte, 1))
	interfaces, _ := net.Interfaces()
	fmt.Printf("nofile=%d mount=%v nnp=%v ptrace=%v ifaces=%d uid=%d secret=%q\n", limit.Cur, errors.Is(mountErr, unix.EPERM), keyErr != nil, errors.Is(ptraceErr, unix.EPERM), len(interfaces), os.Getuid(), os.Getenv("HOST_SECRET"))
}

func run(t *testing.T, cfg *Sandbox) (string, error) {
	SandboxSelf = func() (string, error) { return os.Executable() }
	self, _ := os.Executable()
	cmd, err := SandboxCommand(cfg, self, nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Env = []string{"SANDBOX_PROBE=1"}
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err = cmd.Run()
	if err != nil {
		err = fmt.Errorf("%w: %s", err, stderr.String())
	}
	return out.String(), err
}

func TestSeccompAndLimits(t *testing.T) {
	t.Setenv("HOST_SECRET", "leak-me")
	out, err := run(t, &Sandbox{MaxOpenFiles: 64})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nofile=64", "mount=true", "ptrace=true", `secret=""`} {
		if !strings.Contains(out, want) {
			t.Errorf("sandbox probe %q missing %q", out, want)
		}
	}
}

func TestNamespaces(t *testing.T) {
	out, err := run(t, &Sandbox{Namespaces: true, Network: "none"})
	// Restricted containers refuse user namespaces with EPERM, or do not
	// implement them at all (ENOSYS, EINVAL); any other failure is real.
	if unavailable := []error{syscall.EPERM, syscall.ENOSYS, syscall.EINVAL}; err != nil && (slices.ContainsFunc(unavailable, func(e error) bool { return errors.Is(err, e) }) ||
		strings.Contains(err.Error(), "operation not permitted") || strings.Contains(err.Error(), "function not implemented") || strings.Contains(err.Error(), "invalid argument")) {
		t.Skipf("user namespaces are not available here: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	// Only loopback exists in the new network namespace, and the process is unprivileged.
	if !strings.Contains(out, "ifaces=1") || !strings.Contains(out, "uid=65534") {
		t.Fatalf("namespaces not applied: %s", out)
	}
}
