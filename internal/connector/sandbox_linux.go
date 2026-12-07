package connector

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func isolate(cmd *exec.Cmd, cfg *Sandbox) error {
	attr := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	if cfg.Namespaces {
		attr.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS
		if cfg.Network != "host" {
			attr.Cloneflags |= syscall.CLONE_NEWNET
		}
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 65534, HostID: os.Getuid(), Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 65534, HostID: os.Getgid(), Size: 1}}
		attr.GidMappingsEnableSetgroups = false
	}
	cmd.SysProcAttr = attr
	return nil
}

func confineAndExec(l limits, target []string) error {
	if l.files < 0 || l.processes < 0 || l.memoryMB < 0 {
		return fmt.Errorf("sandbox limits must not be negative")
	}
	// set applies a limit; limit 0 for an optional resource means "not
	// configured" and is skipped, required limits always apply.
	set := func(resource int, value uint64, optional bool) error {
		if value == 0 && optional {
			return nil
		}
		return unix.Setrlimit(resource, &unix.Rlimit{Cur: value, Max: value})
	}
	if err := set(unix.RLIMIT_NOFILE, uint64(l.files), true); err != nil {
		return fmt.Errorf("limit open files: %w", err)
	}
	if err := set(unix.RLIMIT_NPROC, uint64(l.processes), true); err != nil {
		return fmt.Errorf("limit processes: %w", err)
	}
	if err := set(unix.RLIMIT_AS, uint64(l.memoryMB)<<20, true); err != nil {
		return fmt.Errorf("limit memory: %w", err)
	}
	// Core dumps would write the server's memory, credentials included, to
	// disk: always off.
	if err := set(unix.RLIMIT_CORE, 0, false); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	path, err := lookPath(target[0])
	if err != nil {
		return err
	}
	// no_new_privs and the seccomp filter are per thread and survive exec,
	// so they must be installed on the thread that calls exec.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if err := installSeccomp(); err != nil {
		return fmt.Errorf("seccomp: %w", err)
	}
	//nolint:gosec // G204: path is resolved binary path inside sandbox
	return syscall.Exec(path, target, os.Environ())
}

func lookPath(name string) (string, error) {
	if len(name) > 0 && name[0] == '/' {
		return name, nil
	}
	return exec.LookPath(name)
}

// denied are syscalls a local MCP server never needs: they change mounts,
// namespaces, kernel state, or let one process inspect another.
var denied = append([]uintptr{
	unix.SYS_PTRACE, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
	unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD, unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
	unix.SYS_REBOOT, unix.SYS_SWAPON, unix.SYS_SWAPOFF, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_SETNS, unix.SYS_UNSHARE,
	unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_USERFAULTFD,
	unix.SYS_ACCT, unix.SYS_SETTIMEOFDAY, unix.SYS_CLOCK_SETTIME, unix.SYS_ADJTIMEX, unix.SYS_SETHOSTNAME, unix.SYS_SETDOMAINNAME,
}, archDenied...)

const (
	bpfLD, bpfW, bpfABS  = 0x00, 0x00, 0x20
	bpfJMP, bpfJEQ, bpfK = 0x05, 0x10, 0x00
	bpfRET               = 0x06
	retKillProcess       = 0x80000000
	retErrno             = 0x00050000
	retAllow             = 0x7fff0000
)

func stmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
func jump(k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: bpfJMP | bpfJEQ | bpfK, K: k, Jt: jt, Jf: jf}
}

// filter kills processes of a foreign architecture (which would remap
// syscall numbers) and fails denied syscalls with EPERM.
func filter() []unix.SockFilter {
	program := []unix.SockFilter{
		stmt(bpfLD|bpfW|bpfABS, 4), // seccomp_data.arch
		jump(auditArch, 1, 0),
		stmt(bpfRET|bpfK, retKillProcess),
		stmt(bpfLD|bpfW|bpfABS, 0), // seccomp_data.nr
	}
	for _, nr := range denied {
		//nolint:gosec // G115: syscall numbers fit in uint32
		program = append(program, jump(uint32(nr), 0, 1), stmt(bpfRET|bpfK, retErrno|uint32(unix.EPERM)))
	}
	return append(program, stmt(bpfRET|bpfK, retAllow))
}

func installSeccomp() error {
	program := filter()
	if len(program) > 0xffff {
		return fmt.Errorf("seccomp filter too large: %d", len(program))
	}
	//nolint:gosec // G115: seccomp BPF length bounded above
	prog := unix.SockFprog{Len: uint16(len(program)), Filter: &program[0]}
	//nolint:gosec // G103: unsafe.Pointer required by PR_SET_SECCOMP
	return unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0)
}

// killGroup kills a sandboxed server with its whole process group (it runs
// with Setpgid), so children it forked do not outlive it.
func killGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	_ = unix.Kill(-p.Pid, unix.SIGKILL)
	return p.Kill()
}
