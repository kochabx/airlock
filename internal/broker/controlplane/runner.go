package controlplane

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RunnerMount describes a read-only Kubernetes Secret or ConfigMap volume mount.
type RunnerMount struct {
	Kind      string `json:"kind" validate:"required,oneof=secret configMap"`
	Name      string `json:"name" validate:"required,max=253"`
	MountPath string `json:"mountPath" validate:"required,max=256"`
	Key       string `json:"key,omitempty" validate:"omitempty,max=253"`
}

// RunnerWorkload describes a single container-managed MCP server workload
// reconciled by an airlock runner.
type RunnerWorkload struct {
	Name         string            `json:"name"`
	Image        string            `json:"image"`
	PinnedDigest string            `json:"pinnedDigest,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Network      string            `json:"network,omitempty"` // none (default) | isolated | host
	EgressAllow  []string          `json:"egressAllow,omitempty"`
	MemoryMB     int               `json:"memoryMb,omitempty"`
	CPUs         float64           `json:"cpus,omitempty"`
	PidsLimit    int               `json:"pidsLimit,omitempty"`
	Port         int               `json:"port,omitempty"` // 0 = stdio via bridge; >0 = native Streamable HTTP port
	Path         string            `json:"path,omitempty"` // HTTP path when Port > 0 (default "/mcp")
	Env          map[string]string `json:"env,omitempty"`
	Mounts       []RunnerMount     `json:"mounts,omitempty"`
	SpecHash     string            `json:"specHash"`
}

// EgressRule represents a parsed IPv4 CIDR and optional TCP port for isolated network allowlisting.
type EgressRule struct {
	CIDR string
	Port int
}

var linkLocalPrefix = netip.MustParsePrefix("169.254.0.0/16")

// ParseEgressRule validates and normalizes an egress allowlist entry (IP, CIDR, IP:port, or CIDR:port).
func ParseEgressRule(raw string) (EgressRule, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return EgressRule{}, fmt.Errorf("empty egress rule")
	}

	var hostPart, portStr string
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		if colon := strings.IndexByte(s[slash:], ':'); colon >= 0 {
			hostPart = s[:slash+colon]
			portStr = s[slash+colon+1:]
		} else {
			hostPart = s
		}
	} else if h, p, err := net.SplitHostPort(s); err == nil {
		hostPart = h
		portStr = p
	} else {
		hostPart = s
	}

	var port int
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return EgressRule{}, fmt.Errorf("invalid egress port %q in %q", portStr, raw)
		}
		port = p
	}

	var prefix netip.Prefix
	if strings.Contains(hostPart, "/") {
		p, err := netip.ParsePrefix(hostPart)
		if err != nil {
			return EgressRule{}, fmt.Errorf("invalid egress CIDR %q: %w", raw, err)
		}
		prefix = p
	} else {
		addr, err := netip.ParseAddr(hostPart)
		if err != nil {
			return EgressRule{}, fmt.Errorf("invalid egress IP %q: %w", raw, err)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}

	if !prefix.Addr().Is4() {
		return EgressRule{}, fmt.Errorf("only IPv4 egress rules are supported: %q", raw)
	}
	if prefix.Bits() == 0 {
		return EgressRule{}, fmt.Errorf("egress rule %q is too broad", raw)
	}
	if prefix.Overlaps(linkLocalPrefix) {
		return EgressRule{}, fmt.Errorf("egress rule %q overlaps reserved link-local range 169.254.0.0/16", raw)
	}

	return EgressRule{
		CIDR: prefix.Masked().String(),
		Port: port,
	}, nil
}

var (
	mountNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	mountKeyPattern  = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)
	forbiddenMounts  = []string{
		"/proc",
		"/sys",
		"/dev",
		"/tmp",
		"/airlock-bin",
		"/etc/passwd",
		"/etc/group",
		"/etc/hosts",
		"/etc/resolv.conf",
	}
)

const MaxRunnerMounts = 16

// ValidateRunnerMounts validates Kubernetes Secret / ConfigMap mount entries.
func ValidateRunnerMounts(mounts []RunnerMount) error {
	if len(mounts) > MaxRunnerMounts {
		return fmt.Errorf("too many mounts (%d > %d)", len(mounts), MaxRunnerMounts)
	}
	seen := make([]string, 0, len(mounts))
	for i, m := range mounts {
		if m.Kind != "secret" && m.Kind != "configMap" {
			return fmt.Errorf("mount[%d]: invalid kind %q (expected secret or configMap)", i, m.Kind)
		}
		if m.Name == "" || len(m.Name) > 253 || !mountNamePattern.MatchString(m.Name) {
			return fmt.Errorf("mount[%d]: invalid resource name %q", i, m.Name)
		}
		if strings.HasPrefix(m.Name, "airlock-") {
			return fmt.Errorf("mount[%d]: resource name %q cannot use reserved airlock- prefix", i, m.Name)
		}
		if err := validateMountPath(m.MountPath); err != nil {
			return fmt.Errorf("mount[%d]: %w", i, err)
		}
		if m.Key != "" {
			if len(m.Key) > 253 || m.Key == "." || m.Key == ".." || !mountKeyPattern.MatchString(m.Key) {
				return fmt.Errorf("mount[%d]: invalid key %q", i, m.Key)
			}
		}
		for _, prev := range seen {
			if m.MountPath == prev {
				return fmt.Errorf("mount[%d]: duplicate mountPath %q", i, m.MountPath)
			}
			if strings.HasPrefix(m.MountPath, prev+"/") || strings.HasPrefix(prev, m.MountPath+"/") {
				return fmt.Errorf("mount[%d]: mountPath %q conflicts with %q", i, m.MountPath, prev)
			}
		}
		seen = append(seen, m.MountPath)
	}
	return nil
}

func validateMountPath(p string) error {
	if p == "" || len(p) > 256 {
		return fmt.Errorf("mountPath must be 1..256 characters")
	}
	if !strings.HasPrefix(p, "/") || p == "/" {
		return fmt.Errorf("mountPath %q must be a non-root absolute path", p)
	}
	for i := range len(p) {
		if p[i] <= ' ' || p[i] == 0x7f {
			return fmt.Errorf("mountPath %q cannot contain whitespace or control characters", p)
		}
	}
	if path.Clean(p) != p {
		return fmt.Errorf("mountPath %q must be a clean canonical path", p)
	}
	for _, bad := range forbiddenMounts {
		if p == bad || strings.HasPrefix(p, bad+"/") {
			return fmt.Errorf("mountPath %q is under reserved path %q", p, bad)
		}
	}
	return nil
}

// RunnerImageMeta holds immutable OCI image metadata resolved by a runner.
type RunnerImageMeta struct {
	Digest     string   `json:"digest"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	User       string   `json:"user,omitempty"`
}

// RunnerCapabilities describes the execution capabilities of a connected runner.
type RunnerCapabilities struct {
	Driver          string `json:"driver"` // docker | kubernetes
	IsolatedNetwork bool   `json:"isolatedNetwork"`
	EgressAllow     bool   `json:"egressAllow"`
	MaxWorkloads    int    `json:"maxWorkloads"`
}

// RunnerLogLine is one raw stderr/container log line reported by a runner.
// Gateways MUST scrub lines through egress DLP before logging or exposing them.
type RunnerLogLine struct {
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	Line string    `json:"line"`
}

// RunnerLogs is a bounded tail of container stderr/log lines.
type RunnerLogs struct {
	Lines     []RunnerLogLine `json:"lines"`
	Dropped   uint64          `json:"dropped,omitempty"`
	Truncated uint64          `json:"truncated,omitempty"`
}

// RunnerClient is the gateway's port to an airlock runner control + data plane.
type RunnerClient interface {
	Endpoint() string
	Token() string
	Capabilities(ctx context.Context) (RunnerCapabilities, error)
	ResolveImage(ctx context.Context, image string) (RunnerImageMeta, error)
	Reconcile(ctx context.Context, revision int64, workloads []RunnerWorkload) error
	Status(ctx context.Context) (map[string]UpstreamRuntimeState, error)
	Logs(ctx context.Context, name string, sinceSeq uint64) (RunnerLogs, error)
	Check(ctx context.Context) error
	Close() error
}
