package controlplane

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
)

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
	Files        map[string]string `json:"files,omitempty"`
	SpecHash     string            `json:"specHash"`
}

// ValidateSecretFilePath validates a container mount path for a secret file.
func ValidateSecretFilePath(p string) error {
	if p == "" || len(p) > 256 || strings.ContainsAny(p, " \t\r\n\x00") {
		return fmt.Errorf("secret file path must be non-empty, <=256 chars, and contain no whitespace or NUL")
	}
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "/" {
		return fmt.Errorf("secret file path %q must be a clean absolute file path", p)
	}
	for _, blocked := range []string{"/proc", "/sys", "/dev", "/airlock-bin", "/etc/passwd", "/etc/shadow"} {
		if p == blocked || strings.HasPrefix(p, blocked+"/") {
			return fmt.Errorf("secret file path %q targets a protected path", p)
		}
	}
	return nil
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

// RunnerImageMeta holds immutable OCI image metadata resolved by a runner.
type RunnerImageMeta struct {
	Digest     string   `json:"digest"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	User       string   `json:"user,omitempty"`
}

// RunnerCapabilities describes the execution capabilities of a connected runner.
type RunnerCapabilities struct {
	Driver           string `json:"driver"` // docker | kubernetes
	IsolatedNetwork  bool   `json:"isolatedNetwork"`
	AllowHostNetwork bool   `json:"allowHostNetwork"`
	MaxWorkloads     int    `json:"maxWorkloads"`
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
