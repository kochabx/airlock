package controlplane

import (
	"context"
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
	MemoryMB     int               `json:"memoryMb,omitempty"`
	CPUs         float64           `json:"cpus,omitempty"`
	PidsLimit    int               `json:"pidsLimit,omitempty"`
	Port         int               `json:"port,omitempty"` // 0 = stdio via bridge; >0 = native Streamable HTTP port
	Path         string            `json:"path,omitempty"` // HTTP path when Port > 0 (default "/mcp")
	Env          map[string]string `json:"env,omitempty"`
	SpecHash     string            `json:"specHash"`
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
