// Package connector reaches downstream MCP servers over containerized stdio,
// Streamable HTTP, or OpenAPI. Every operations system (Kubernetes, SSH,
// databases, cloud APIs, job runners) is reached through its own MCP server.
// The package also bounds every call with timeouts, retries, concurrency,
// circuit breaking and cluster-wide quotas.
package connector

import (
	"fmt"
	"os"

	"github.com/kochabx/airlock/internal/broker"
)

// TLS configures outbound mTLS/CA verification.
type TLS struct {
	CAFile, CertFile, KeyFile string
}

// Container configures a runner-managed container MCP server.
type Container struct {
	Image     string
	Args      []string
	Network   string
	MemoryMB  int
	CPUs      float64
	PidsLimit int
	Port      int
	Path      string
	Env       map[string]string
	SecretEnv map[string]string
}

// Upstream configures one downstream.
type Upstream struct {
	TLS                *TLS
	Timeout            int
	Transport          string // stdio | http | openapi
	Endpoint           string
	SecretRef          string
	Header             string
	Container          *Container
	OpenAPI            *OpenAPI
	MaxConcurrency     int
	SchemaCheckSeconds int
	MaxDownstreamBytes int64
	CircuitBreaker     *broker.BreakerSettings

	// Runtime metadata from DB overlay.
	FromDB              bool
	AllowPrivateNetwork bool
	PinnedDigest        string
	StoreSecret         string
}

// SecretProvider resolves a named credential.
type SecretProvider interface{ Get(string) (string, error) }

// EnvSecrets reads credentials from the gateway environment.
type EnvSecrets struct{}

func (EnvSecrets) Get(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("missing secret environment variable %q", name)
	}
	return value, nil
}
