// Package connector reaches downstream MCP servers over stdio (in a sandbox)
// or Streamable HTTP. Every operations system (Kubernetes, SSH, databases,
// cloud APIs, job runners) is reached through its own MCP server. The
// package also bounds every call with timeouts, retries, concurrency,
// circuit breaking and cluster-wide quotas.
package connector

import (
	"fmt"
	"os"

	"github.com/kochabx/airlock/internal/broker"
)

// Server configures one downstream.
type Upstream struct {
	CAFile string
	// CertFile/KeyFile present a reloading client certificate (mTLS).
	CertFile, KeyFile string
	Timeout           int
	Transport         string // stdio | http | openapi
	Endpoint          string
	SecretEnv         string
	Header            string
	Command           string
	Args              []string
	PassEnv           []string
	Sandbox           *Sandbox
	// OpenAPI configures transport openapi (Endpoint is the base URL).
	OpenAPI *OpenAPI
	// MCP backends: in-flight call slots (default 32), how long a pin check
	// stays valid (default 30s; negative checks every call), and the largest
	// HTTP response body accepted (default 16 MiB).
	MaxConcurrency     int
	SchemaCheckSeconds int
	MaxResponseBytes   int64
	// CircuitBreaker tunes fast-fail for an unhealthy MCP backend (nil uses defaults).
	CircuitBreaker *broker.BreakerSettings
}

// Sandbox isolates a local stdio MCP server through the re-exec process helper.
type Sandbox struct {
	Namespaces   bool
	Network      string
	Wrapper      []string
	MaxMemoryMB  int
	MaxProcesses int
	MaxOpenFiles int
	WorkDir      string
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
