// Package connector reaches downstream MCP servers over containerized stdio,
// Streamable HTTP, or OpenAPI. Every operations system (Kubernetes, SSH,
// databases, cloud APIs, job runners) is reached through its own MCP server.
// The package also bounds every call with timeouts, retries, concurrency,
// circuit breaking and cluster-wide quotas.
package connector

import (
	"github.com/kochabx/airlock/internal/broker"
)

type TLS = broker.TLSFiles

// Upstream configures one downstream.
type Upstream struct {
	TLS                *TLS
	Timeout            int
	Transport          string // stdio | http | openapi
	Endpoint           string
	SecretRef          string
	Header             string
	OpenAPI            *OpenAPI
	MaxConcurrency     int
	SchemaCheckSeconds int
	MaxDownstreamBytes int64
	CircuitBreaker     *broker.BreakerSettings

	// Runtime metadata from DB overlay.
	FromDB       bool
	PinnedDigest string
	StoreSecret  string
}
