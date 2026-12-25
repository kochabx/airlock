// Package a2a implements Airlock's modular Agent-to-Agent (A2A) protocol
// security gateway (/.well-known/agent-card.json and /a2a). It depends only on
// internal/broker and the standard library.
package a2a

import (
	"github.com/kochabx/airlock/internal/broker/protocol"
)

const (
	HeaderDelegationChain = protocol.HeaderDelegationChain
	HeaderTraceID         = protocol.HeaderTraceID
	HeaderVersion         = "A2A-Version"
	ProtocolVersion       = "1.0"
	AgentCardPath         = "/.well-known/agent-card.json"
)

// AgentCard is the A2A discovery document served at /.well-known/agent-card.json.
type AgentCard struct {
	raw                 []byte
	Name                string           `json:"name"`
	Description         string           `json:"description"`
	SupportedInterfaces []AgentInterface `json:"supportedInterfaces"`
	DefaultInputModes   []string         `json:"defaultInputModes"`
	DefaultOutputModes  []string         `json:"defaultOutputModes"`
	Version             string           `json:"version"`
	Skills              []Skill          `json:"skills"`
	Capabilities        *CardCap         `json:"capabilities"`
}

type AgentInterface struct {
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding"`
	ProtocolVersion string `json:"protocolVersion"`
}

// CardCap describes supported A2A protocol capabilities.
type CardCap struct {
	Streaming bool `json:"streaming,omitempty"`
}

// Skill is one advertised A2A agent capability.
type Skill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

// RPCRequest is a JSON-RPC 2.0 request on /a2a.
type RPCRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      any            `json:"id,omitempty"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params,omitempty"`
}

// RPCResponse is a JSON-RPC 2.0 response from /a2a.
type RPCResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// Task is an A2A task payload or status result.
type Task struct {
	ID        string         `json:"id"`
	ContextID string         `json:"contextId"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	Status    TaskStatus     `json:"status"`
	Artifacts []Artifact     `json:"artifacts,omitempty"`
	History   []Message      `json:"history,omitempty"`
}

// TaskStatus holds the lifecycle state of an A2A task.
type TaskStatus struct {
	State   string   `json:"state"`
	Message *Message `json:"message,omitempty"`
}

// Message is an A2A message containing one or more parts.
type Message struct {
	MessageID string `json:"messageId"`
	TaskID    string `json:"taskId,omitempty"`
	ContextID string `json:"contextId,omitempty"`
	Role      string `json:"role"`
	Parts     []Part `json:"parts"`
}

// Part is one content unit in an A2A message or artifact.
type Part struct {
	URL  string `json:"url,omitempty"`
	Raw  string `json:"raw,omitempty"`
	Text string `json:"text,omitempty"`
	Data any    `json:"data,omitempty"`
}

// Artifact is an output artifact returned by an A2A agent.
type Artifact struct {
	ArtifactID string `json:"artifactId"`
	Name       string `json:"name,omitempty"`
	Parts      []Part `json:"parts"`
}
