// Package a2a implements Airlock's modular Agent-to-Agent (A2A) protocol
// security gateway (/.well-known/agent.json and /a2a). It depends only on
// internal/broker and the standard library.
package a2a

import (
	"encoding/json/v2"

	"airlock/internal/broker"
)

const (
	HeaderDelegationChain = broker.HeaderDelegationChain
	HeaderTraceID         = broker.HeaderTraceID
)

// AgentCard is the A2A discovery document served at /.well-known/agent.json.
type AgentCard struct {
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	URL          string   `json:"url,omitempty"`
	Version      string   `json:"version,omitempty"`
	Skills       []Skill  `json:"skills"`
	Capabilities *CardCap `json:"capabilities,omitempty"`
}

// CardCap describes supported A2A protocol capabilities.
type CardCap struct {
	Streaming bool `json:"streaming,omitempty"`
}

// Skill is one advertised A2A agent capability.
type Skill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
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
	ID      any       `json:"id,omitempty"`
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
	ID        string     `json:"id"`
	Agent     string     `json:"agent,omitempty"`
	Status    TaskStatus `json:"status"`
	Artifacts []Artifact `json:"artifacts,omitempty"`
	Message   *Message   `json:"message,omitempty"`
}

// TaskStatus holds the lifecycle state of an A2A task.
type TaskStatus struct {
	State   string   `json:"state"`
	Message *Message `json:"message,omitempty"`
}

// Message is an A2A message containing one or more parts.
type Message struct {
	Role  string `json:"role,omitempty"`
	Parts []Part `json:"parts"`
}

// Part is one content unit in an A2A message or artifact.
type Part struct {
	Type string         `json:"type,omitempty"`
	Text string         `json:"text,omitempty"`
	Data map[string]any `json:"data,omitempty"`
}

// Artifact is an output artifact returned by an A2A agent.
type Artifact struct {
	Name  string `json:"name,omitempty"`
	Parts []Part `json:"parts"`
}

func cloneRaw(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return v
	}
	return out
}
