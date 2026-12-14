package broker

import (
	"encoding/json/jsontext"
	"errors"
	"time"
)

type UpstreamSecretAction string

const (
	SecretKeep  UpstreamSecretAction = "keep"
	SecretSet   UpstreamSecretAction = "set"
	SecretClear UpstreamSecretAction = "clear"
)

// UpstreamRecord 是数据库中托管 upstream 的轻量载体，直接复用原生 Upstream / Rule JSON。
type UpstreamRecord struct {
	Name            string         `json:"name"`
	Enabled         bool           `json:"enabled"`
	Shadowed        bool           `json:"shadowed,omitempty"`
	ImageDigest     string         `json:"imageDigest,omitempty"` // 首次拉取后锁定的不可变 sha256:... 摘要
	Upstream        jsontext.Value `json:"upstream"`
	Rules           jsontext.Value `json:"rules"`
	HasSecret       bool           `json:"hasSecret"`
	SecretKeys      []string       `json:"secretKeys,omitempty"` // 仅暴露键名列表，绝不返回密文或明文
	SecretVersion   int64          `json:"secretVersion"`
	SecretUpdatedAt time.Time      `json:"secretUpdatedAt,omitzero"`
	Version         int64          `json:"version"`
	CreatedBy       string         `json:"createdBy"`
	UpdatedBy       string         `json:"updatedBy"`
	CreatedAt       time.Time      `json:"createdAt"`
	UpdatedAt       time.Time      `json:"updatedAt"`
}

type UpstreamHistoryEntry struct {
	Version     int64          `json:"version"`
	ImageDigest string         `json:"imageDigest,omitempty"`
	Upstream    jsontext.Value `json:"upstream"`
	Rules       jsontext.Value `json:"rules"`
	UpdatedBy   string         `json:"updatedBy"`
	UpdatedAt   time.Time      `json:"updatedAt"`
}

type UpstreamCapabilities struct {
	Enabled           bool   `json:"enabled"`
	ContainerEnabled  bool   `json:"containerEnabled"`           // true when an airlock runner is configured
	RunnerDriver      string `json:"runnerDriver,omitempty"`     // docker | kubernetes
	IsolatedNetwork   bool   `json:"isolatedNetwork"`            // runner supports isolated network mode
	AllowHostNetwork  bool   `json:"allowHostNetwork,omitempty"` // runner permits network: host
	EncryptionEnabled bool   `json:"encryptionEnabled"`          // whether secretKey is configured
	MaxUpstreams      int    `json:"maxUpstreams"`
}

type UpstreamRuntimeState struct {
	Phase               string    `json:"phase"` // pulling | starting | ready | backoff | failed
	PullProgress        int       `json:"pullProgress,omitempty"`
	LastExitCode        *int      `json:"lastExitCode,omitempty"`
	ConsecutiveFailures int       `json:"consecutiveFailures,omitempty"`
	NextRetryAt         time.Time `json:"nextRetryAt,omitzero"`
	LastError           string    `json:"lastError,omitempty"`
}

type UpstreamProbeTool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ReadOnly    bool   `json:"readOnly"`
}

type UpstreamProbeResult struct {
	Healthy     bool                `json:"healthy"`
	LatencyMS   int64               `json:"latencyMs"`
	ImageDigest string              `json:"imageDigest,omitempty"`
	Tools       []UpstreamProbeTool `json:"tools"`
	Error       string              `json:"error,omitempty"`
}

var (
	ErrUpstreamNotFound           = errors.New("dynamic upstream not found")
	ErrUpstreamConflict           = errors.New("dynamic upstream version conflict or already exists")
	ErrUpstreamStaticConflict     = errors.New("upstream name is defined in static configuration")
	ErrUpstreamDisabled           = errors.New("dynamic upstreams require durable storage")
	ErrUpstreamEncryptionRequired = errors.New("secretKey is required to store inline secrets")
	ErrUpstreamInvalid            = errors.New("invalid dynamic upstream configuration")
	ErrUpstreamLimitReached       = errors.New("dynamic upstream limit reached")
	ErrUpstreamHistoryNotFound    = errors.New("dynamic upstream history version not found")
)
