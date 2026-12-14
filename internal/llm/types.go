// Package llm implements Airlock's modular multi-provider LLM routing and
// streaming DLP proxy (/v1/models, /v1/chat/completions, /v1/responses,
// /v1/messages). It depends only on internal/broker and the standard library.
package llm

import "time"

const (
	KindOpenAI       = "openai"
	KindAnthropic    = "anthropic"
	KindGemini       = "gemini"
	KindOpenAICompat = "openai_compat"
)

const (
	SensitivityPublic       = "public"
	SensitivityInternal     = "internal"
	SensitivityConfidential = "confidential"
	SensitivityRestricted   = "restricted"
)

// Config configures the LLM proxy.
type Config struct {
	DefaultRedactProfile string
	Pseudonymize         bool
	Providers            map[string]ProviderConfig
	Routes               map[string]RouteConfig
	Quotas               Quotas
}

// ProviderConfig describes one downstream LLM backend.
type ProviderConfig struct {
	Kind             string
	BaseURL          string
	SecretRef        string
	CAFile           string
	CertFile         string
	KeyFile          string
	Sensitivity      string
	Timeout          time.Duration
	MaxFailures      int
	Cooldown         time.Duration
	HalfOpenMaxCalls int
}

// RouteConfig maps a logical model alias to candidate provider targets.
type RouteConfig struct {
	Targets []TargetConfig
	Roles   []string
	Tenants []string
}

// TargetConfig selects a provider and downstream model name.
type TargetConfig struct {
	Provider string
	Model    string
	Weight   int
	Priority int
}

// Quotas bounds per-principal and per-tenant LLM usage.
type Quotas struct {
	RPMPerPrincipal          int
	TokensPerMinutePrincipal int
	TokensPerMinuteTenant    int
}

type tokenUsage struct {
	InputTokens  int
	OutputTokens int
	TotalTokens  int
}
