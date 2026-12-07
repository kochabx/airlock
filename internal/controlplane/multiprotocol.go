package controlplane

// A2A configures the modular Agent-to-Agent protocol security gateway
// (/.well-known/agent.json and /a2a).
type A2A struct {
	Enabled         bool                `json:"enabled"`
	PublicURL       string              `json:"publicUrl" validate:"omitempty,url"`
	MaxHops         int                 `json:"maxHops" validate:"min=0,max=32"`
	CardPollSeconds int                 `json:"cardPollSeconds" validate:"min=0,max=3600"`
	Agents          map[string]A2AAgent `json:"agents" validate:"dive"`
}

// A2AAgent describes one downstream A2A agent reachable through the gateway.
type A2AAgent struct {
	Endpoint       string   `json:"endpoint" validate:"required,url"`
	SecretRef      string   `json:"secretRef"`
	TLS            *TLS     `json:"tls"`
	Roles          []string `json:"roles"`
	Tenants        []string `json:"tenants"`
	Access         string   `json:"access" validate:"omitempty,oneof=read write destructive"`
	Approval       bool     `json:"approval"`
	Impact         string   `json:"impact"`
	PinnedCardHash string   `json:"pinnedCardHash"`
	TimeoutSeconds int      `json:"timeoutSeconds" validate:"min=0,max=3600"`
}

// LLM configures the modular multi-provider LLM routing and streaming DLP proxy
// (/v1/models, /v1/chat/completions, /v1/responses, /v1/messages).
type LLM struct {
	Enabled              bool   `json:"enabled"`
	DefaultRedactProfile string `json:"defaultRedactProfile" validate:"omitempty,oneof=standard strict strict_pii_and_secrets"`
	Pseudonymize         bool   `json:"pseudonymize"`

	Providers map[string]LLMProvider `json:"providers" validate:"dive"`
	Routes    map[string]LLMRoute    `json:"routes" validate:"dive"`
	Quotas    LLMQuotas              `json:"quotas"`
}

// LLMProvider is a downstream LLM API backend.
type LLMProvider struct {
	Kind            string `json:"kind" validate:"required,oneof=openai anthropic gemini openai_compat"`
	BaseURL         string `json:"baseUrl" validate:"required,url"`
	SecretRef       string `json:"secretRef"`
	TLS             *TLS   `json:"tls"`
	Sensitivity     string `json:"sensitivity" validate:"omitempty,oneof=public internal confidential restricted"`
	TimeoutSeconds  int    `json:"timeoutSeconds" validate:"min=0,max=3600"`
	MaxFailures     int    `json:"maxFailures" validate:"min=0,max=100"`
	CooldownSeconds int    `json:"cooldownSeconds" validate:"min=0,max=3600"`
}

// LLMRoute maps a logical model alias to one or more prioritized/weighted
// provider targets.
type LLMRoute struct {
	Targets []LLMTarget `json:"targets" validate:"min=1,dive"`
	Roles   []string    `json:"roles"`
	Tenants []string    `json:"tenants"`
}

// LLMTarget selects a provider and downstream model name for a route.
type LLMTarget struct {
	Provider string `json:"provider" validate:"required"`
	Model    string `json:"model" validate:"required"`
	Weight   int    `json:"weight" validate:"min=0,max=1000"`
	Priority int    `json:"priority" validate:"min=0,max=100"`
}

// LLMQuotas bounds per-principal and per-tenant LLM usage.
type LLMQuotas struct {
	RPMPerPrincipal          int `json:"rpmPerPrincipal" validate:"min=0"`
	TokensPerMinutePrincipal int `json:"tokensPerMinutePrincipal" validate:"min=0"`
	TokensPerMinuteTenant    int `json:"tokensPerMinuteTenant" validate:"min=0"`
}
