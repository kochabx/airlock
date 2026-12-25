package controlplane

import brokercp "github.com/kochabx/airlock/internal/broker/controlplane"

// SeedTool declares one tool's initial governance spec in a --seed-file.
type SeedTool struct {
	Upstream   string `json:"upstream" yaml:"upstream"`
	Downstream string `json:"downstream" yaml:"downstream"`
	brokercp.ToolSpec
}

// SeedVariant declares a derived tool variant in a --seed-file.
type SeedVariant struct {
	Name       string `json:"name" yaml:"name"`
	Upstream   string `json:"upstream" yaml:"upstream"`
	Downstream string `json:"downstream" yaml:"downstream"`
	Enabled    *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	brokercp.VariantSpec
}

// SeedDocument is the declarative bootstrap format accepted by --seed-file.
type SeedDocument struct {
	Upstreams map[string]Upstream     `json:"upstreams,omitempty" yaml:"upstreams,omitempty"`
	Tools     []SeedTool              `json:"tools,omitempty" yaml:"tools,omitempty"`
	Variants  []SeedVariant           `json:"variants,omitempty" yaml:"variants,omitempty"`
	Resources []brokercp.ResourceSpec `json:"resources,omitempty" yaml:"resources,omitempty"`
	Prompts   []brokercp.PromptSpec   `json:"prompts,omitempty" yaml:"prompts,omitempty"`
}
