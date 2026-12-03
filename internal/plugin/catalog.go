package plugin

import (
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
)

// Settings selects and authorizes plugins.
type Settings struct {
	Directory string
	Enabled   []string
	Grant     map[string]Grant
	// Decode reads plugin.yaml; nil uses the strict built-in decoder.
	Decode Decoder
}

// Grant is what an operator allows one plugin.
type Grant struct {
	Capabilities []string
	Credentials  map[string]string
}

// ToolRef is the part of an exposed tool that plugins may constrain.
type ToolRef struct {
	Name, Upstream, Risk, SchemaSHA256 string
	InputSchema                        map[string]any
	RedactFields                       []string
}

// Overlay checks plugin contributions against the exposed tools. It returns
// validated plugin backends by name and the tools with pack schema
// constraints and redaction rules applied. existing names configured backends.
func Overlay(existing map[string]bool, tools []ToolRef, plugins []Loaded) (map[string]Upstream, []ToolRef, error) {
	tools = slices.Clone(tools)
	backends := map[string]Upstream{}
	for _, p := range plugins {
		id := p.Metadata.Name
		if source := p.Spec.Upstream; source != nil {
			if existing[id] {
				return nil, nil, fmt.Errorf("duplicate backend %q", id)
			}
			if err := validateUpstream(source); err != nil {
				return nil, nil, fmt.Errorf("plugin %q: %w", id, err)
			}
			backends[id] = *source
			for _, tool := range tools {
				if tool.Upstream == id && tool.Risk != "" && tool.Risk != "unknown" && (!strings.HasPrefix(tool.Name, id+".") || tool.SchemaSHA256 == "") {
					return nil, nil, fmt.Errorf("plugin tool %q requires namespace %q and schema_sha256", tool.Name, id)
				}
			}
		}
		if p.Metadata.Kind != "Pack" {
			continue
		}
		exposed := map[string]int{}
		for i, tool := range tools {
			exposed[tool.Name] = i
		}
		for _, tool := range p.Spec.Tools {
			name := tool.Name
			i, ok := exposed[name]
			if !ok || !strings.HasPrefix(name, id+".") {
				return nil, nil, fmt.Errorf("pack tool %q is not exposed in exports.yaml under namespace %q", name, id)
			}
			if tool.InputSchema != nil {
				base := tools[i].InputSchema
				joined := maps.Clone(base)
				var constraints []any
				if existing, exists := base["allOf"]; exists {
					var valid bool
					constraints, valid = existing.([]any)
					if !valid {
						return nil, nil, fmt.Errorf("invalid base allOf for %q", name)
					}
				}
				joined["allOf"] = append(slices.Clone(constraints), tool.InputSchema)
				tools[i].InputSchema = joined
			}
		}
		for name, fields := range p.Spec.Redact {
			i, ok := exposed[name]
			if !ok || !strings.HasPrefix(name, id+".") {
				return nil, nil, fmt.Errorf("pack redact references undeclared tool %q", name)
			}
			tools[i].RedactFields = append(slices.Clone(tools[i].RedactFields), fields...)
		}
	}
	return backends, tools, nil
}

func validateUpstream(source *Upstream) error {
	switch source.Transport {
	case "stdio":
		if !filepath.IsAbs(source.Command) || source.Endpoint != "" {
			return fmt.Errorf("invalid stdio server")
		}
	case "http":
		endpoint, err := url.Parse(source.Endpoint)
		if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" || source.Command != "" || len(source.Args) != 0 || (endpoint.Scheme != "https" && (endpoint.Scheme != "http" || source.Credential != "")) {
			return fmt.Errorf("invalid HTTP server")
		}
	default:
		return fmt.Errorf("invalid plugin transport %q", source.Transport)
	}
	return nil
}
