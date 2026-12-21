package plugin

// Overlay merges what enabled plugins contribute (upstreams and pack schema
// constraints) into the tools exposed by exports.yaml.

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
)

// ToolRef is the part of an exposed tool that plugins may constrain.
type ToolRef struct {
	Name, Upstream, Access, SchemaSHA256 string
	InputSchema                          map[string]any
	RedactFields                         []string
}

// Overlay checks plugin contributions against the exposed tools. It returns
// validated plugin backends by name and the tools with pack schema
// constraints and redaction rules applied. existing names configured backends.
func Overlay(existing map[string]bool, tools []ToolRef, plugins []Loaded) (map[string]Upstream, []ToolRef, error) {
	tools = slices.Clone(tools)
	backends := map[string]Upstream{}
	exposed := make(map[string]int, len(tools))
	for i, tool := range tools {
		exposed[tool.Name] = i
	}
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
				if tool.Upstream == id && tool.Access != "" && broker.AccessLevel(tool.Access) != broker.AccessDeny &&
					(!strings.HasPrefix(tool.Name, id+".") || tool.SchemaSHA256 == "") {
					return nil, nil, fmt.Errorf("plugin tool %q requires namespace %q and schemaSha256", tool.Name, id)
				}
			}
		}
		if p.Metadata.Kind != "Pack" {
			continue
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
				if joined == nil {
					joined = map[string]any{}
				}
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
	case broker.TransportStdio:
		if strings.TrimSpace(source.Image) == "" || source.Endpoint != "" {
			return fmt.Errorf("invalid stdio server")
		}
	case broker.TransportHTTP:
		endpoint, err := url.Parse(source.Endpoint)
		if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" ||
			source.Image != "" ||
			len(source.Args) != 0 ||
			(endpoint.Scheme != "https" && (endpoint.Scheme != "http" || source.Credential != "")) {
			return fmt.Errorf("invalid HTTP server")
		}
	default:
		return fmt.Errorf("invalid plugin transport %q", source.Transport)
	}
	return nil
}
