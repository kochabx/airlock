package controlplane

import (
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
)

// Rule exposes every approved downstream tool of one backend whose name
// matches Match and not Exclude, inheriting description and schemas from
// the reviewed descriptor (see internal/exports ReviewStore). Explicit tools with the same exposed name take precedence;
// earlier rules win over later ones; unmatched tools stay hidden.
type Rule struct {
	// Name labels the rule in errors and logs.
	Name     string   `json:"name"`
	Upstream string   `json:"upstream" validate:"required"`
	Prefix   string   `json:"prefix"`
	Match    []string `json:"match" validate:"required,min=1,dive,required"`
	Exclude  []string `json:"exclude"`
	Access   string   `json:"access" validate:"oneof=deny read write"`
	Impact   string   `json:"impact"`
	ToolSpec
}

// Upstreams returns the server the rule reads from.
func (r Rule) Upstreams() []string {
	return []string{r.Upstream}
}

// ExposedName is the name agents see for a downstream tool.
func (r Rule) ExposedName(downstream string) string {
	prefix := r.Prefix
	if prefix == "" {
		prefix = r.Upstream + "."
	}
	return prefix + downstream
}

// Matches reports whether the rule covers a downstream tool name.
func (r Rule) Matches(name string) bool {
	matched := false
	for _, pattern := range r.Match {
		if ok, _ := path.Match(pattern, name); ok {
			matched = true
			break
		}
	}
	for _, pattern := range r.Exclude {
		if ok, _ := path.Match(pattern, name); ok {
			return false
		}
	}
	return matched
}

// ReviewedTool is a downstream tool descriptor and its pinned fingerprint.
type ReviewedTool struct {
	Name         string         `json:"name"`
	Description  string         `json:"description,omitempty"`
	Annotations  map[string]any `json:"annotations,omitempty"`
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
	SHA256       string         `json:"sha256"`
}

func (t ReviewedTool) Descriptor() broker.Descriptor {
	return broker.Descriptor{
		Name:         t.Name,
		Description:  t.Description,
		Annotations:  t.Annotations,
		InputSchema:  t.InputSchema,
		OutputSchema: t.OutputSchema,
	}
}

// ReviewedSet is the approved downstream descriptors, by upstream: the
// trust state rules expand from. The gateway assembles it from review
// records (internal/exports ReviewStore); it is not configuration.
type ReviewedSet struct {
	Upstreams map[string]ReviewedUpstream `json:"upstreams"`
}

type ReviewedUpstream struct {
	Tools []ReviewedTool `json:"tools"`
}

// readRooted reads a file through an os.Root on its directory, so symlinks
// cannot redirect the read outside that directory.
func readRooted(file string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(file))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.Base(file))
}

// MatchingRule returns the 1-based index of the first rule that matches
// a downstream tool of upstream, or 0 when none does. Earlier rules win, as
// in ExpandRules.
func MatchingRule(rules []Rule, upstream, tool string) int {
	for i, r := range rules {
		if slices.Contains(r.Upstreams(), upstream) && r.Matches(tool) {
			return i + 1
		}
	}
	return 0
}

// closedSchema copies a downstream input schema and rejects undeclared
// arguments, so rule-exposed tools keep the default-deny argument posture.
func closedSchema(schema map[string]any) map[string]any {
	out := maps.Clone(schema)
	if out == nil {
		out = map[string]any{}
	}
	if out["type"] == nil {
		out["type"] = "object"
	}
	out["additionalProperties"] = false
	return out
}

// ExpandRules turns rules plus the reviewed descriptors into tool
// declarations. explicit holds names declared under tools:, which always
// take precedence. It never fails on incomplete review: an upstream with
// nothing approved yet contributes no tools, and a routed tool that is not
// approved identically on every target is withheld. skipped explains each
// omission.
func ExpandRules(rules []Rule, reviewed *ReviewedSet, explicit map[string]bool) (tools []Tool, skipped []string, err error) {
	taken := maps.Clone(explicit)
	if taken == nil {
		taken = map[string]bool{}
	}
	if reviewed == nil {
		reviewed = &ReviewedSet{}
	}
	for i, rule := range rules {
		servers := rule.Upstreams()
		indexes := make([]map[string]ReviewedTool, len(servers))
		for j, server := range servers {
			locked := reviewed.Upstreams[server]
			indexes[j] = map[string]ReviewedTool{}
			for _, t := range locked.Tools {
				indexes[j][t.Name] = t
			}
		}
		for _, downstream := range reviewed.Upstreams[servers[0]].Tools {
			if !rule.Matches(downstream.Name) {
				continue
			}
			name := rule.ExposedName(downstream.Name)
			if taken[name] {
				continue
			}
			taken[name] = true
			if broker.AccessLevel(rule.Access) == broker.AccessDeny {
				continue // explicitly withheld
			}
			// A routed tool must be the same tool on every target, so one
			// exposed schema and one policy decision cover all of them.
			withheld := false
			for j, server := range servers[1:] {
				other, ok := indexes[j+1][downstream.Name]
				if !ok || other.SHA256 != downstream.SHA256 {
					skipped = append(
						skipped,
						fmt.Sprintf(
							"rule %d: %s is not approved identically on %s and %s",
							i+1,
							downstream.Name,
							servers[0],
							server,
						),
					)
					withheld = true
					break
				}
			}
			if withheld {
				continue
			}
			schema := closedSchema(downstream.InputSchema)
			description := downstream.Description
			if description == "" {
				description = downstream.Name
			}
			impact := rule.Impact
			if broker.AccessLevel(rule.Access) == broker.AccessWrite && impact == "" {
				first, _, _ := strings.Cut(description, "\n")
				impact = fmt.Sprintf("Runs %s on %s: %s", downstream.Name, rule.Upstream, truncate(first, 200))
			}
			tools = append(tools, Tool{
				Name: name, Description: description, Upstream: servers[0], Tool: downstream.Name,
				Access: rule.Access, Impact: impact, ToolSpec: rule.ToolSpec,
				InputSchema: schema, SchemaSHA256: downstream.SHA256,
			})
		}
	}
	return tools, skipped, nil
}

// truncate keeps at most n runes, so multi-byte text is never cut inside
// a character.
func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}
