package controlplane

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"airlock/internal/broker"
)

// Rule exposes every approved downstream tool of one backend whose name
// matches Match and not Exclude, inheriting description and schemas from
// the reviewed descriptor (see internal/exports ReviewStore). Explicit tools with the same exposed name take precedence;
// earlier rules win over later ones; unmatched tools stay hidden.
type Rule struct {
	MaxItems    int               `json:"maxItems" validate:"min=0,max=10000"`
	Projection  []string          `json:"projection"`
	Aliases     []string          `json:"aliases"`
	Keywords    []string          `json:"keywords"`
	ContextArgs map[string]string `json:"contextArgs"`
	// Name labels the rule in errors and logs.
	Name        string      `json:"name"`
	Upstream    string      `json:"upstream" validate:"required_without=RouteByArg,excluded_with=RouteByArg"`
	RouteByArg  *RouteByArg `json:"routeByArg"`
	Prefix      string      `json:"prefix"`
	Match       []string    `json:"match" validate:"required,min=1,dive,required"`
	Exclude     []string    `json:"exclude"`
	Access      string      `json:"access" validate:"oneof=deny read write"`
	Scope       string      `json:"scope" validate:"omitempty,oneof=namespace upstream"`
	Approval    bool        `json:"approval"`
	Impact      string      `json:"impact"`
	Roles       []string    `json:"roles"`
	Tenants     []string    `json:"tenants"`
	Timeout     int         `json:"timeoutSeconds" validate:"min=0,max=300"`
	Retries     int         `json:"retries" validate:"min=0,max=3"`
	Concurrency int         `json:"concurrency" validate:"min=0,max=128"`
	Rate        int         `json:"ratePerSecond" validate:"min=0,max=1000"`
	MaxBytes    int         `json:"maxBytes" validate:"min=0,max=1048576"`
	MaxLines    int         `json:"maxLines" validate:"min=0,max=10000"`
	// CacheSeconds reuses a read tool's identical result for this long
	// (same caller, credential and arguments); 0 only merges in-flight calls.
	CacheSeconds int        `json:"cacheSeconds" validate:"min=0,max=300"`
	MaxTokens    int        `json:"maxTokens" validate:"min=0,max=1000000"`
	RedactFields []string   `json:"redactFields"`
	Canonical    *Canonical `json:"canonical"`
	// SecretRef is leased per call and sent to an HTTP MCP backend, so one
	// downstream can serve a read rule with a read-only token and a write
	// rule with a write token.
	SecretRef string `json:"secretRef"`
	// Dry run for MCP write tools: call dryRunTool (default: the tool
	// itself) with the call's arguments plus dryRunArgs, e.g.
	// {"dryRun": "All"}. statusTool reports how an execution ended.
	DryRunTool string         `json:"dryRunTool"`
	DryRunArgs map[string]any `json:"dryRunArgs"`
	StatusTool string         `json:"statusTool"`
	// ParamLocks and ParamLockMode apply to every tool the rule exposes
	// (see Tool.ParamLocks).
	ParamLocks    map[string]any `json:"paramLocks"`
	ParamLockMode string         `json:"paramLockMode" validate:"omitempty,oneof=reject override"`
}

// RouteByArg exposes one tool per downstream tool name and sends each call
// to the server named by the value of Arg, for example cluster: dev | prod.
// The gateway adds Arg to the exposed schema as a required enum of the
// target names, takes the environment for policy from the target (never
// from the model), and with Strip removes Arg before forwarding.
type RouteByArg struct {
	Arg     string                 `json:"arg" validate:"required,max=64"`
	Strip   bool                   `json:"strip"`
	Targets map[string]RouteTarget `json:"targets" validate:"required,min=1,dive,keys,required,max=64,endkeys"`
}

// RouteTarget is where one routing value leads.
type RouteTarget struct {
	Upstream    string `json:"upstream" validate:"required"`
	Environment string `json:"environment"`
	SecretRef   string `json:"secretRef"`
}

var routeArg = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// Servers returns every server the rule reads from.
func (r Rule) Upstreams() []string {
	if r.RouteByArg == nil {
		return []string{r.Upstream}
	}
	var out []string
	for _, key := range slices.Sorted(maps.Keys(r.RouteByArg.Targets)) {
		if server := r.RouteByArg.Targets[key].Upstream; !slices.Contains(out, server) {
			out = append(out, server)
		}
	}
	return out
}

func (r Rule) checkRoute() error {
	route := r.RouteByArg
	if route == nil {
		return nil
	}
	if !routeArg.MatchString(route.Arg) {
		return fmt.Errorf("routeByArg.arg %q must be a plain identifier", route.Arg)
	}
	if r.Prefix == "" {
		return errors.New("routeByArg needs a prefix for the exposed tool names")
	}
	if r.SecretRef != "" {
		return errors.New("set secretRef on each routeByArg target, not on the rule")
	}
	for key := range route.Targets {
		if !routeArg.MatchString(strings.ReplaceAll(key, "-", "_")) {
			return fmt.Errorf("routeByArg target %q must be a plain name", key)
		}
	}
	return nil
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
			if rule.RouteByArg != nil {
				var err error
				if schema, err = routedSchema(schema, rule.RouteByArg); err != nil {
					return nil, nil, fmt.Errorf("rule %d: %s: %w", i+1, downstream.Name, err)
				}
			}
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
				Name: name, Description: description, Upstream: servers[0], Tool: downstream.Name, Route: rule.RouteByArg,
				Access: rule.Access, Scope: rule.Scope, Approval: rule.Approval, Impact: impact, Roles: rule.Roles, Tenants: rule.Tenants,
				Timeout: rule.Timeout, Retries: rule.Retries, Concurrency: rule.Concurrency, Rate: rule.Rate,
				MaxBytes: rule.MaxBytes, MaxLines: rule.MaxLines, CacheSeconds: rule.CacheSeconds, MaxTokens: rule.MaxTokens,
				RedactFields: rule.RedactFields, Canonical: rule.Canonical, SecretRef: rule.SecretRef,
				DryRunTool: rule.DryRunTool, DryRunArgs: rule.DryRunArgs, StatusTool: rule.StatusTool,
				MaxItems: rule.MaxItems, Projection: rule.Projection, Aliases: rule.Aliases, Keywords: rule.Keywords,
				ContextArgs: rule.ContextArgs,
				ParamLocks:  rule.ParamLocks, ParamLockMode: rule.ParamLockMode,
				InputSchema: schema, SchemaSHA256: downstream.SHA256,
			})
		}
	}
	return tools, skipped, nil
}

// routedSchema adds the routing argument as a required enum of the target
// names. A stripped argument must not collide with a downstream argument.
func routedSchema(schema map[string]any, route *RouteByArg) (map[string]any, error) {
	properties, _ := schema["properties"].(map[string]any)
	properties = maps.Clone(properties)
	if properties == nil {
		properties = map[string]any{}
	}
	existing, collides := properties[route.Arg].(map[string]any)
	if collides && route.Strip {
		return nil, fmt.Errorf(
			"routing argument %q is also a downstream argument; set strip: false to forward it",
			route.Arg,
		)
	}
	keys := slices.Sorted(maps.Keys(route.Targets))
	enum := make([]any, len(keys))
	for i, k := range keys {
		enum[i] = k
	}
	property := map[string]any{
		"type":        "string",
		"enum":        enum,
		"description": "Target to run against: " + strings.Join(keys, ", ") + ".",
	}
	if description, ok := existing["description"].(string); ok && description != "" {
		property["description"] = description
	}
	properties[route.Arg] = property
	schema["properties"] = properties
	required, _ := schema["required"].([]any)
	if !slices.Contains(required, any(route.Arg)) {
		required = append(slices.Clone(required), route.Arg)
	}
	schema["required"] = required
	return schema, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
