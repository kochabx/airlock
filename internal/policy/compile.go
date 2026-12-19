// Package policy is the gateway's layered OPA decision point. Four layers are
// evaluated for every call and merged monotonically: guardrails,
// asset policy, the tenant/RBAC allow-list, and custom or
// plugin layers. Lower layers can only deny or tighten obligations.
package policy

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
)

//go:embed guardrails.rego assets.rego tenant.rego
var embedded embed.FS

// Source is a set of custom policy modules and data from a directory or bundle.
type Source struct {
	Modules  map[string]string
	Data     map[string]any
	Revision string
}

// Compiled is an immutable, prepared policy set.
type Compiled struct {
	version    string
	guardrails map[string]bool
	query      rego.PreparedEvalQuery
	// customs are the custom packages loaded; each must produce a decision.
	customs []string
}

func (c *Compiled) Version() string { return c.version }

func (c *Compiled) Guardrails() map[string]bool { return maps.Clone(c.guardrails) }

const (
	layerGuardrails = "guardrails"
	layerAssets     = "assets"
	layerTenant     = "tenant"
	layerCustom     = "custom"
)

var builtinLayers = []string{layerGuardrails, layerAssets, layerTenant}

const layerQuery = `x := {
	"guardrails": data.airlock.guardrail_layer.decision,
	"assets": data.airlock.assets.decision,
	"tenant": data.airlock.tenant.decision,
	"custom": {name: d | d := data.airlock.custom[name].decision},
}`

// restricted removes builtins that would let policy reach the network or the host.
func restricted() *ast.Capabilities {
	capabilities := ast.CapabilitiesForThisVersion()
	capabilities.Builtins = slices.DeleteFunc(capabilities.Builtins, func(b *ast.Builtin) bool {
		return b.Name == "http.send" || b.Name == "net.lookup_ip_addr" || b.Name == "opa.runtime" ||
			b.Name == "rego.parse_module"
	})
	return capabilities
}

// Guardrail is a named, default-on safety check.
type Guardrail interface {
	ID() string
}

type builtinGuardrail string

func (g builtinGuardrail) ID() string { return string(g) }

// BuiltinGuardrails returns the toggleable checks implemented in Rego.
func BuiltinGuardrails() []Guardrail {
	return []Guardrail{
		builtinGuardrail("destructive_command"), builtinGuardrail("shell_interpreter"),
		builtinGuardrail("env_override"), builtinGuardrail("sql_ddl"),
		builtinGuardrail("sql_privilege_change"), builtinGuardrail("cluster_rbac_change"),
		builtinGuardrail("redis_wildcard_write"),
	}
}

type compileConfig struct {
	overrides              map[string]bool
	registered             []Guardrail
	defaultRequireApproval bool
}

// CompileOption configures gateway-owned policy data.
type CompileOption func(*compileConfig)

func WithGuardrails(overrides map[string]bool) CompileOption {
	overrides = maps.Clone(overrides)
	return func(c *compileConfig) { c.overrides = overrides }
}

func WithRegisteredGuardrails(guards ...Guardrail) CompileOption {
	return func(c *compileConfig) { c.registered = append(c.registered, guards...) }
}

func WithDefaultRequireApproval(required bool) CompileOption {
	return func(c *compileConfig) { c.defaultRequireApproval = required }
}

// Compile prepares the embedded layers plus src. The gateway-owned tool
// allow-list cannot be overridden by src.
func Compile(ctx context.Context, tools []string, src Source, opts ...CompileOption) (*Compiled, error) {
	cfg := compileConfig{defaultRequireApproval: true}
	for _, opt := range opts {
		opt(&cfg)
	}
	guards := make(map[string]bool)
	toggles := make(map[string]any)
	for _, guard := range append(BuiltinGuardrails(), cfg.registered...) {
		id := guard.ID()
		if _, exists := guards[id]; id == "" || exists {
			return nil, fmt.Errorf("invalid or duplicate guardrail ID %q", id)
		}
		guards[id], toggles[id] = true, true
	}
	for _, id := range slices.Sorted(maps.Keys(cfg.overrides)) {
		if _, known := guards[id]; !known {
			return nil, fmt.Errorf("unknown guardrail ID %q", id)
		}
		guards[id], toggles[id] = cfg.overrides[id], cfg.overrides[id]
	}
	options := []func(*rego.Rego){
		rego.Query(layerQuery),
		rego.Capabilities(restricted()),
		rego.StrictBuiltinErrors(true),
	}
	embeddedModules := make(map[string]string)
	for _, layer := range builtinLayers {
		name := layer + ".rego"
		raw, err := embedded.ReadFile(name)
		if err != nil {
			return nil, err
		}
		embeddedModules[name] = string(raw)
		options = append(options, rego.Module(name, embeddedModules[name]))
	}
	var customs []string
	for _, name := range slices.Sorted(maps.Keys(src.Modules)) {
		module, err := ast.ParseModuleWithOpts(name, src.Modules[name], ast.ParserOptions{RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", name, err)
		}
		// Exactly airlock.custom.<name>: a deeper package would nest its
		// decision where the layer query never looks, silently skipping it.
		path := module.Package.Path
		if len(path) != 4 || !strings.HasPrefix(path.String(), "data.airlock.custom.") {
			return nil, fmt.Errorf("policy %s: custom modules must use package airlock.custom.<name>", name)
		}
		key, ok := path[3].Value.(ast.String)
		if !ok {
			return nil, fmt.Errorf("policy %s: invalid custom package name", name)
		}
		if !slices.Contains(customs, string(key)) {
			customs = append(customs, string(key))
		}
		options = append(options, rego.ParsedModule(module))
	}
	if _, reserved := src.Data["airlock"]; reserved {
		return nil, fmt.Errorf("policy data may not define the reserved airlock document")
	}
	data := maps.Clone(src.Data)
	if data == nil {
		data = map[string]any{}
	}
	raw, err := json.Marshal(data, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	// Normalize data through JSON so OPA sees plain values.
	var store map[string]any
	if err := json.Unmarshal(raw, &store); err != nil {
		return nil, err
	}
	// Reject removed policy data instead of silently losing write restrictions.
	if settings, ok := store["settings"].(map[string]any); ok {
		if _, obsolete := settings["environment"]; obsolete {
			return nil, fmt.Errorf("unsupported policy settings.environment key: use settings.assets for write windows and asset controls")
		}
	}
	store["airlock"] = map[string]any{
		"allowedTools":           toAny(tools),
		"guardrails":             toggles,
		"defaultRequireApproval": cfg.defaultRequireApproval,
	}
	options = append(options, rego.Store(inmem.NewFromObject(store)))
	query, err := rego.New(options...).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare policy: %w", err)
	}
	// Hash the same modules and normalized data used for evaluation. The
	// source revision is metadata and does not affect the policy's contents.
	customModules := src.Modules
	if len(customModules) == 0 {
		customModules = nil
	}
	fingerprint, err := json.Marshal(struct {
		Embedded map[string]string
		Custom   map[string]string
		Data     map[string]any
	}{embeddedModules, customModules, store}, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("fingerprint policy: %w", err)
	}
	return &Compiled{version: fmt.Sprintf("%x", sha256.Sum256(fingerprint)), query: query, customs: customs, guardrails: guards}, nil
}

func toAny(values []string) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

// layers evaluates every layer and returns the raw decision documents.
func (c *Compiled) layers(ctx context.Context, input map[string]any) (map[string]any, error) {
	results, err := c.query.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, err
	}
	if len(results) != 1 {
		return nil, fmt.Errorf("missing policy result")
	}
	value, ok := results[0].Bindings["x"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("invalid policy result")
	}
	return value, nil
}
