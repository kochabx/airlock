// Package policy is the gateway's layered OPA decision point. Four layers are
// evaluated for every call and merged monotonically: platform guardrails,
// environment and asset policy, the tenant/RBAC allow-list, and custom or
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

//go:embed platform.rego environment.rego tenant.rego
var embedded embed.FS

// BaseVersion identifies the embedded layers; the full version also hashes
// every loaded module and data document.
const BaseVersion = "gateway.v3"

// Source is a set of custom policy modules and data from a directory or bundle.
type Source struct {
	Modules  map[string]string
	Data     map[string]any
	Revision string
}

// Compiled is an immutable, prepared policy set.
type Compiled struct {
	version string
	query   rego.PreparedEvalQuery
	// customs are the custom packages loaded; each must produce a decision.
	customs []string
}

func (c *Compiled) Version() string { return c.version }

const layerQuery = `x := {
	"platform": data.airlock.platform.decision,
	"environment": data.airlock.environment.decision,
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

// Compile prepares the embedded layers plus src. tools and namespaces are the
// gateway-owned allow-list data and cannot be overridden by src.
func Compile(ctx context.Context, tools []string, src Source) (*Compiled, error) {
	options := []func(*rego.Rego){
		rego.Query(layerQuery),
		rego.Capabilities(restricted()),
		rego.StrictBuiltinErrors(true),
	}
	sum := sha256.New()
	for _, name := range []string{"platform.rego", "environment.rego", "tenant.rego"} {
		raw, err := embedded.ReadFile(name)
		if err != nil {
			return nil, err
		}
		options = append(options, rego.Module(name, string(raw)))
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
		fmt.Fprintf(sum, "%s\n%s\n", name, src.Modules[name])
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
	sum.Write(raw)
	// Normalize data through JSON so OPA sees plain values.
	var store map[string]any
	if err := json.Unmarshal(raw, &store); err != nil {
		return nil, err
	}
	store["airlock"] = map[string]any{"allowedTools": toAny(tools)}
	options = append(options, rego.Store(inmem.NewFromObject(store)))
	query, err := rego.New(options...).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare policy: %w", err)
	}
	version := BaseVersion
	if len(src.Modules) > 0 || len(src.Data) > 0 {
		version += "+" + fmt.Sprintf("%x", sum.Sum(nil))[:12]
	}
	return &Compiled{version: version, query: query, customs: customs}, nil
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
