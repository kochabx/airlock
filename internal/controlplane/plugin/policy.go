package plugin

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

type Guard struct {
	prefix string
	query  rego.PreparedEvalQuery
}

func CompilePolicies(ctx context.Context, plugins []Loaded) ([]Guard, error) {
	var guards []Guard
	for _, p := range plugins {
		if p.PolicySource == "" {
			continue
		}
		name := p.Metadata.Name
		path := "data.airlock.plugin." + name
		module, err := ast.ParseModule(name+".rego", p.PolicySource)
		if err != nil {
			return nil, fmt.Errorf("plugin %s policy: %w", name, err)
		}
		if module.Package.Path.String() != path {
			return nil, fmt.Errorf("plugin %s must use package airlock.plugin.%s", name, name)
		}
		capabilities := ast.CapabilitiesForThisVersion()
		capabilities.Builtins = slices.DeleteFunc(capabilities.Builtins, func(b *ast.Builtin) bool {
			return b.Name == "http.send" || b.Name == "net.lookup_ip_addr" || b.Name == "opa.runtime" ||
				b.Name == "rego.parse_module" || b.Name == "net.cidr_expand"
		})
		query, err := rego.New(
			rego.Query(path+".allow"),
			rego.ParsedModule(module),
			rego.Capabilities(capabilities),
			rego.StrictBuiltinErrors(true),
		).PrepareForEval(ctx)
		if err != nil {
			return nil, fmt.Errorf("plugin %s policy: %w", name, err)
		}
		guards = append(guards, Guard{prefix: name + ".", query: query})
	}
	return guards, nil
}

func (g Guard) Check(ctx context.Context, tool string, input map[string]any) error {
	if !strings.HasPrefix(tool, g.prefix) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	result, err := g.query.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return fmt.Errorf("plugin policy evaluation failed: %w", err)
	}
	if !result.Allowed() {
		return errors.New("plugin policy rejected request")
	}
	return nil
}
