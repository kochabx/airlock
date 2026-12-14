package canonicalizer

import "fmt"

// policyInputer is a facts type that renders itself as policy input.
type policyInputer interface {
	policyInput() map[string]any
}

// toMap converts parsed facts to the JSON-shaped value policy reads
// (map[string]any, []any, string, bool, float64, nil), exactly as a JSON
// round trip would, without encoding or reflection: fields by their json
// name (omitempty honored), nil slices and maps as empty ones.
func toMap(value any) (map[string]any, error) {
	if v, ok := value.(policyInputer); ok {
		return v.policyInput(), nil
	}
	return nil, fmt.Errorf("facts of type %T are not policy input", value)
}

// stringList returns s as []any (never nil, like a JSON round trip).
func stringList(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func (a Asset) policyInput() map[string]any {
	m := map[string]any{
		"id":          a.ID,
		"environment": a.Environment,
		"ownerTeam":   a.OwnerTeam,
		"criticality": a.Criticality,
	}
	if len(a.Labels) > 0 {
		labels := make(map[string]any, len(a.Labels))
		for k, v := range a.Labels {
			labels[k] = v
		}
		m["labels"] = labels
	}
	return m
}

func (f SQLFacts) policyInput() map[string]any {
	return map[string]any{
		"statementType": f.StatementType,
		"tables":        stringList(f.Tables),
		"hasWhere":      f.HasWhere,
		"limit":         float64(f.Limit),
		"readOnly":      f.ReadOnly,
	}
}

func (c Command) policyInput() map[string]any {
	m := map[string]any{
		"program":        c.Program,
		"path":           c.Path,
		"flags":          stringList(c.Flags),
		"longFlags":      stringList(c.LongFlags),
		"positionalArgs": stringList(c.Args),
		"fromPipe":       c.FromPipe,
		"background":     c.Background,
	}
	if c.WrappedBy != "" {
		m["wrappedBy"] = c.WrappedBy
	}
	return m
}

func (f ShellFacts) policyInput() map[string]any {
	commands := make([]any, len(f.Commands))
	for i, c := range f.Commands {
		commands[i] = c.policyInput()
	}
	return map[string]any{
		"commands":           commands,
		"programs":           stringList(f.Programs),
		"hasSubshell":        f.HasSubshell,
		"hasPipe":            f.HasPipe,
		"hasRedirect":        f.HasRedirect,
		"hasBackground":      f.HasBackground,
		"hasEnvOverride":     f.HasEnvOverride,
		"hasChainOp":         f.HasChainOp,
		"hasGlob":            f.HasGlob,
		"hasInterpreter":     f.HasInterpreter,
		"pipesToInterpreter": f.PipesToInterpreter,
		"redirectTargets":    stringList(f.RedirectTargets),
	}
}

func (f QueryFacts) policyInput() map[string]any {
	matchers := make([]any, len(f.Matchers))
	for i, m := range f.Matchers {
		matchers[i] = map[string]any{"label": m.Label, "type": m.Type, "value": m.Value}
	}
	return map[string]any{
		"language":          f.Language,
		"metricNames":       stringList(f.MetricNames),
		"matchers":          matchers,
		"selectors":         float64(f.Selectors),
		"hasRequiredLabels": f.HasRequiredLabels,
		"maxRangeSeconds":   float64(f.MaxRangeSeconds),
		"subqueryDepth":     float64(f.SubqueryDepth),
		"unboundedRegex":    f.UnboundedRegex,
	}
}

func (f RedisFacts) policyInput() map[string]any {
	return map[string]any{
		"command":        f.Command,
		"subcommand":     f.Subcommand,
		"keyPatterns":    stringList(f.KeyPatterns),
		"args":           float64(f.Args),
		"isWrite":        f.IsWrite,
		"isAdmin":        f.IsAdmin,
		"isBlocking":     f.IsBlocking,
		"hasWildcardKey": f.HasWildcardKey,
	}
}

func (f ManifestFacts) policyInput() map[string]any {
	return map[string]any{
		"kind":                     f.Kind,
		"namespace":                f.Namespace,
		"kinds":                    stringList(f.Kinds),
		"namespaces":               stringList(f.Namespaces),
		"modifiedPaths":            stringList(f.ModifiedPaths),
		"privileged":               f.Privileged,
		"hostNetwork":              f.HostNetwork,
		"hostPID":                  f.HostPID,
		"hostIPC":                  f.HostIPC,
		"allowPrivilegeEscalation": f.AllowPrivilegeEscalation,
		"addedCapabilities":        stringList(f.AddedCapabilities),
		"hostPaths":                stringList(f.HostPaths),
		"readsSecret":              f.ReadsSecret,
		"namespaceMissing":         f.NamespaceMissing,
	}
}

// K8sFacts holds structured facts for a canonical.kind == "k8s" tool call.
type K8sFacts struct {
	Group     string
	Version   string
	Resource  string
	Verb      string
	Namespace string
	Name      string
}

func (f K8sFacts) policyInput() map[string]any {
	m := map[string]any{
		"group":    f.Group,
		"version":  f.Version,
		"resource": f.Resource,
		"verb":     f.Verb,
	}
	if f.Namespace != "" {
		m["namespace"] = f.Namespace
	}
	if f.Name != "" {
		m["name"] = f.Name
	}
	return m
}
