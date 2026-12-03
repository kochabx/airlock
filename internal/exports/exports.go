// Package exports compiles the exposed MCP capabilities, fingerprints
// their full descriptors and validates call arguments against their schemas.
package exports

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strings"

	"airlock/internal/broker"
	"github.com/google/jsonschema-go/jsonschema"
)

const (
	KindTool     = broker.KindTool
	KindResource = broker.KindResource
	KindPrompt   = broker.KindPrompt
)

// Descriptor and Fingerprint live in broker so connectors can verify
// downstream descriptors without depending on this package.
type Descriptor = broker.Descriptor

// Fingerprint hashes a descriptor deterministically (see broker.Fingerprint).
func Fingerprint(d Descriptor) (string, error) { return broker.Fingerprint(d) }

// Tool is the administrator's declaration of one exposed tool.
type Tool struct {
	Name, Description, Upstream, Tool, Risk, Scope, Impact string
	Approval                                               bool
	SchemaSHA256, SecretRef                                string
	Roles, Tenants                                         []string
	Canonical                                              *broker.CanonicalSpec
	DryRunTool, StatusTool                                 string
	DryRunArgs                                             map[string]any
	InputSchema                                            map[string]any
	Limits                                                 Limits
	// Route sends calls to one of several upstreams by an argument value;
	// Upstream is then the first target, used for defaults only.
	Route *broker.Route
	// ParamLocks pin argument values (see broker.BindingMeta.ParamLocks).
	ParamLocks    map[string]any
	ParamLockMode string
}

// Servers returns every server a binding can reach.
func (b Binding) Upstreams() []string {
	if b.Meta.Route == nil {
		return []string{b.ConnectorID}
	}
	var out []string
	for _, key := range slices.Sorted(maps.Keys(b.Meta.Route.Targets)) {
		if server := b.Meta.Route.Targets[key].Upstream; !slices.Contains(out, server) {
			out = append(out, server)
		}
	}
	return out
}

// Resource exposes downstream resources whose URIs match Allow.
type Resource struct {
	Name, Description, Upstream, URITemplate string
	Allow                                    []string
	MaxBytes                                 int
	Roles, Tenants                           []string
}

// Prompt exposes one downstream prompt.
type Prompt struct {
	Name, Description, Upstream, Prompt string
	Roles, Tenants                      []string
}

// Spec is everything Compile needs. Servers names the configured servers.
type Spec struct {
	Upstreams map[string]bool
	Tools     []Tool
	Resources []Resource
	Prompts   []Prompt
}

// Limits are the per-binding execution and output controls.
type Limits struct {
	Timeout      int
	Retries      int
	Concurrency  int
	Rate         int
	MaxBytes     int
	MaxLines     int
	MaxTokens    int
	RedactFields []string
}

type Binding struct {
	Meta         broker.BindingMeta
	ConnectorID  string
	DownstreamID string
	PinnedSHA256 string // expected fingerprint of the downstream descriptor
	InputSchema  map[string]any
	Limits       Limits
	schema       *jsonschema.Resolved
	allow        []*regexp.Regexp // resource URI allow-list
}

// Visible reports whether a principal may see and call the binding.
func Visible(meta broker.BindingMeta, principal broker.Principal) bool {
	return broker.Visible(meta, principal)
}

// AllowsURI reports whether a resource binding permits reading uri.
func (b Binding) AllowsURI(uri string) bool {
	for _, pattern := range b.allow {
		if pattern.MatchString(uri) {
			return true
		}
	}
	return false
}

// Arguments decodes raw JSON arguments and validates them against the schema.
func (b Binding) Arguments(raw []byte) (map[string]any, error) {
	args, err := b.decode(raw)
	if err != nil {
		return nil, err
	}
	return args, b.Validate(args)
}

func (b Binding) decode(raw []byte) (map[string]any, error) {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	var args map[string]any
	if err := json.Unmarshal(raw, &args); err != nil || args == nil {
		return nil, fmt.Errorf("expected a JSON object")
	}
	return args, nil
}

func (b Binding) Validate(args map[string]any) error {
	if b.schema == nil {
		return nil
	}
	if err := b.schema.Validate(args); err != nil {
		return fmt.Errorf("tool arguments failed schema validation")
	}
	return nil
}

// View is a read-only, principal-filtered snapshot of the catalog.
type View interface {
	Lookup(kind, name string) (Binding, bool)
	VisibleFor(principal broker.Principal, kind string) []Binding
	// Each iterates every binding of a kind in name order.
	Each(kind string) iter.Seq[Binding]
	Version() string
}

// Catalog is an immutable compiled capability set. It implements View and
// broker.CapabilityStore.
type Catalog struct {
	bindings  map[string]Binding
	resources map[string]Binding
	prompts   map[string]Binding
	version   string
}

var validName = regexp.MustCompile("^[A-Za-z0-9_.-]{1,64}$")

// Compile builds the catalog from administrator configuration. Tools without a
// risk level, or marked unknown, are never exposed.
func Compile(cfg Spec) (*Catalog, error) {
	bindings := make(map[string]Binding, len(cfg.Tools))
	for _, tool := range cfg.Tools {
		risk := broker.RiskLevel(tool.Risk)
		if risk == "" || risk == broker.RiskUnknown {
			continue
		}
		if _, duplicate := bindings[tool.Name]; duplicate || !validName.MatchString(tool.Name) || strings.HasPrefix(tool.Name, "gateway.") {
			return nil, fmt.Errorf("invalid or duplicate tool %q", tool.Name)
		}
		if !cfg.Upstreams[tool.Upstream] {
			return nil, fmt.Errorf("unknown upstream %q for %q", tool.Upstream, tool.Name)
		}
		if risk == broker.RiskDestructive {
			return nil, fmt.Errorf("tool %q: destructive tools are not supported", tool.Name)
		}
		if risk == broker.RiskWrite && (tool.Limits.Retries != 0 || tool.InputSchema["additionalProperties"] != false || tool.Impact == "") {
			return nil, fmt.Errorf("write tool %q requires an impact, a closed argument schema, and no retries", tool.Name)
		}
		if len(tool.ParamLocks) > 0 {
			locked, err := lockedSchema(tool.Name, tool.InputSchema, tool.ParamLocks)
			if err != nil {
				return nil, err
			}
			tool.InputSchema = locked
		}
		resolved, err := resolveSchema(tool.Name, tool.InputSchema)
		if err != nil {
			return nil, err
		}
		meta := broker.BindingMeta{
			Kind: KindTool, Name: tool.Name, Description: tool.Description, Risk: risk, Scope: tool.Scope,
			Impact: tool.Impact, Approval: tool.Approval, Connector: tool.Upstream, Downstream: tool.Tool,
			SecretRef: tool.SecretRef, Roles: tool.Roles, Tenants: tool.Tenants, InputSchema: tool.InputSchema,
			DryRunTool: tool.DryRunTool, DryRunArgs: tool.DryRunArgs, StatusTool: tool.StatusTool,
		}
		if len(tool.ParamLocks) > 0 {
			meta.ParamLocks, meta.ParamLockMode = maps.Clone(tool.ParamLocks), tool.ParamLockMode
			if meta.ParamLockMode == "" {
				meta.ParamLockMode = broker.ParamLockReject
			}
			if meta.ParamLockMode != broker.ParamLockReject && meta.ParamLockMode != broker.ParamLockOverride {
				return nil, fmt.Errorf("tool %q: paramLockMode must be reject or override", tool.Name)
			}
			if r := tool.Route; r != nil {
				if _, ok := tool.ParamLocks[r.Arg]; ok {
					return nil, fmt.Errorf("tool %q: routing argument %q cannot be locked; drop the other routeByArg targets instead", tool.Name, r.Arg)
				}
			}
		}
		if r := tool.Route; r != nil {
			if err := checkRoute(cfg, tool, r); err != nil {
				return nil, err
			}
			meta.Route = r
		}
		if risk != broker.RiskWrite && (tool.DryRunTool != "" || len(tool.DryRunArgs) > 0 || tool.StatusTool != "") {
			return nil, fmt.Errorf("tool %q: dry run and status mappings apply to write tools only", tool.Name)
		}
		if tool.Canonical != nil {
			if tool.Canonical.Kind == "sql" && tool.Canonical.Dialect != "" && tool.Canonical.Dialect != "mysql" {
				return nil, fmt.Errorf("tool %q: SQL dialect %q is reserved; only mysql is parsed today", tool.Name, tool.Canonical.Dialect)
			}
			meta.Canonical = *tool.Canonical
		}
		binding := Binding{
			Meta: meta, ConnectorID: tool.Upstream, DownstreamID: tool.Tool, PinnedSHA256: tool.SchemaSHA256,
			InputSchema: tool.InputSchema, schema: resolved, Limits: tool.Limits,
		}
		if binding.Meta.Fingerprint, err = bindingFingerprint(binding); err != nil {
			return nil, err
		}
		bindings[tool.Name] = binding
	}
	catalog := &Catalog{bindings: bindings, resources: map[string]Binding{}, prompts: map[string]Binding{}}
	if err := catalog.compileResources(cfg); err != nil {
		return nil, err
	}
	if err := catalog.compilePrompts(cfg); err != nil {
		return nil, err
	}
	sum := sha256.New()
	for _, set := range []map[string]Binding{bindings, catalog.resources, catalog.prompts} {
		for _, name := range slices.Sorted(maps.Keys(set)) {
			fmt.Fprintf(sum, "%s=%s\n", name, set[name].Meta.Fingerprint)
		}
	}
	catalog.version = fmt.Sprintf("%x", sum.Sum(nil))[:16]
	return catalog, nil
}

// checkRoute verifies a route against the configured servers and the schema
// the agent sees: the routing argument must be a required string enum of
// exactly the target names, so invalid targets fail schema validation.
func checkRoute(cfg Spec, tool Tool, r *broker.Route) error {
	if r.Arg == "" || len(r.Targets) == 0 {
		return fmt.Errorf("tool %q: route needs an argument and targets", tool.Name)
	}
	for key, target := range r.Targets {
		if key == "" || !cfg.Upstreams[target.Upstream] {
			return fmt.Errorf("tool %q: route target %q names unknown upstream %q", tool.Name, key, target.Upstream)
		}
	}
	properties, _ := tool.InputSchema["properties"].(map[string]any)
	property, _ := properties[r.Arg].(map[string]any)
	enum, _ := property["enum"].([]any)
	var values []string
	for _, v := range enum {
		if s, ok := v.(string); ok {
			values = append(values, s)
		}
	}
	slices.Sort(values)
	required, _ := tool.InputSchema["required"].([]any)
	if !slices.Equal(values, slices.Sorted(maps.Keys(r.Targets))) || !slices.Contains(required, any(r.Arg)) {
		return fmt.Errorf("tool %q: schema must require %q as an enum of the route targets", tool.Name, r.Arg)
	}
	return nil
}

// Exposed returns the descriptor the gateway publishes for a binding.
func (b Binding) Exposed() Descriptor { return b.Meta.Exposed() }

func bindingFingerprint(b Binding) (string, error) {
	exposed, err := Fingerprint(b.Exposed())
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(map[string]any{
		"exposed": exposed, "connector": b.ConnectorID, "downstream": b.DownstreamID, "pin": b.PinnedSHA256,
		"canonical": b.Meta.Canonical, "secret": b.Meta.SecretRef, "roles": b.Meta.Roles, "tenants": b.Meta.Tenants,
		"dryRunTool": b.Meta.DryRunTool, "dryRunArgs": b.Meta.DryRunArgs, "statusTool": b.Meta.StatusTool,
		"route": b.Meta.Route, "paramLocks": b.Meta.ParamLocks, "paramLockMode": b.Meta.ParamLockMode,
	}, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func resolveSchema(name string, input map[string]any) (*jsonschema.Resolved, error) {
	var schema jsonschema.Schema
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, fmt.Errorf("tool %s schema: %w", name, err)
	}
	if schema.Type != "object" {
		return nil, fmt.Errorf("tool %s must declare an object schema", name)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("tool %s schema: %w", name, err)
	}
	return resolved, nil
}

func (c *Catalog) set(kind string) map[string]Binding {
	switch kind {
	case KindTool:
		return c.bindings
	case KindResource:
		return c.resources
	case KindPrompt:
		return c.prompts
	}
	return nil
}

// Lookup finds a binding by name. For resources name may also be a concrete
// URI, which resolves to the first resource whose allow-list matches it.
func (c *Catalog) Lookup(kind, name string) (Binding, bool) {
	set := c.set(kind)
	if binding, ok := set[name]; ok {
		return binding, true
	}
	if kind == KindResource {
		for _, key := range slices.Sorted(maps.Keys(set)) {
			if set[key].AllowsURI(name) {
				return set[key], true
			}
		}
	}
	return Binding{}, false
}

// Bindings returns every binding of a kind in name order, regardless of principal.
func (c *Catalog) Bindings(kind string) []Binding {
	return slices.Collect(c.Each(kind))
}

// Each iterates every binding of a kind in name order.
func (c *Catalog) Each(kind string) iter.Seq[Binding] {
	return func(yield func(Binding) bool) {
		set := c.set(kind)
		for _, name := range slices.Sorted(maps.Keys(set)) {
			if !yield(set[name]) {
				return
			}
		}
	}
}

// VisibleFor returns the bindings a principal may see, in name order.
func (c *Catalog) VisibleFor(principal broker.Principal, kind string) []Binding {
	var out []Binding
	for _, b := range c.Bindings(kind) {
		if Visible(b.Meta, principal) {
			out = append(out, b)
		}
	}
	return out
}

func (c *Catalog) Version() string { return c.version }

// All implements broker.CapabilityCatalog.
func (c *Catalog) All(kind string) []broker.BindingMeta {
	var out []broker.BindingMeta
	for _, b := range c.Bindings(kind) {
		out = append(out, b.Meta)
	}
	return out
}

var _ broker.CapabilityCatalog = (*Catalog)(nil)

func (c *Catalog) compileResources(cfg Spec) error {
	for _, r := range cfg.Resources {
		if !cfg.Upstreams[r.Upstream] || !validName.MatchString(r.Name) || c.resources[r.Name].Meta.Name != "" {
			return fmt.Errorf("invalid resource %q", r.Name)
		}
		b := Binding{
			Meta:        broker.BindingMeta{Kind: KindResource, Name: r.Name, Description: r.Description, Risk: broker.RiskRead, Scope: "upstream", Connector: r.Upstream, Downstream: r.URITemplate, Roles: r.Roles, Tenants: r.Tenants},
			ConnectorID: r.Upstream, DownstreamID: r.URITemplate, Limits: Limits{MaxBytes: r.MaxBytes},
		}
		for _, pattern := range r.Allow {
			compiled, err := regexp.Compile("^(?:" + pattern + ")$")
			if err != nil {
				return fmt.Errorf("resource %q allow pattern: %w", r.Name, err)
			}
			b.allow = append(b.allow, compiled)
		}
		var err error
		if b.Meta.Fingerprint, err = bindingFingerprint(b); err != nil {
			return err
		}
		c.resources[r.Name] = b
	}
	return nil
}

func (c *Catalog) compilePrompts(cfg Spec) error {
	for _, p := range cfg.Prompts {
		if !cfg.Upstreams[p.Upstream] || !validName.MatchString(p.Name) || c.prompts[p.Name].Meta.Name != "" {
			return fmt.Errorf("invalid prompt %q", p.Name)
		}
		b := Binding{
			Meta:        broker.BindingMeta{Kind: KindPrompt, Name: p.Name, Description: p.Description, Risk: broker.RiskRead, Scope: "upstream", Connector: p.Upstream, Downstream: p.Prompt, Roles: p.Roles, Tenants: p.Tenants},
			ConnectorID: p.Upstream, DownstreamID: p.Prompt,
		}
		var err error
		if b.Meta.Fingerprint, err = bindingFingerprint(b); err != nil {
			return err
		}
		c.prompts[p.Name] = b
	}
	return nil
}

// HasWrites reports whether any binding needs the two-phase plan flow.
func (c *Catalog) HasWrites() bool {
	for _, b := range c.bindings {
		if b.Meta.Risk == broker.RiskWrite {
			return true
		}
	}
	return false
}

func (c *Catalog) Resolve(_ context.Context, principal broker.Principal, kind, name string) (broker.BindingMeta, error) {
	binding, ok := c.Lookup(kind, name)
	if !ok || !Visible(binding.Meta, principal) {
		return broker.BindingMeta{}, fmt.Errorf("capability %q is not exposed", name)
	}
	return binding.Meta, nil
}

func (c *Catalog) ListVisible(_ context.Context, principal broker.Principal, kind string) ([]broker.BindingMeta, error) {
	var out []broker.BindingMeta
	for _, b := range c.VisibleFor(principal, kind) {
		out = append(out, b.Meta)
	}
	return out, nil
}

// route resolves a routed binding to its target server, credential and
// trusted environment. The environment is recorded as a fact that policy
// prefers over the caller's own.
func route(call *broker.Call) error {
	if call.Binding.Route == nil {
		return nil
	}
	routed, value, target, err := call.Binding.Routed(call.Args)
	if err != nil {
		return broker.Deny("rejected", "invalid_arguments", err.Error())
	}
	call.Binding = routed
	if call.Facts == nil {
		call.Facts = map[string]any{}
	}
	call.Facts["route"] = map[string]any{"arg": routed.Route.Arg, "target": value, "upstream": target.Upstream, "environment": target.Environment}
	return nil
}

// Middleware resolves the requested capability for the caller's view and
// validates its arguments. current returns the active catalog snapshot.
func Middleware(current func() View) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			binding, ok := current().Lookup(call.Kind, call.Name)
			if !ok || !Visible(binding.Meta, call.Principal) {
				return nil, broker.Deny("rejected", "unknown_tool", "tool is not exposed")
			}
			call.Binding, call.Risk = binding.Meta, binding.Meta.Risk
			switch {
			case call.Kind == KindResource:
				call.Args = map[string]any{"uri": call.Name}
				return next(ctx, call)
			case call.Kind == KindPrompt:
				args, err := binding.Arguments(call.RawArgs)
				if err != nil {
					return nil, broker.Deny("rejected", "invalid_arguments", err.Error())
				}
				call.Args = args
				return next(ctx, call)
			case call.Executing:
				if err := binding.Validate(call.Args); err != nil {
					return nil, broker.Deny("rejected", "invalid_arguments", "plan arguments no longer match the tool schema")
				}
			default:
				args, err := binding.decode(call.RawArgs)
				if err != nil {
					return nil, broker.Deny("rejected", "invalid_arguments", err.Error())
				}
				// Locks apply before schema validation, canonicalization and
				// policy, so OPA and the audit log see the effective values.
				if args, err = ApplyParamLocks(binding.Meta, args); err != nil {
					return nil, err
				}
				if err := binding.Validate(args); err != nil {
					return nil, broker.Deny("rejected", "invalid_arguments", err.Error())
				}
				call.Args = args
			}
			if err := route(call); err != nil {
				return nil, err
			}
			return next(ctx, call)
		}
	}
}

// ApplyParamLocks enforces a binding's static argument locks. In reject
// mode a call that passes a different value is refused; in override mode the
// value is replaced. Omitted locked arguments are filled in either way, so
// everything after this point sees the effective arguments.
func ApplyParamLocks(meta broker.BindingMeta, args map[string]any) (map[string]any, error) {
	if len(meta.ParamLocks) == 0 {
		return args, nil
	}
	out := maps.Clone(args)
	if out == nil {
		out = map[string]any{}
	}
	for _, key := range slices.Sorted(maps.Keys(meta.ParamLocks)) {
		locked := meta.ParamLocks[key]
		if value, ok := out[key]; ok && !broker.SameValue(value, locked) && meta.ParamLockMode != broker.ParamLockOverride {
			return nil, broker.Deny("rejected", "param_locked", fmt.Sprintf("argument %q is locked to %s", key, describe(locked)))
		}
		out[key] = locked
	}
	return out, nil
}

func describe(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "a fixed value"
	}
	return string(raw)
}

// lockedSchema returns a copy of schema in which every locked argument is a
// declared property carrying const, after checking that the locked value
// satisfies the property's own schema.
func lockedSchema(name string, schema map[string]any, locks map[string]any) (map[string]any, error) {
	out := maps.Clone(schema)
	properties, _ := schema["properties"].(map[string]any)
	properties = maps.Clone(properties)
	if properties == nil {
		properties = map[string]any{}
	}
	for _, key := range slices.Sorted(maps.Keys(locks)) {
		value := locks[key]
		original, declared := properties[key].(map[string]any)
		if !declared && schema["additionalProperties"] == false {
			return nil, fmt.Errorf("tool %q: paramLocks.%s is not an argument of the tool", name, key)
		}
		if declared {
			check, err := resolveSchema(name, map[string]any{"type": "object", "properties": map[string]any{key: original}})
			if err != nil {
				return nil, err
			}
			if err := check.Validate(map[string]any{key: value}); err != nil {
				return nil, fmt.Errorf("tool %q: paramLocks.%s value %s does not satisfy the argument schema", name, key, describe(value))
			}
		}
		property := maps.Clone(original)
		if property == nil {
			property = map[string]any{}
		}
		property["const"] = value
		delete(property, "default")
		properties[key] = property
	}
	out["properties"] = properties
	return out, nil
}
