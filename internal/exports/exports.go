// Package exports compiles the exposed MCP capabilities, fingerprints
// their full descriptors and validates call arguments against their schemas.
package exports

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/kochabx/airlock/internal/broker"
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
	Aliases, Keywords                                                  []string
	ContextArgs                                                        map[string]string
	Name, Description, Upstream, Tool, Access, Scope, ScopeArg, Impact string
	Approval                                                           bool
	SchemaSHA256, SecretRef                                            string
	Tenants                                                            []string
	Canonical                                                          *broker.CanonicalSpec
	DryRunTool, StatusTool                                             string
	DryRunArgs                                                         map[string]any
	InputSchema                                                        map[string]any
	Limits                                                             Limits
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
	Tenants                                  []string
}

// Prompt exposes one downstream prompt.
type Prompt struct {
	Name, Description, Upstream, Prompt string
	Tenants                             []string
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
	CacheSeconds int // read tools only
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
	// sorted holds each kind's bindings in name order, built once at
	// Compile so queries neither sort nor allocate.
	sorted map[string][]Binding
}

var validName = regexp.MustCompile("^[A-Za-z0-9_.-]{1,64}$")

// Compile builds the catalog from administrator configuration. Tools without a
// access level, or with access deny, are never exposed.
func Compile(cfg Spec) (*Catalog, error) {
	bindings := make(map[string]Binding, len(cfg.Tools))
	for _, tool := range cfg.Tools {
		binding, ok, err := compileTool(cfg, tool, bindings)
		if err != nil {
			return nil, err
		}
		if ok {
			bindings[tool.Name] = binding
		}
	}
	catalog := &Catalog{bindings: bindings, resources: map[string]Binding{}, prompts: map[string]Binding{}}
	if err := catalog.compileResources(cfg); err != nil {
		return nil, err
	}
	if err := catalog.compilePrompts(cfg); err != nil {
		return nil, err
	}
	catalog.finalize()
	return catalog, nil
}

func compileTool(cfg Spec, tool Tool, existing map[string]Binding) (Binding, bool, error) {
	access := broker.AccessLevel(tool.Access)
	if access == "" || access == broker.AccessDeny {
		return Binding{}, false, nil
	}
	if _, duplicate := existing[tool.Name]; duplicate || !validName.MatchString(tool.Name) ||
		strings.HasPrefix(tool.Name, "gateway.") {
		return Binding{}, false, fmt.Errorf("invalid or duplicate tool %q", tool.Name)
	}
	if !cfg.Upstreams[tool.Upstream] {
		return Binding{}, false, fmt.Errorf("unknown upstream %q for %q", tool.Upstream, tool.Name)
	}
	if access == broker.AccessDestructive {
		return Binding{}, false, fmt.Errorf("tool %q: destructive tools are not supported", tool.Name)
	}
	if tool.Limits.CacheSeconds > 0 && access != broker.AccessRead {
		return Binding{}, false, fmt.Errorf("tool %q: cacheSeconds is for read tools only", tool.Name)
	}
	if access == broker.AccessWrite &&
		(tool.Limits.Retries != 0 || tool.InputSchema["additionalProperties"] != false || tool.Impact == "") {
		return Binding{}, false, fmt.Errorf(
			"write tool %q requires an impact, a closed argument schema, and no retries",
			tool.Name,
		)
	}
	if len(tool.ParamLocks) > 0 {
		if err := checkHideable(tool.Name, tool.InputSchema, tool.ParamLocks); err != nil {
			return Binding{}, false, err
		}
		locked, err := lockedSchema(tool.Name, tool.InputSchema, tool.ParamLocks)
		if err != nil {
			return Binding{}, false, err
		}
		tool.InputSchema = locked
	}
	resolved, err := resolveSchema(tool.Name, tool.InputSchema)
	if err != nil {
		return Binding{}, false, err
	}
	scope := cmp.Or(tool.Scope, broker.ScopeUpstream)
	scopeArg := tool.ScopeArg
	if broker.IsScoped(scope) && scopeArg == "" {
		scopeArg = scope
	}
	meta := broker.BindingMeta{
		Aliases: tool.Aliases, Keywords: tool.Keywords, ContextArgs: maps.Clone(tool.ContextArgs),
		Kind: KindTool, Name: tool.Name, Description: tool.Description, Access: access, Scope: scope, ScopeArg: scopeArg,
		Impact: tool.Impact, Approval: tool.Approval, Connector: tool.Upstream, Downstream: tool.Tool,
		SecretRef: tool.SecretRef, Tenants: tool.Tenants, InputSchema: tool.InputSchema,
		DryRunTool: tool.DryRunTool, DryRunArgs: tool.DryRunArgs, StatusTool: tool.StatusTool,
	}
	if err := applyToolContextArgs(tool, &meta); err != nil {
		return Binding{}, false, err
	}
	if err := applyToolParamLocks(tool, &meta); err != nil {
		return Binding{}, false, err
	}
	if r := tool.Route; r != nil {
		if err := checkRoute(cfg, tool, r); err != nil {
			return Binding{}, false, err
		}
		meta.Route = r
	}
	if access != broker.AccessWrite &&
		(tool.DryRunTool != "" || len(tool.DryRunArgs) > 0 || tool.StatusTool != "") {
		return Binding{}, false, fmt.Errorf("tool %q: dry run and status mappings apply to write tools only", tool.Name)
	}
	if tool.Canonical != nil {
		if tool.Canonical.Kind == "sql" && tool.Canonical.Dialect != "" && tool.Canonical.Dialect != "mysql" {
			return Binding{}, false, fmt.Errorf(
				"tool %q: SQL dialect %q is reserved; only mysql is parsed today",
				tool.Name,
				tool.Canonical.Dialect,
			)
		}
		meta.Canonical = *tool.Canonical
	}
	binding := Binding{
		Meta: meta, ConnectorID: tool.Upstream, DownstreamID: tool.Tool, PinnedSHA256: tool.SchemaSHA256,
		InputSchema: tool.InputSchema, schema: resolved, Limits: tool.Limits,
	}
	if binding.Meta.Fingerprint, err = bindingFingerprint(binding); err != nil {
		return Binding{}, false, err
	}
	return binding, true, nil
}

func applyToolContextArgs(tool Tool, meta *broker.BindingMeta) error {
	if len(tool.ContextArgs) == 0 {
		return nil
	}
	// Root composition can reintroduce hidden required properties through
	// references. Keep the public and validation contracts consistent.
	for _, keyword := range append([]string{"$ref"}, lockReferenceKeywords...) {
		if _, present := tool.InputSchema[keyword]; present {
			return fmt.Errorf("tool %q: contextArgs cannot hide fields in a schema using %s", tool.Name, keyword)
		}
	}
	hidden := map[string]any{}
	properties, _ := tool.InputSchema["properties"].(map[string]any)
	for key, source := range tool.ContextArgs {
		if source != "tenant" && source != "subject" {
			return fmt.Errorf("tool %q: invalid context source %q", tool.Name, source)
		}
		if _, ok := properties[key]; !ok {
			return fmt.Errorf("tool %q: unknown context argument %q", tool.Name, key)
		}
		if _, ok := tool.ParamLocks[key]; ok {
			return fmt.Errorf("tool %q: context argument conflicts with lock", tool.Name)
		}
		if tool.Route != nil && tool.Route.Arg == key {
			return fmt.Errorf("tool %q: context argument conflicts with route", tool.Name)
		}
		hidden[key] = nil
	}
	if err := checkHideable(tool.Name, tool.InputSchema, hidden); err != nil {
		return err
	}
	meta.InputSchema = hideLocked(meta.InputSchema, hidden)
	return nil
}

func applyToolParamLocks(tool Tool, meta *broker.BindingMeta) error {
	if len(tool.ParamLocks) == 0 {
		return nil
	}
	// Calls are validated against the locked schema (resolved above);
	// agents see it without the locked arguments, which the gateway
	// fills in.
	meta.InputSchema = hideLocked(meta.InputSchema, tool.ParamLocks)
	meta.ParamLocks, meta.ParamLockMode = maps.Clone(tool.ParamLocks), tool.ParamLockMode
	if meta.ParamLockMode == "" {
		meta.ParamLockMode = broker.ParamLockReject
	}
	if meta.ParamLockMode != broker.ParamLockReject && meta.ParamLockMode != broker.ParamLockOverride {
		return fmt.Errorf("tool %q: paramLockMode must be reject or override", tool.Name)
	}
	if r := tool.Route; r != nil {
		if _, ok := tool.ParamLocks[r.Arg]; ok {
			return fmt.Errorf(
				"tool %q: routing argument %q cannot be locked; drop the other routeByArg targets instead",
				tool.Name,
				r.Arg,
			)
		}
	}
	return nil
}

func (c *Catalog) finalize() {
	c.sorted = map[string][]Binding{}
	sum := sha256.New()
	for _, kind := range []string{KindTool, KindResource, KindPrompt} {
		set := c.set(kind)
		sorted := make([]Binding, 0, len(set))
		for _, name := range slices.Sorted(maps.Keys(set)) {
			sorted = append(sorted, set[name])
			fmt.Fprintf(sum, "%s=%s\n", name, set[name].Meta.Fingerprint)
		}
		c.sorted[kind] = sorted
	}
	c.version = fmt.Sprintf("%x", sum.Sum(nil))[:16]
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
	facts := map[string]any{
		"exposed": exposed, "connector": b.ConnectorID, "downstream": b.DownstreamID, "pin": b.PinnedSHA256,
		"canonical": b.Meta.Canonical, "secret": b.Meta.SecretRef, "roles": b.Meta.Roles, "tenants": b.Meta.Tenants,
		"dryRunTool": b.Meta.DryRunTool, "dryRunArgs": b.Meta.DryRunArgs, "statusTool": b.Meta.StatusTool,
		"route": b.Meta.Route, "paramLocks": b.Meta.ParamLocks, "paramLockMode": b.Meta.ParamLockMode,
		"access": b.Meta.Access, "impact": b.Meta.Impact, "approval": b.Meta.Approval, "scope": b.Meta.Scope, "scopeArg": b.Meta.ScopeArg,
		"limits": b.Limits,
	}
	if len(b.allow) > 0 {
		patterns := make([]string, len(b.allow))
		for i, re := range b.allow {
			patterns[i] = re.String()
		}
		facts["allow"] = patterns
	}
	if len(b.Meta.ContextArgs) > 0 {
		facts["contextArgs"] = b.Meta.ContextArgs
	}
	raw, err := json.Marshal(facts, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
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
		for _, b := range c.sorted[KindResource] {
			if b.AllowsURI(name) {
				return b, true
			}
		}
	}
	return Binding{}, false
}

// Bindings returns every binding of a kind in name order, regardless of
// principal. The slice is shared: callers must not modify it.
func (c *Catalog) Bindings(kind string) []Binding {
	return c.sorted[kind]
}

// Each iterates every binding of a kind in name order.
func (c *Catalog) Each(kind string) iter.Seq[Binding] {
	return slices.Values(c.sorted[kind])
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
	out := make([]broker.BindingMeta, 0, len(c.sorted[kind]))
	for _, b := range c.sorted[kind] {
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
			Meta: broker.BindingMeta{
				Kind:        KindResource,
				Name:        r.Name,
				Description: r.Description,
				Access:      broker.AccessRead,
				Scope:       broker.ScopeUpstream,
				Connector:   r.Upstream,
				Downstream:  r.URITemplate,

				Tenants: r.Tenants,
			},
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
			Meta: broker.BindingMeta{
				Kind:        KindPrompt,
				Name:        p.Name,
				Description: p.Description,
				Access:      broker.AccessRead,
				Scope:       broker.ScopeUpstream,
				Connector:   p.Upstream,
				Downstream:  p.Prompt,

				Tenants: p.Tenants,
			},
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
		if b.Meta.Access == broker.AccessWrite {
			return true
		}
	}
	return false
}

func (c *Catalog) Resolve(
	_ context.Context,
	principal broker.Principal,
	kind, name string,
) (broker.BindingMeta, error) {
	binding, ok := c.Lookup(kind, name)
	if !ok || !Visible(binding.Meta, principal) {
		return broker.BindingMeta{}, fmt.Errorf("capability %q is not exposed", name)
	}
	return binding.Meta, nil
}

func (c *Catalog) ListVisible(
	_ context.Context,
	principal broker.Principal,
	kind string,
) ([]broker.BindingMeta, error) {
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
		return broker.Deny(broker.OutcomeRejected, "invalid_arguments", err.Error())
	}
	call.Binding = routed
	if call.Facts == nil {
		call.Facts = map[string]any{}
	}
	call.Facts["route"] = map[string]any{
		"arg":         routed.Route.Arg,
		"target":      value,
		"upstream":    target.Upstream,
		"environment": target.Environment,
	}
	return nil
}

// Middleware resolves the requested capability for the caller's view and
// validates its arguments. current returns the active catalog snapshot.
func Middleware(current func(context.Context) View) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			binding, ok := current(ctx).Lookup(call.Kind, call.Name)
			if !ok || !Visible(binding.Meta, call.Principal) {
				return nil, broker.Deny(broker.OutcomeRejected, "unknown_tool", "tool is not exposed")
			}
			call.Binding, call.Access = binding.Meta, binding.Meta.Access
			switch {
			case call.Kind == KindResource:
				call.Args = map[string]any{"uri": call.Name}
				return next(ctx, call)
			case call.Kind == KindPrompt:
				args, err := binding.Arguments(call.RawArgs)
				if err != nil {
					return nil, broker.Deny(broker.OutcomeRejected, "invalid_arguments", err.Error())
				}
				call.Args = args
				return next(ctx, call)
			case call.Executing:
				if err := validateExecutingContext(binding, call); err != nil {
					return nil, err
				}
			default:
				if err := decodeAndValidateToolArgs(binding, call); err != nil {
					return nil, err
				}
			}
			if err := route(call); err != nil {
				return nil, err
			}
			return next(ctx, call)
		}
	}
}

func validateExecutingContext(binding Binding, call *broker.Call) error {
	for key, source := range binding.Meta.ContextArgs {
		expected := call.Principal.Subject
		if source == "tenant" {
			expected = call.Principal.Tenant
		}
		if expected == "" || !broker.SameValue(call.Args[key], expected) {
			return broker.Deny(broker.OutcomeRejected, "invalid_plan", "caller context changed; create a new plan")
		}
	}
	if err := binding.Validate(call.Args); err != nil {
		return broker.Deny(
			broker.OutcomeRejected,
			"invalid_arguments",
			"plan arguments no longer match the tool schema",
		)
	}
	return nil
}

func decodeAndValidateToolArgs(binding Binding, call *broker.Call) error {
	args, err := binding.decode(call.RawArgs)
	if err != nil {
		return broker.Deny(broker.OutcomeRejected, "invalid_arguments", err.Error())
	}
	for key, source := range binding.Meta.ContextArgs {
		if _, supplied := args[key]; supplied {
			return broker.Deny(broker.OutcomeRejected, "invalid_arguments", "omit context argument "+key)
		}
		value := call.Principal.Subject
		if source == "tenant" {
			value = call.Principal.Tenant
		}
		if value == "" {
			return broker.Deny(broker.OutcomeRejected, "invalid_arguments", "required caller context unavailable")
		}
		if args == nil {
			args = map[string]any{}
		}
		args[key] = value
	}
	// Locks apply before schema validation, canonicalization and
	// policy, so OPA and the audit log see the effective values.
	if args, err = ApplyParamLocks(binding.Meta, args); err != nil {
		return err
	}
	if err := binding.Validate(args); err != nil {
		return broker.Deny(broker.OutcomeRejected, "invalid_arguments", err.Error())
	}
	call.Args = args
	return nil
}

// AssignRoles materializes permissions before the catalog is published.
func (c *Catalog) AssignRoles(roles func(Binding) []string) error {
	for _, kind := range []string{KindTool, KindResource, KindPrompt} {
		bindings := c.set(kind)
		for name, binding := range bindings {
			binding.Meta.Roles = roles(binding)
			fingerprint, err := bindingFingerprint(binding)
			if err != nil {
				return err
			}
			binding.Meta.Fingerprint = fingerprint
			bindings[name] = binding
		}
	}
	c.finalize()
	return nil
}
