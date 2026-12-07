package app

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/google/jsonschema-go/jsonschema"
	"maps"
	"os"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/canonicalizer"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/plugin"
)

// The composition root translates control-plane configuration into each
// adapter's own settings, so adapters depend only on broker.

func PluginSettings(p controlplane.Plugins) plugin.Settings {
	s := plugin.Settings{
		Directory: p.Directory,
		Enabled:   p.Enabled,
		Grant:     map[string]plugin.Grant{},
		Decode:    controlplane.Decode,
	}
	for name, g := range p.Grant {
		s.Grant[name] = plugin.Grant{Capabilities: g.Capabilities, Credentials: g.Credentials}
	}
	return s
}

// PluginVerifier returns the signature check configured for plugins, or nil
// when no trusted key is configured.
func PluginVerifier(p controlplane.Plugins) (plugin.Verifier, error) {
	if p.PublicKeyFile == "" {
		return nil, nil
	}
	key, err := os.ReadFile(p.PublicKeyFile)
	if err != nil {
		return nil, fmt.Errorf("plugins.publicKeyFile: %w", err)
	}
	v, err := plugin.NewSignatureVerifier(string(key), p.RequireSignature)
	if err != nil {
		return nil, fmt.Errorf("plugins.publicKeyFile: %w", err)
	}
	return v, nil
}

// ApplyPlugins discovers enabled plugins and returns a copy of cfg with their
// backends, schema constraints and redaction rules applied.
func ApplyPlugins(cfg controlplane.Config) (controlplane.Config, []plugin.Loaded, error) {
	// Every variable the configuration reads a credential from (database,
	// Vault, IdP, Lark, ClickHouse, keys...) and every gateway variable is
	// off limits, derived from the configuration rather than listed here.
	reserved := map[string]bool{}
	for _, name := range cfg.SecretEnvNames() {
		reserved[name] = true
	}
	for _, grant := range cfg.Plugins.Grant {
		for _, source := range grant.Credentials {
			if source != "" && (reserved[source] || controlplane.ReservedEnv(source)) {
				return cfg, nil, errors.New("gateway identity credentials cannot be granted to plugins")
			}
		}
	}
	verify, err := PluginVerifier(cfg.Plugins)
	if err != nil {
		return cfg, nil, err
	}
	plugins, err := plugin.Discover(PluginSettings(cfg.Plugins), verify)
	if err != nil {
		return cfg, nil, err
	}
	existing := map[string]bool{}
	for name := range cfg.Upstreams {
		existing[name] = true
	}
	refs := make([]plugin.ToolRef, len(cfg.Tools))
	for i, t := range cfg.Tools {
		refs[i] = plugin.ToolRef{
			Name:         t.Name,
			Upstream:     t.Upstream,
			Access:       t.Access,
			SchemaSHA256: t.SchemaSHA256,
			InputSchema:  t.InputSchema,
			RedactFields: t.RedactFields,
		}
	}
	backends, refs, err := plugin.Overlay(existing, refs, plugins)
	if err != nil {
		return cfg, nil, err
	}
	cfg.Upstreams = maps.Clone(cfg.Upstreams)
	for name, b := range backends {
		upstream := controlplane.Upstream{
			Transport: b.Transport,
			Command:   b.Command,
			Args:      b.Args,
			Endpoint:  b.Endpoint,
		}
		if b.Credential != "" {
			// The manifest names an alias; the operator's grant maps it to
			// the environment variable that actually holds the credential.
			source := cfg.Plugins.Grant[name].Credentials[b.Credential]
			if source == "" {
				return cfg, nil, fmt.Errorf("plugin %s: credential %q is not granted", name, b.Credential)
			}
			upstream.Secret = controlplane.SecretFromEnv(source)
		}
		cfg.Upstreams[name] = upstream
	}
	tools := make([]controlplane.Tool, len(cfg.Tools))
	for i, t := range cfg.Tools {
		t.InputSchema, t.RedactFields = refs[i].InputSchema, refs[i].RedactFields
		tools[i] = t
	}
	cfg.Tools = tools
	return cfg, plugins, nil
}

func compileCatalog(cfg controlplane.Config) (*exports.Catalog, error) {
	if composites := cfg.Agent.Calls.Composites; len(composites) > 0 {
		for _, plan := range composites {
			raw, err := json.Marshal(plan.InputSchema)
			if err != nil {
				return nil, fmt.Errorf("composite %q: invalid schema", plan.Name)
			}
			var schema jsonschema.Schema
			if err := json.Unmarshal(raw, &schema); err != nil {
				return nil, fmt.Errorf("composite %q: %w", plan.Name, err)
			}
			if _, err := schema.Resolve(nil); err != nil {
				return nil, fmt.Errorf("composite %q: %w", plan.Name, err)
			}
		}
		tools := map[string]broker.AccessLevel{}
		for _, tool := range cfg.Tools {
			tools[tool.Name] = broker.AccessLevel(tool.Access)
		}
		if err := broker.ValidateComposites(composites, tools); err != nil {
			return nil, err
		}
	}
	spec := exports.Spec{Upstreams: map[string]bool{}}
	for name := range cfg.Upstreams {
		spec.Upstreams[name] = true
	}
	for _, t := range cfg.Tools {
		tool := exports.Tool{
			Name: t.Name, Description: t.Description, Upstream: t.Upstream, Tool: t.Tool,
			Access: t.Access, Scope: t.Scope, Impact: t.Impact,
			Approval: t.Approval, SchemaSHA256: t.SchemaSHA256, SecretRef: t.SecretRef,
			Roles: t.Roles, Tenants: t.Tenants, InputSchema: t.InputSchema,
			DryRunTool: t.DryRunTool, DryRunArgs: t.DryRunArgs, StatusTool: t.StatusTool,
			ParamLocks: t.ParamLocks, ParamLockMode: t.ParamLockMode,
			Limits: exports.Limits{
				Timeout:      t.Timeout,
				Retries:      t.Retries,
				Concurrency:  t.Concurrency,
				Rate:         t.Rate,
				MaxBytes:     t.MaxBytes,
				MaxLines:     t.MaxLines,
				CacheSeconds: t.CacheSeconds,
				MaxTokens:    t.MaxTokens,
				RedactFields: t.RedactFields,
			},
		}
		tool.Aliases, tool.Keywords, tool.ContextArgs = t.Aliases, t.Keywords, t.ContextArgs
		if r := t.Route; r != nil {
			route := &broker.Route{Arg: r.Arg, Strip: r.Strip, Targets: map[string]broker.RouteTarget{}}
			for key, target := range r.Targets {
				route.Targets[key] = broker.RouteTarget{
					Upstream:    target.Upstream,
					Environment: target.Environment,
					SecretRef:   target.SecretRef,
				}
			}
			tool.Route = route
		}
		if c := t.Canonical; c != nil {
			tool.Canonical = &broker.CanonicalSpec{
				Kind:             c.Kind,
				Arg:              c.Arg,
				AssetArg:         c.AssetArg,
				NamespaceArg:     c.NamespaceArg,
				NameArg:          c.NameArg,
				Group:            c.Group,
				Version:          c.Version,
				Resource:         c.Resource,
				Verb:             c.Verb,
				Dialect:          c.Dialect,
				RequiredLabels:   c.RequiredLabels,
				ReadOnlyCommands: c.ReadOnlyCommands,
			}
		}
		spec.Tools = append(spec.Tools, tool)
	}
	for _, r := range cfg.Resources {
		spec.Resources = append(
			spec.Resources,
			exports.Resource{
				Name:        r.Name,
				Description: r.Description,
				Upstream:    r.Upstream,
				URITemplate: r.URITemplate,
				Allow:       r.Allow,
				MaxBytes:    r.MaxBytes,
				Roles:       r.Roles,
				Tenants:     r.Tenants,
			},
		)
	}
	for _, p := range cfg.Prompts {
		spec.Prompts = append(
			spec.Prompts,
			exports.Prompt{
				Name:        p.Name,
				Description: p.Description,
				Upstream:    p.Upstream,
				Prompt:      p.Prompt,
				Roles:       p.Roles,
				Tenants:     p.Tenants,
			},
		)
	}
	return exports.Compile(spec)
}

func upstreamSettings(b controlplane.Upstream) connector.Upstream {
	out := connector.Upstream{
		CAFile: b.CAFile, CertFile: b.CertFile, KeyFile: b.KeyFile, Timeout: b.Timeout,
		Transport: b.Transport, Endpoint: b.Endpoint, SecretEnv: b.Secret.Env(), Header: b.Header,
		Command: b.Command, Args: b.Args, PassEnv: b.PassEnv,
		MaxConcurrency: b.MaxConcurrency, SchemaCheckSeconds: b.SchemaCheckSeconds, MaxResponseBytes: b.MaxResponseBytes,
	}
	if s := b.Sandbox; s != nil {
		out.Sandbox = &connector.Sandbox{
			Namespaces:   s.Namespaces,
			Network:      s.Network,
			Wrapper:      s.Wrapper,
			MaxMemoryMB:  s.MaxMemoryMB,
			MaxProcesses: s.MaxProcesses,
			MaxOpenFiles: s.MaxOpenFiles,
			WorkDir:      s.WorkDir,
		}
	}
	if o := b.OpenAPI; o != nil {
		out.OpenAPI = &connector.OpenAPI{SpecFile: o.SpecFile, SHA256: o.SHA256, AllowPrivateNetwork: o.AllowPrivateNetwork}
		for _, op := range o.Operations {
			out.OpenAPI.Operations = append(out.OpenAPI.Operations,
				connector.OpenAPIOperation{ID: op.ID, Name: op.Name, ReadOnly: op.ReadOnly})
		}
	}
	if c := b.CircuitBreaker; c != nil {
		out.CircuitBreaker = &broker.BreakerSettings{
			FailureThreshold: c.FailureThreshold,
			OpenSeconds:      c.OpenSeconds,
			HalfOpenMaxCalls: c.HalfOpenMaxCalls,
		}
	}
	return out
}

// assetEntry is one asset as written in the assets file (camelCase keys).
type assetEntry struct {
	Environment string            `json:"environment" validate:"required"`
	OwnerTeam   string            `json:"ownerTeam"`
	Criticality string            `json:"criticality"`
	Labels      map[string]string `json:"labels"`
}

// loadInventory reads the trusted asset inventory with the shared loader.
func loadInventory(path string) (*canonicalizer.FileInventory, error) {
	if path == "" {
		return canonicalizer.NewInventory(nil)
	}
	var document struct {
		Assets map[string]assetEntry `json:"assets"`
	}
	if err := controlplane.DecodeFile(path, &document); err != nil {
		return nil, err
	}
	assets := make(map[string]canonicalizer.Asset, len(document.Assets))
	for id, a := range document.Assets {
		assets[id] = canonicalizer.Asset{
			Environment: a.Environment,
			OwnerTeam:   a.OwnerTeam,
			Criticality: a.Criticality,
			Labels:      a.Labels,
		}
	}
	return canonicalizer.NewInventory(assets)
}
