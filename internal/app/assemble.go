package app

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/google/jsonschema-go/jsonschema"
	"maps"
	"os"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/dataplane/canonicalizer"
	"github.com/kochabx/airlock/internal/dataplane/binding"
	"github.com/kochabx/airlock/internal/dataplane/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/controlplane/plugin"
)

// The composition root translates control-plane configuration into each
// adapter's own settings, so adapters depend only on broker.

func PluginSettings(p controlplane.Plugins) plugin.Settings {
	s := plugin.Settings{
		Directory: p.Directory,
		Enabled:   p.EnabledNames(),
		Grant:     map[string]plugin.Grant{},
		Decode:    controlplane.Decode,
	}
	for name, g := range p.Items {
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
	for _, grant := range cfg.Plugins.Items {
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
	backends, _, err := plugin.Overlay(existing, nil, plugins)
	if err != nil {
		return cfg, nil, err
	}
	cfg.Upstreams = maps.Clone(cfg.Upstreams)
	if cfg.Upstreams == nil {
		cfg.Upstreams = map[string]controlplane.Upstream{}
	}
	cfg.Secrets.Env = maps.Clone(cfg.Secrets.Env)
	if cfg.Secrets.Env == nil {
		cfg.Secrets.Env = map[string]string{}
	}
	for name, b := range backends {
		upstream := controlplane.Upstream{
			Transport: b.Transport,
			Endpoint:  b.Endpoint,
		}
		if b.Transport == broker.TransportStdio {
			upstream.Container = &controlplane.Container{
				Image: b.Image,
				Args:  b.Args,
			}
		}
		if b.Credential != "" {
			// The manifest names an alias; the operator's grant maps it to
			// the environment variable that actually holds the credential.
			source := cfg.Plugins.Items[name].Credentials[b.Credential]
			if source == "" {
				return cfg, nil, fmt.Errorf("plugin %s: credential %q is not granted", name, b.Credential)
			}
			alias := "plugin/" + name + "/" + b.Credential
			if _, exists := cfg.Secrets.Env[alias]; exists {
				return cfg, nil, fmt.Errorf("plugin %s: credential alias %q is already declared", name, alias)
			}
			cfg.Secrets.Env[alias] = source
			upstream.SecretRef = broker.SecretPrefixEnv + alias
		}
		cfg.Upstreams[name] = upstream
	}
	return cfg, plugins, nil
}

// CompileCatalog builds the capability index from static config and durable catalog store.
func CompileCatalog(ctx context.Context, store brokercp.CapabilityStore, cfg controlplane.Config) (*binding.Index, error) {
	return compileCatalog(ctx, store, cfg)
}

func compileCatalog(ctx context.Context, store brokercp.CapabilityStore, cfg controlplane.Config) (*binding.Index, error) {
	cat, err := manage.CompileBindings(ctx, store, cfg)
	if err != nil {
		return nil, err
	}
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
		for _, b := range cat.Bindings(binding.KindTool) {
			tools[b.Meta.Name] = b.Meta.Access
		}
		if len(tools) > 0 {
			if err := protocol.ValidateComposites(composites, tools); err != nil {
				return nil, err
			}
		}
	}
	return cat, nil
}

// UpstreamSettings converts controlplane.Upstream into connector.Upstream.
func UpstreamSettings(b controlplane.Upstream) connector.Upstream {
	return upstreamSettings(b)
}

func upstreamSettings(b controlplane.Upstream) connector.Upstream {
	out := connector.Upstream{
		Timeout: b.Timeout, Transport: b.Transport, Endpoint: b.Endpoint,
		SecretRef: b.SecretRef, Header: b.Header,
		MaxConcurrency: b.MaxConcurrency, SchemaCheckSeconds: b.SchemaCheckSeconds, MaxDownstreamBytes: b.MaxDownstreamBytes,
		FromDB: b.Source == brokercp.SourceDB, PinnedDigest: b.PinnedDigest,
	}
	out.TLS = b.TLS
	if o := b.OpenAPI; o != nil {
		out.OpenAPI = &connector.OpenAPI{
			SpecFile: o.SpecFile,
			SpecData: o.SpecData,
			SHA256:   o.SHA256,
		}
		for _, op := range o.Operations {
			out.OpenAPI.Operations = append(out.OpenAPI.Operations,
				connector.OpenAPIOperation{ID: op.ID, Name: op.Name, ReadOnly: op.ReadOnly})
		}
	}
	out.CircuitBreaker = b.CircuitBreaker
	return out
}

// assetEntry is one asset as written in the assets file (camelCase keys).
type assetEntry struct {
	OwnerTeam   string            `json:"ownerTeam"`
	Criticality string            `json:"criticality"`
	Labels      map[string]string `json:"labels"`
}

// LoadInventoryWithOverlay loads static asset inventory merged with dynamic records.
func LoadInventoryWithOverlay(ctx context.Context, path string, extra []brokercp.AssetRecord) (*canonicalizer.FileInventory, error) {
	return loadInventoryWithOverlay(ctx, path, extra)
}

func loadInventoryWithOverlay(ctx context.Context, path string, extra []brokercp.AssetRecord) (*canonicalizer.FileInventory, error) {
	assets := map[string]canonicalizer.Asset{}
	if path != "" {
		var document struct {
			Assets map[string]assetEntry `json:"assets"`
		}
		if err := controlplane.DecodeFileContext(ctx, path, &document); err != nil {
			return nil, err
		}
		for id, a := range document.Assets {
			assets[id] = canonicalizer.Asset{
				OwnerTeam:   a.OwnerTeam,
				Criticality: a.Criticality,
				Labels:      a.Labels,
			}
		}
	}
	for _, a := range extra {
		assets[a.Name] = canonicalizer.Asset{
			OwnerTeam:   a.OwnerTeam,
			Criticality: a.Criticality,
			Labels:      a.Labels,
		}
	}
	return canonicalizer.NewInventory(assets)
}
