package app

import (
	"context"

	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/plugin"
	"github.com/kochabx/airlock/internal/policy"
)

// CheckLocalConfig validates the build inputs available without connecting to
// a gateway, the database, the remote policy server or downstreams.
func CheckLocalConfig(ctx context.Context, cfg controlplane.Config) error {
	controlplane.ConfigFields()
	if _, _, err := loadPolicyKeys(cfg.Policy); err != nil {
		return err
	}
	applied, plugins, err := ApplyPlugins(cfg)
	if err != nil {
		return err
	}
	catalog, err := compileCatalog(applied)
	if err != nil {
		return err
	}
	if _, err := loadInventoryWithOverlay(ctx, cfg.AssetsFile, nil); err != nil {
		return err
	}
	guards, err := plugin.CompilePolicies(ctx, plugins)
	if err != nil {
		return err
	}
	opts := manage.PolicyCompileOptions(cfg)
	for _, veto := range guards {
		if guard, ok := any(veto).(policy.Guardrail); ok {
			opts = append(opts, policy.WithRegisteredGuardrails(guard))
		}
	}
	rt := &runtime{catalog: catalog, effectiveCfg: &applied}
	// Include declared tools even when their schemas will be hydrated online.
	tools := rt.names()
	present := map[string]bool{}
	for _, name := range tools {
		present[name] = true
	}
	for _, tool := range applied.Tools {
		if !present[tool.Name] {
			tools = append(tools, tool.Name)
		}
	}
	loader := &policy.Loader{Directory: cfg.Policy.Directory, ShadowDir: cfg.Policy.ShadowDir,
		DecodeData: controlplane.Decode, ReadFile: controlplane.ReadFile}
	_, _, _, err = loader.CompileSnapshot(ctx, tools, opts...)
	return err
}
