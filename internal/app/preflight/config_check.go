package preflight

import (
	"context"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/controlplane/plugin"
	"github.com/kochabx/airlock/internal/dataplane/policy"
)

// CheckLocalConfig validates the build inputs available without connecting to
// a gateway, the database, the remote policy server or downstreams.
func CheckLocalConfig(ctx context.Context, cfg controlplane.Config) error {
	controlplane.ConfigFields()
	if _, _, err := app.LoadPolicyKeys(cfg.Policy); err != nil {
		return err
	}
	applied, plugins, err := app.ApplyPlugins(cfg)
	if err != nil {
		return err
	}
	cat, err := app.CompileCatalog(ctx, nil, applied)
	if err != nil {
		return err
	}
	if _, err := app.LoadInventoryWithOverlay(ctx, cfg.AssetsFile, nil); err != nil {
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
	tools := app.CatalogNames(cat, &applied)
	loader := &policy.Loader{Directory: cfg.Policy.Directory, ShadowDir: cfg.Policy.ShadowDir,
		DecodeData: controlplane.Decode, ReadFile: controlplane.ReadFile}
	_, _, _, err = loader.CompileSnapshot(ctx, tools, opts...)
	return err
}
