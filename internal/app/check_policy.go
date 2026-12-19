package app

import (
	"context"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/policy"
	"github.com/kochabx/airlock/internal/secrets"
)

func (d *checker) credentials(ctx context.Context) {
	cfg := d.cfg
	refs := map[string]bool{}
	for _, b := range cfg.Upstreams {
		if b.SecretRef != "" {
			refs[b.SecretRef] = true
		}
	}
	for _, r := range cfg.Rules {
		if r.SecretRef != "" {
			refs[r.SecretRef] = true
		}
	}
	for _, t := range cfg.Tools {
		if t.SecretRef != "" {
			refs[t.SecretRef] = true
		}
	}
	for name := range cfg.Secrets.OAuth {
		refs["oauth:"+name] = true
	}
	d.gatewaySecrets()
	if len(refs) == 0 && cfg.Secrets.Vault == nil {
		d.add("credentials", checkSkip, "no secret references", "")
		return
	}
	b := &secrets.Broker{Env: cfg.Secrets.Env, Exec: cfg.Secrets.Exec, Reserved: cfg.SecretEnvNames()}
	if d.deps.OAuthCredentials != nil {
		oauth, err := d.deps.OAuthCredentials(cfg.Secrets.OAuth)
		if err != nil {
			d.add("credentials oauth", checkFail, err.Error(), "Check secrets.oauth.*.tls.caFile paths.")
		}
		b.OAuth = oauth
	}
	if v := cfg.Secrets.Vault; v != nil {
		var caFile string
		if v.TLS != nil {
			caFile = v.TLS.CAFile
		}
		vault, err := secrets.NewVault(v.Address, v.Token.RevealOrEmpty(), caFile)
		if err != nil {
			d.add("credentials vault", checkFail, err.Error(), "Check secrets.vault.tls.caFile.")
			return
		}
		b.Vault = vault
	}
	who := broker.Principal{
		Subject: cfg.Stdio.Principal, Agent: cfg.Stdio.Agent,
	}
	for _, ref := range slices.Sorted(maps.Keys(refs)) {
		lctx, cancel := context.WithTimeout(ctx, checkLeaseTimeout)
		lease, err := b.Lease(lctx, who, ref)
		if err == nil {
			err = lease.Release(lctx)
		}
		cancel()
		hint := "Check the variable, helper command or Vault path and the gateway's permissions."
		switch {
		case strings.HasPrefix(ref, "exec:"):
			hint = "Run the helper by hand as the gateway user; it must print {\"value\": ...} or {\"values\": {...}}."
		case strings.HasPrefix(ref, "vault"):
			hint = "Check secrets.vault.address, the token's policy and that the path or role exists."
		case strings.HasPrefix(ref, "oauth:"):
			hint = "Check secrets.oauth tokenUrl, the client registration, audience/scope and the subject token file."
		}
		d.result("credentials "+ref, err, "issued and released", hint)
	}
}

func (d *checker) gatewaySecrets() {
	cfg := d.cfg
	if o := cfg.OIDC; o != nil && o.UI != nil && !o.UI.ClientSecret.IsZero() {
		_, err := o.UI.ClientSecret.Reveal()
		d.result("oidc.ui.clientSecret", err, "set", "Export the variable oidc.ui.clientSecret refers to.")
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Secrets.OAuth)) {
		if secret := cfg.Secrets.OAuth[name].ClientSecret; !secret.IsZero() {
			_, err := secret.Reveal()
			d.result("secrets.oauth."+name+".clientSecret", err, "set", "Export the variable the clientSecret refers to.")
		}
	}
	if file := cfg.Plugins.PublicKeyFile; file != "" {
		_, err := os.Stat(file)
		d.result("plugins.publicKeyFile", err, file, "Point plugins.publicKeyFile at the trusted signing key.")
	}
}

func (d *checker) policy(ctx context.Context) {
	cfg := d.cfg
	applied := cfg
	if d.deps.ApplyPlugins != nil {
		var err error
		applied, err = d.deps.ApplyPlugins(cfg)
		if err != nil {
			d.add(
				"plugins",
				checkFail,
				err.Error(),
				"Run `airlock plugin list` and reinstall or disable the broken plugin.",
			)
			return
		}
	}
	if len(applied.Rules) > 0 && applied.Storage.Durable() && d.deps.ExpandFromStore != nil {
		sctx, cancel := context.WithTimeout(ctx, checkStoreTimeout)
		err := d.deps.ExpandFromStore(sctx, &applied)
		cancel()
		if err != nil {
			d.add("rules", checkWarn, err.Error(), "Policy is checked without rule-exposed tools.")
		}
	}
	var names []string
	if d.deps.CompileCatalog != nil {
		catalog, err := d.deps.CompileCatalog(applied)
		if err != nil {
			d.add("catalog", checkFail, err.Error(), "Fix the tool, resource or prompt definitions.")
			return
		}
		for _, kind := range []string{exports.KindTool, exports.KindResource, exports.KindPrompt} {
			for _, b := range catalog.Bindings(kind) {
				names = append(names, b.Meta.Name)
			}
		}
	}
	dir := cfg.Policy.Directory
	switch {
	case dir == "" && cfg.Policy.BundleURL != "":
		if _, err := policy.Compile(ctx, names, policy.Source{}, manage.PolicyCompileOptions(cfg)...); err != nil {
			d.result("policy", err, "built-in guardrails", "")
			return
		}
		d.add("policy", checkSkip, "bundle "+cfg.Policy.BundleURL+" is fetched and verified at startup", "")
		return
	case dir == "":
		_, err := policy.Compile(ctx, names, policy.Source{}, manage.PolicyCompileOptions(cfg)...)
		d.result("policy", err, "built-in guardrails", "")
		return
	}
	src, err := policy.LoadDirectoryWith(dir, controlplane.Decode)
	if err == nil {
		_, err = policy.Compile(ctx, names, src, manage.PolicyCompileOptions(cfg)...)
	}
	d.result("policy compile", err, dir, "Run `opa check` on the policy directory and fix the reported module.")
	report, err := policy.RunTests(ctx, dir)
	switch {
	case err != nil && strings.Contains(err.Error(), "no policy tests"):
		d.add(
			"policy tests",
			checkWarn,
			"no *_test.rego files in "+dir,
			"Add policy tests; `airlock policy test` runs them in CI.",
		)
	case err != nil:
		d.add(
			"policy tests",
			checkFail,
			strings.TrimSpace(lastLine(report)+" "+err.Error()),
			"Run `airlock policy test "+dir+"` to see the failing cases.",
		)
	default:
		d.add("policy tests", checkOK, lastLine(report), "")
	}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndex(s, "\n")+1:]
}
