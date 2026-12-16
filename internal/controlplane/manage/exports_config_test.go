package manage_test

import (
	"encoding/json/jsontext"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/exportstore"
	"github.com/kochabx/airlock/internal/storage/reviews"
	"github.com/kochabx/airlock/internal/storage/seal"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/upstreams"
)

func TestExportsConfigServiceSeedImportExportAndPreview(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	revStore, err := reviews.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}

	svc := &manage.ExportsConfigService{
		Store:   expStore,
		Reviews: revStore,
	}

	seedYAML := `
tools:
  - name: k8s.pods_log
    upstream: k8s
    tool: pods_log
    description: Read pod logs
    access: read
    scope: namespace
    timeoutSeconds: 20
rules:
  - name: k8s-read
    upstream: k8s
    match:
      - pods_list
      - events_list
    access: read
    scope: namespace
    <<: &readLimits
      timeoutSeconds: 20
      retries: 1
      maxBytes: 262144
      cacheSeconds: 5
`
	seedFile := filepath.Join(t.TempDir(), "seed.yaml")
	if err := os.WriteFile(seedFile, []byte(seedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.SeedIfNeeded(ctx, seedFile); err != nil {
		t.Fatalf("SeedIfNeeded: %v", err)
	}
	// Second seed must be a no-op even if file changes.
	if err := os.WriteFile(seedFile, []byte("tools: []"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.SeedIfNeeded(ctx, seedFile); err != nil {
		t.Fatalf("second SeedIfNeeded: %v", err)
	}

	// Overlay should apply 1 tool + 1 rule (with anchored timeoutSeconds=20).
	ov := &manage.ExportsOverlay{Store: expStore}
	cfg, _, err := ov.Apply(ctx, controlplane.Config{
		Upstreams: map[string]controlplane.Upstream{"k8s": {}},
	}, true)
	if err != nil {
		t.Fatalf("ExportsOverlay.Apply: %v", err)
	}
	if len(cfg.Tools) != 1 || cfg.Tools[0].Name != "k8s.pods_log" {
		t.Fatalf("unexpected tools after overlay: %+v", cfg.Tools)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].Timeout != 20 || cfg.Rules[0].CacheSeconds != 5 {
		t.Fatalf("unexpected rules after overlay (anchor expansion): %+v", cfg.Rules)
	}

	// ExportYAML should round-trip cleanly.
	exported, err := svc.ExportYAML(ctx)
	if err != nil || len(exported) == 0 {
		t.Fatalf("ExportYAML: %v", err)
	}
}

func TestSeedKubernetesExamples(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "k8s-seed.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	upStore, err := upstreams.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := &manage.ExportsConfigService{
		Store:     expStore,
		Upstreams: upStore,
	}

	seedPath := filepath.Join("..", "..", "..", "examples", "kubernetes", "seed.yaml")

	if err := svc.SeedIfNeeded(ctx, seedPath); err != nil {
		t.Fatalf("SeedIfNeeded(kubernetes examples): %v", err)
	}

	ups, err := upStore.List(ctx)
	if err != nil || len(ups) != 2 {
		t.Fatalf("expected 2 upstreams (k8s, grafana), got %d (err=%v)", len(ups), err)
	}
	for _, rec := range ups {
		u, err := manage.UnmarshalDynamicUpstream(rec.Upstream)
		if err != nil {
			t.Fatalf("UnmarshalDynamicUpstream(%s): %v", rec.Name, err)
		}
		if !u.AllowPrivateNetwork {
			t.Fatalf("upstream %q: expected allowPrivateNetwork=true after seeding", rec.Name)
		}
	}
	exported, err := svc.ExportYAML(ctx)
	if err != nil {
		t.Fatalf("ExportYAML: %v", err)
	}
	if _, err := svc.ImportYAML(ctx, exported, "replace", "admin"); err != nil {
		t.Fatalf("ImportYAML(exported): %v", err)
	}
	upsAfter, err := upStore.List(ctx)
	if err != nil || len(upsAfter) != 2 {
		t.Fatalf("expected 2 upstreams after round-trip, got %d (err=%v)", len(upsAfter), err)
	}
	for _, rec := range upsAfter {
		u, err := manage.UnmarshalDynamicUpstream(rec.Upstream)
		if err != nil {
			t.Fatalf("UnmarshalDynamicUpstream(%s) after round-trip: %v", rec.Name, err)
		}
		if !u.AllowPrivateNetwork {
			t.Fatalf("upstream %q: allowPrivateNetwork lost during ExportYAML/ImportYAML round-trip", rec.Name)
		}
	}
	ov := &manage.ExportsOverlay{Store: expStore}
	cfg, _, err := ov.Apply(ctx, controlplane.Config{
		Environment: "production",
		Upstreams: map[string]controlplane.Upstream{
			"k8s":     {},
			"grafana": {},
		},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tools) != 1 || cfg.Tools[0].Name != "k8s.pods_log" {
		t.Fatalf("unexpected tools: %+v", cfg.Tools)
	}
	if len(cfg.Rules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(cfg.Rules))
	}
	for _, r := range cfg.Rules {
		if r.Timeout != 20 || r.Retries != 1 || r.MaxBytes != 262144 || r.CacheSeconds != 5 {
			t.Fatalf("rule did not expand &readLimits anchor: %+v", r)
		}
	}
}

func TestBatchPutTools(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "batch.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := &manage.ExportsConfigService{Store: expStore}

	recs, err := svc.BatchPutTools(ctx, []manage.ExportToolBatchItem{
		{
			Name: "k8s.pods_list",
			Spec: jsontext.Value(`{"name":"k8s.pods_list","upstream":"k8s","tool":"pods_list","access":"read","scope":"namespace"}`),
		},
		{
			Name: "k8s.events_list",
			Spec: jsontext.Value(`{"name":"k8s.events_list","upstream":"k8s","tool":"events_list","access":"read","scope":"namespace"}`),
		},
	}, "admin")
	if err != nil {
		t.Fatalf("BatchPutTools: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}
}

func TestSeedAllowsPrivateNetworkByDefault(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "seed-private.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	upStore, err := upstreams.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := &manage.ExportsConfigService{
		Store:     expStore,
		Upstreams: upStore,
	}

	seedYAML := `
upstreams:
  petstore:
    transport: openapi
    endpoint: https://petstore.internal.svc/v1
    openapi:
      specData: |
        openapi: "3.0.0"
        info: {title: Pet, version: "1.0"}
        paths:
          /pets:
            get:
              operationId: listPets
              responses:
                "200": {description: ok}
      operations:
        - id: listPets
          readOnly: true
`
	seedFile := filepath.Join(t.TempDir(), "seed.yaml")
	if err := os.WriteFile(seedFile, []byte(seedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.SeedIfNeeded(ctx, seedFile); err != nil {
		t.Fatalf("SeedIfNeeded: %v", err)
	}

	rec, err := upStore.Get(ctx, "petstore")
	if err != nil {
		t.Fatalf("Get(petstore): %v", err)
	}
	u, err := manage.UnmarshalDynamicUpstream(rec.Upstream)
	if err != nil {
		t.Fatalf("UnmarshalDynamicUpstream(petstore): %v", err)
	}
	if !u.AllowPrivateNetwork {
		t.Fatal("expected SeedIfNeeded to set u.AllowPrivateNetwork=true")
	}
	if u.OpenAPI == nil || !u.OpenAPI.AllowPrivateNetwork {
		t.Fatal("expected SeedIfNeeded to set u.OpenAPI.AllowPrivateNetwork=true")
	}

	// Direct ImportYAML without allowPrivateNetwork must leave it false.
	importYAML := `
upstreams:
  external:
    transport: http
    endpoint: https://api.example.com/mcp
`
	if _, err := svc.ImportYAML(ctx, []byte(importYAML), "create-only", "admin"); err != nil {
		t.Fatalf("ImportYAML: %v", err)
	}
	extRec, err := upStore.Get(ctx, "external")
	if err != nil {
		t.Fatalf("Get(external): %v", err)
	}
	extU, err := manage.UnmarshalDynamicUpstream(extRec.Upstream)
	if err != nil {
		t.Fatalf("UnmarshalDynamicUpstream(external): %v", err)
	}
	if extU.AllowPrivateNetwork {
		t.Fatal("expected direct ImportYAML without allowPrivateNetwork to keep AllowPrivateNetwork=false")
	}
}

func TestUpstreamsOverlayInheritsDefaultTLS(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "overlay-tls.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	upStore, err := upstreams.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := &manage.ExportsConfigService{
		Store:     expStore,
		Upstreams: upStore,
	}

	seedPath := filepath.Join("..", "..", "..", "examples", "kubernetes", "seed.yaml")
	if err := svc.SeedIfNeeded(ctx, seedPath); err != nil {
		t.Fatalf("SeedIfNeeded: %v", err)
	}
	extraYAML := `
upstreams:
  plain-http:
    transport: http
    endpoint: http://plain.internal.svc/mcp
  public-https:
    transport: http
    endpoint: https://api.example.com/mcp
  local-stdio:
    transport: stdio
    container:
      image: ghcr.io/example/mcp:latest
`
	if _, err := svc.ImportYAML(ctx, []byte(extraYAML), "create-only", "admin"); err != nil {
		t.Fatalf("ImportYAML(extra): %v", err)
	}
	stdioRec, err := upStore.Get(ctx, "local-stdio")
	if err != nil {
		t.Fatalf("Get(local-stdio): %v", err)
	}
	if err := upStore.ResolveDigest(ctx, stdioRec, "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("ResolveDigest(local-stdio): %v", err)
	}

	baseCfg := controlplane.Config{
		TLS: &controlplane.TLS{
			CAFile:   "/etc/airlock-trust/ca.crt",
			CertFile: "/etc/airlock-client/tls.crt",
			KeyFile:  "/etc/airlock-client/tls.key",
		},
	}
	ov := &manage.UpstreamsOverlay{Store: upStore}
	cfg, _, err := ov.Apply(ctx, baseCfg, false)
	if err != nil {
		t.Fatalf("UpstreamsOverlay.Apply: %v", err)
	}

	for _, name := range []string{"k8s", "grafana"} {
		u, ok := cfg.Upstreams[name]
		if !ok {
			t.Fatalf("missing upstream %q", name)
		}
		if u.TLS == nil || u.TLS.CAFile != baseCfg.TLS.CAFile || u.TLS.CertFile != baseCfg.TLS.CertFile || u.TLS.KeyFile != baseCfg.TLS.KeyFile {
			t.Fatalf("upstream %q did not inherit default TLS: %+v", name, u.TLS)
		}
	}
	if u := cfg.Upstreams["plain-http"]; u.TLS != nil {
		t.Fatalf("plain-http upstream should not inherit TLS, got %+v", u.TLS)
	}
	if u := cfg.Upstreams["local-stdio"]; u.TLS != nil {
		t.Fatalf("stdio upstream should not inherit TLS, got %+v", u.TLS)
	}
	if u := cfg.Upstreams["public-https"]; u.TLS == nil {
		t.Fatal("public-https should inherit default TLS when Hosts is empty")
	}

	// With Hosts scoped to internal endpoints, public-https must not receive default TLS.
	scopedCfg := baseCfg
	scopedTLS := *baseCfg.TLS
	scopedTLS.Hosts = []string{"mcp.internal.example", "*.svc.cluster.local"}
	scopedCfg.TLS = &scopedTLS
	scopedOut, _, err := ov.Apply(ctx, scopedCfg, false)
	if err != nil {
		t.Fatalf("UpstreamsOverlay.Apply(scoped): %v", err)
	}
	for _, name := range []string{"k8s", "grafana"} {
		if u := scopedOut.Upstreams[name]; u.TLS == nil || u.TLS.CertFile != baseCfg.TLS.CertFile {
			t.Fatalf("scoped upstream %q did not inherit default TLS: %+v", name, u.TLS)
		}
	}
	if u := scopedOut.Upstreams["public-https"]; u.TLS != nil {
		t.Fatalf("public-https must not inherit default TLS when excluded by tls.hosts, got %+v", u.TLS)
	}
}

func seedTestExportsForUpstream(t *testing.T, expStore *exportstore.Store, upstream string) {
	t.Helper()
	ctx := t.Context()
	items := []brokercp.ExportRecord{
		{
			Kind:    brokercp.ExportKindTool,
			ID:      upstream + ".tool",
			Enabled: true,
			Spec:    jsontext.Value(`{"name":"` + upstream + `.tool","upstream":"` + upstream + `","tool":"t1","access":"read"}`),
		},
		{
			Kind:    brokercp.ExportKindRule,
			ID:      upstream + "-rule",
			Enabled: true,
			Spec:    jsontext.Value(`{"name":"` + upstream + `-rule","upstream":"` + upstream + `","match":["*"],"access":"read"}`),
		},
		{
			Kind:    brokercp.ExportKindResource,
			ID:      upstream + ".res",
			Enabled: true,
			Spec:    jsontext.Value(`{"name":"` + upstream + `.res","upstream":"` + upstream + `","uriTemplate":"res://` + upstream + `/{id}","allow":["*"]}`),
		},
		{
			Kind:    brokercp.ExportKindPrompt,
			ID:      upstream + ".prompt",
			Enabled: true,
			Spec:    jsontext.Value(`{"name":"` + upstream + `.prompt","upstream":"` + upstream + `","prompt":"p1"}`),
		},
	}
	for _, rec := range items {
		if _, err := expStore.Put(ctx, rec, "admin", 0); err != nil {
			t.Fatalf("Put(%s/%s): %v", rec.Kind, rec.ID, err)
		}
	}
}

func TestExportsOverlaySkipsUnavailableUpstreams(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "overlay-skip.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	seedTestExportsForUpstream(t, expStore, "k8s")
	seedTestExportsForUpstream(t, expStore, "mongo")

	ov := &manage.ExportsOverlay{Store: expStore}
	cfg, _, err := ov.Apply(ctx, controlplane.Config{
		Upstreams: map[string]controlplane.Upstream{"k8s": {}},
	}, false)
	if err != nil {
		t.Fatalf("ExportsOverlay.Apply: %v", err)
	}
	if len(cfg.Tools) != 1 || cfg.Tools[0].Upstream != "k8s" {
		t.Fatalf("expected only k8s tool, got %+v", cfg.Tools)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].Upstream != "k8s" {
		t.Fatalf("expected only k8s rule, got %+v", cfg.Rules)
	}
	if len(cfg.Resources) != 1 || cfg.Resources[0].Upstream != "k8s" {
		t.Fatalf("expected only k8s resource, got %+v", cfg.Resources)
	}
	if len(cfg.Prompts) != 1 || cfg.Prompts[0].Upstream != "k8s" {
		t.Fatalf("expected only k8s prompt, got %+v", cfg.Prompts)
	}
}

func TestUpstreamsServiceDeleteCascadesExports(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "cascade.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	upStore, err := upstreams.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"k8s", "mongo"} {
		if _, err := upStore.Create(ctx, brokercp.UpstreamRecord{
			Name:     name,
			Enabled:  true,
			Upstream: jsontext.Value(`{"transport":"streamable_http","endpoint":"https://example.com/` + name + `"}`),
		}, nil, "admin", 0); err != nil {
			t.Fatalf("Create(%s): %v", name, err)
		}
		seedTestExportsForUpstream(t, expStore, name)
	}

	var syncKinds []brokercp.PendingKind
	svc := &manage.UpstreamsService{
		Store:   upStore,
		Exports: expStore,
		RequestSync: func(_ string, kinds ...brokercp.PendingKind) {
			syncKinds = append(syncKinds, kinds...)
		},
	}

	if err := svc.Delete(ctx, "mongo", "admin"); err != nil {
		t.Fatalf("Delete(mongo): %v", err)
	}

	ups, err := upStore.List(ctx)
	if err != nil || len(ups) != 1 || ups[0].Name != "k8s" {
		t.Fatalf("expected only k8s upstream remaining, got %+v (err=%v)", ups, err)
	}
	exps, err := expStore.List(ctx, "")
	if err != nil || len(exps) != 4 {
		t.Fatalf("expected 4 k8s exports remaining, got %d (err=%v)", len(exps), err)
	}
	for _, rec := range exps {
		if rec.ID[:3] != "k8s" {
			t.Fatalf("unexpected non-k8s export remaining: %+v", rec)
		}
	}
	if !slices.Contains(syncKinds, brokercp.PendingUpstreams) || !slices.Contains(syncKinds, brokercp.PendingExports) {
		t.Fatalf("expected PendingUpstreams and PendingExports sync, got %+v", syncKinds)
	}
}

func TestUpstreamsServiceDeleteRejectsStaticReference(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "static-ref.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	upStore, err := upstreams.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}
	expStore, err := exportstore.Open(ctx, db, nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := upStore.Create(ctx, brokercp.UpstreamRecord{
		Name:     "mongo",
		Enabled:  true,
		Upstream: jsontext.Value(`{"transport":"streamable_http","endpoint":"https://example.com/mongo"}`),
	}, nil, "admin", 0); err != nil {
		t.Fatal(err)
	}
	seedTestExportsForUpstream(t, expStore, "mongo")

	svc := &manage.UpstreamsService{
		Store:   upStore,
		Exports: expStore,
		StaticCfg: func() controlplane.Config {
			return controlplane.Config{
				Tools: []controlplane.Tool{{Name: "mongo.static", Upstream: "mongo"}},
			}
		},
	}

	err = svc.Delete(ctx, "mongo", "admin")
	if !errors.Is(err, brokercp.ErrUpstreamStaticConflict) {
		t.Fatalf("expected ErrUpstreamStaticConflict, got %v", err)
	}
	if _, err := upStore.Get(ctx, "mongo"); err != nil {
		t.Fatalf("mongo upstream should still exist: %v", err)
	}
	exps, err := expStore.List(ctx, "")
	if err != nil || len(exps) != 4 {
		t.Fatalf("mongo exports should still exist, got %d (err=%v)", len(exps), err)
	}
}

func TestBuildRunnerWorkloadsSecretFiles(t *testing.T) {
	ctx := t.Context()
	db, err := sqldb.OpenSQLite(ctx, filepath.Join(t.TempDir(), "workload-files.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	sealer, err := seal.ParseEncryptionKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	upStore, err := upstreams.Open(ctx, db, sealer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := upStore.Create(ctx, brokercp.UpstreamRecord{
		Name:     "k8s-mcp",
		Enabled:  true,
		Upstream: jsontext.Value(`{"transport":"stdio","container":{"image":"ghcr.io/example/k8s:v1","secrets":[{"env":"API_TOKEN","ref":"store:k8s-mcp#API_TOKEN"},{"file":"/run/secrets/kubeconfig","env":"KUBECONFIG","ref":"store:k8s-mcp#file:/run/secrets/kubeconfig"},{"file":"/etc/ssl/ca.pem","ref":"store:k8s-mcp#file:/etc/ssl/ca.pem"}]}}`),
	}, map[string]string{
		"API_TOKEN":                    "tok-123",
		"file:/run/secrets/kubeconfig": "apiVersion: v1\nkind: Config\n",
		"file:/etc/ssl/ca.pem":         "---CERT---",
	}, "admin", 0); err != nil {
		t.Fatalf("Create: %v", err)
	}

	cfg := controlplane.Config{
		Upstreams: map[string]controlplane.Upstream{
			"k8s-mcp": {
				Source: "db",
				Container: &controlplane.Container{
					Image: "ghcr.io/example/k8s:v1",
					Secrets: []controlplane.ContainerSecret{
						{Env: "API_TOKEN", Ref: "store:k8s-mcp#API_TOKEN"},
						{File: "/run/secrets/kubeconfig", Env: "KUBECONFIG", Ref: "store:k8s-mcp#file:/run/secrets/kubeconfig"},
						{File: "/etc/ssl/ca.pem", Ref: "store:k8s-mcp#file:/etc/ssl/ca.pem"},
					},
				},
				Transport: "stdio",
			},
		},
	}
	workloads, err := manage.BuildRunnerWorkloads(ctx, cfg, upStore, nil, broker.Principal{}, nil)
	if err != nil {
		t.Fatalf("BuildRunnerWorkloads: %v", err)
	}
	if len(workloads) != 1 {
		t.Fatalf("expected 1 workload, got %d", len(workloads))
	}
	w := workloads[0]
	if w.Files["/run/secrets/kubeconfig"] != "apiVersion: v1\nkind: Config\n" || w.Files["/etc/ssl/ca.pem"] != "---CERT---" {
		t.Fatalf("unexpected w.Files: %+v", w.Files)
	}
	if _, leaked := w.Env["file:/run/secrets/kubeconfig"]; leaked {
		t.Fatalf("file-only secret key leaked into w.Env: %+v", w.Env)
	}
	if _, leaked := w.Env["file:/etc/ssl/ca.pem"]; leaked {
		t.Fatalf("file-only secret key leaked into w.Env: %+v", w.Env)
	}
	if w.Env["API_TOKEN"] != "tok-123" || w.Env["KUBECONFIG"] != "/run/secrets/kubeconfig" {
		t.Fatalf("unexpected w.Env: %+v", w.Env)
	}

	w2 := w
	w2.Files = map[string]string{"/run/secrets/kubeconfig": "changed"}
	if manage.HashWorkloadSpec(w) == manage.HashWorkloadSpec(w2) {
		t.Fatal("HashWorkloadSpec should change when Files changes")
	}
}
