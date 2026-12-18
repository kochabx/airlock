package app

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kochabx/airlock/internal/audit"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/dlp"
)

func TestGovernanceEndToEnd(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AIRLOCK_GOV_KEY", strings.Repeat("cd", 32))

	cfg := controlplane.Config{
		Environment: "staging",
		SecretKey:   controlplane.SecretFromEnv("AIRLOCK_GOV_KEY"),
		Storage:     controlplane.Storage{Path: filepath.Join(dir, "airlock.db")},
	}
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	ruleAPI := governanceAPI{svc: gw.govSvc, gw: gw}
	before, err := ruleAPI.ListEgressRules(t.Context())
	if err != nil || !slices.ContainsFunc(before.Rules, func(rule dlp.RuleStatus) bool {
		return rule.ID == "aws_access_key" && rule.InfoType == "CREDENTIAL_SECRET" &&
			rule.Source == "builtin" && rule.Enabled == true && rule.Pattern != ""
	}) {
		t.Fatalf("expected enabled built-in rule before sync: %v %v", before, err)
	}
	if before.BuiltinProfiles["strict"].Actions["PII_EMAIL"].Kind != dlp.ActionPseudonymize {
		t.Fatalf("expected strict Profile to expose its built-in email action")
	}
	// Both editors read the same revision, then the first one saves.
	first, err := ruleAPI.GetEgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := ruleAPI.GetEgress(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	saved, err := gw.govSvc.UpdateEgress(t.Context(), controlplane.Egress{
		Config: dlp.Config{
			DisabledRules: []string{"aws_access_key"},
			CustomRules:   []dlp.CustomRule{{ID: "corp.token", InfoType: "CREDENTIAL_TOKEN", Pattern: `CORP-[0-9]{4}`, Confidence: .95}},
		},
	}, "admin", *first.Version)
	if err != nil {
		t.Fatalf("UpdateEgressConfig: %v", err)
	}
	if _, err := ruleAPI.UpdateEgress(t.Context(), second, "other-admin"); !errors.Is(err, brokercp.ErrGovernanceConflict) {
		t.Fatalf("expected a stale draft conflict, got %v", err)
	}
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, err := ruleAPI.ListEgressRules(t.Context())
	if err != nil || after.AppliedVersion != *saved.Version || !slices.ContainsFunc(after.Rules, func(rule dlp.RuleStatus) bool {
		return rule.ID == "aws_access_key" && rule.InfoType == "CREDENTIAL_SECRET" &&
			rule.Source == "builtin" && rule.Enabled == false && rule.Pattern != ""
	}) || !slices.ContainsFunc(after.Rules, func(rule dlp.RuleStatus) bool {
		return rule.ID == "corp.token" && rule.InfoType == "CREDENTIAL_TOKEN" &&
			rule.Source == "custom" && rule.Enabled == true && rule.Pattern == `CORP-[0-9]{4}`
	}) {
		t.Fatalf("expected active status after sync: %v %v", after, err)
	}
	prev, err := gw.govSvc.PreviewEgress(t.Context(), brokercp.EgressPreviewRequest{Text: "sample CORP-1234"})
	if err != nil || !prev.Changed || strings.Contains(prev.Scrubbed, "CORP-1234") {
		t.Fatalf("PreviewEgress did not redact custom rule: %+v", prev)
	}

	// Phase 2: Environment & Assets
	if _, err := gw.govSvc.UpdateEnvironment(t.Context(), "production", "admin"); err != nil {
		t.Fatalf("UpdateEnvironment: %v", err)
	}
	if env, err := gw.govSvc.GetEnvironment(t.Context()); err != nil || env != "production" {
		t.Fatalf("GetEnvironment: %q %v", env, err)
	}
	if err := gw.govSvc.PutAsset(t.Context(), brokercp.AssetRecord{Name: "db-prod", Environment: "production", OwnerTeam: "sre", Criticality: "P1"}, "admin"); err != nil {
		t.Fatalf("PutAsset: %v", err)
	}
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slicesContains(gw.rt().calls.assetEnvs, "production") {
		t.Fatalf("asset environment not in live controls: %v", gw.rt().calls.assetEnvs)
	}

	// Phase 2: Limits
	if _, err := gw.govSvc.UpdateLimits(t.Context(), controlplane.Limits{PerPrincipal: 42, LoopGuard: true, RepeatFailureLimit: 3}, "admin"); err != nil {
		t.Fatalf("UpdateLimits: %v", err)
	}
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if gw.rt().config.Limits.PerPrincipal != 42 {
		t.Fatalf("limits overlay not applied: %+v", gw.rt().config.Limits)
	}

	// Phase 3: Notify hot-swap + test send
	var webhookHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webhookHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	gw.govSvc.NotifyClient = srv.Client()
	if _, err := gw.govSvc.UpdateNotifyDTOs(t.Context(), []notifyDTO{
		{Type: "webhook", URLEnv: "AIRLOCK_TEST_WEBHOOK_URL"},
	}, "admin"); err == nil {
		t.Fatal("expected an unresolved notification environment variable to fail")
	}
	t.Setenv("AIRLOCK_TEST_WEBHOOK_URL", srv.URL)
	if _, err := gw.govSvc.UpdateNotifyDTOs(t.Context(), []notifyDTO{
		{Type: "webhook", URLEnv: "AIRLOCK_TEST_WEBHOOK_URL"},
	}, "admin"); err != nil {
		t.Fatalf("UpdateNotifyDTOs: %v", err)
	}
	testRes := gw.govSvc.TestNotify(t.Context(), "hello governance")
	if testRes.Sent != 1 || len(testRes.Errors) != 0 || webhookHits.Load() != 1 {
		t.Fatalf("TestNotify: %+v hits=%d", testRes, webhookHits.Load())
	}

	// Phase 3b: Encrypted direct-value notify credentials (Lark + Telegram)
	var tgHits atomic.Int32
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bot999:tok/sendMessage" {
			tgHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(tgSrv.Close)

	savedDTOs, err := gw.govSvc.UpdateNotifyDTOs(t.Context(), []notifyDTO{
		{Type: "lark", URL: srv.URL, Secret: "lark-signing-sec", Events: []string{"approval_requested"}},
		{Type: "telegram", URL: tgSrv.URL, Secret: "999:tok", ChatID: "-10042", Events: []string{"approval_requested"}},
	}, "admin")
	if err != nil {
		t.Fatalf("UpdateNotifyDTOs sealed: %v", err)
	}
	if len(savedDTOs) != 2 || !savedDTOs[0].HasURL || !savedDTOs[0].HasSecret || savedDTOs[0].URL != "" || savedDTOs[0].Secret != "" {
		t.Fatalf("expected sanitized sealed DTOs, got %+v", savedDTOs)
	}
	loadedDTOs, err := gw.govSvc.GetNotifyDTOs(t.Context())
	if err != nil || len(loadedDTOs) != 2 || !loadedDTOs[1].HasSecret || loadedDTOs[1].Secret != "" {
		t.Fatalf("GetNotifyDTOs: %v %+v", err, loadedDTOs)
	}
	// Update events while leaving sealed credentials blank -> preserved.
	loadedDTOs[0].Events = []string{"approval_requested", "break_glass"}
	if _, err := gw.govSvc.UpdateNotifyDTOs(t.Context(), loadedDTOs, "admin"); err != nil {
		t.Fatalf("UpdateNotifyDTOs preserve sealed: %v", err)
	}
	testRes = gw.govSvc.TestNotify(t.Context(), "sealed notify")
	if testRes.Sent != 2 || len(testRes.Errors) != 0 || webhookHits.Load() != 2 || tgHits.Load() != 1 {
		t.Fatalf("TestNotify sealed: %+v webhook=%d tg=%d", testRes, webhookHits.Load(), tgHits.Load())
	}

	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Simulate restart / second replica reading from the same SQLite DB.
	gw2, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw2.Close() }()
	gw2.govSvc.NotifyClient = srv.Client()
	testRes2 := gw2.govSvc.TestNotify(t.Context(), "restarted notify")
	if testRes2.Sent != 2 || len(testRes2.Errors) != 0 || webhookHits.Load() != 3 || tgHits.Load() != 2 {
		t.Fatalf("TestNotify after restart: %+v webhook=%d tg=%d", testRes2, webhookHits.Load(), tgHits.Load())
	}

	// Phase 3: Custom OPA Policy compile/test gate + shadow & enforce
	if _, err := gw.govSvc.PutCustomPolicy(t.Context(), brokercp.CustomPolicyRecord{
		Name: "broken", Rego: "package airlock.custom.broken\nthis is invalid rego {{{", Mode: "enforce", Enabled: true,
	}, "admin"); !errors.Is(err, brokercp.ErrGovernanceInvalid) {
		t.Fatalf("expected compile gate rejection, got %v", err)
	}
	if _, err := gw.govSvc.PutCustomPolicy(t.Context(), brokercp.CustomPolicyRecord{
		Name:     "failing_test",
		Rego:     "package airlock.custom.ft\nimport rego.v1\ndefault decision := {\"decision\": \"allow\", \"reasons\": [], \"obligations\": {}}\n",
		TestRego: "package airlock.custom.ft\nimport rego.v1\ntest_fail if { 1 == 2 }\n",
		Mode:     "enforce",
		Enabled:  true,
	}, "admin"); !errors.Is(err, brokercp.ErrGovernanceInvalid) {
		t.Fatalf("expected rego test gate rejection, got %v", err)
	}
	v0 := gw.Policy.Version()
	savedPol, err := gw.govSvc.PutCustomPolicy(t.Context(), brokercp.CustomPolicyRecord{
		Name:     "require_ticket",
		Rego:     "package airlock.custom.ticket\nimport rego.v1\ndefault decision := {\"decision\": \"allow\", \"reasons\": [], \"obligations\": {}}\n",
		TestRego: "package airlock.custom.ticket\nimport rego.v1\ntest_allow if { decision.decision == \"allow\" }\n",
		Mode:     "shadow",
		Enabled:  true,
	}, "admin")
	if err != nil || savedPol.Version <= 0 {
		t.Fatalf("PutCustomPolicy shadow: %v %+v", err, savedPol)
	}
	// Promote to enforce and verify active policy version advances.
	shadowVersion := savedPol.Version
	savedPol.Mode = "enforce"
	savedPol, err = gw.govSvc.PutCustomPolicy(t.Context(), savedPol, "admin")
	if err != nil || savedPol.Version <= shadowVersion {
		t.Fatalf("PutCustomPolicy enforce: %v %+v", err, savedPol)
	}
	stale := savedPol
	stale.Version = shadowVersion
	stale.Mode = "shadow"
	if _, err := gw.govSvc.PutCustomPolicy(t.Context(), stale, "admin"); !errors.Is(err, brokercp.ErrGovernanceConflict) {
		t.Fatalf("expected a stale policy edit to conflict, got %v", err)
	}
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}

	if gw.Policy.Version() == v0 {
		t.Fatalf("expected policy version to change after PutCustomPolicy enforce")
	}
}

func TestGovernanceWithFileConfigReload(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	if _, err := gw.govSvc.UpdateEnvironment(t.Context(), "production", "admin"); err != nil {
		t.Fatalf("UpdateEnvironment with file config: %v", err)
	}
	if _, err := gw.govSvc.UpdateEgress(t.Context(), controlplane.Egress{
		Config: dlp.Config{CustomRules: []dlp.CustomRule{{ID: "corp.token", InfoType: "CREDENTIAL_TOKEN", Pattern: `CORP-[0-9]{4}`, Confidence: .95}}},
	}, "admin", 0); err != nil {
		t.Fatalf("UpdateEgressConfig after UpdateEnvironment: %v", err)
	}
	if err := gw.WaitSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if prev, err := gw.govSvc.PreviewEgress(t.Context(), brokercp.EgressPreviewRequest{Text: "sample CORP-1234"}); err != nil || !prev.Changed || strings.Contains(prev.Scrubbed, "CORP-1234") {
		t.Fatalf("PreviewEgress did not apply custom rule: %+v", prev)
	}
}

func slicesContains(s []string, want string) bool {
	return slices.Contains(s, want)
}

func TestGovernanceStaticBaselineConflict(t *testing.T) {
	dir := t.TempDir()
	cfg := controlplane.Config{
		Environment: "staging",
		Storage:     controlplane.Storage{Path: filepath.Join(dir, "airlock.db")},
		LLM: &controlplane.LLM{
			Routes: map[string]controlplane.LLMRoute{
				"static-route": {Targets: []controlplane.LLMTarget{{Provider: "p1"}}},
			},
		},
		A2A: &controlplane.A2A{
			Agents: map[string]controlplane.A2AAgent{
				"static-agent": {Endpoint: "https://a2a.example.com"},
			},
		},
	}
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	staticWithComp := cfg
	staticWithComp.Agent.Calls.Composites = []protocol.Composite{{
		Name:        "gateway.composite.static",
		InputSchema: map[string]any{"type": "object"},
		Steps:       []protocol.CompositeStep{{ID: "s1", Tool: "t1"}},
	}}
	gw.staticCfgPtr.Store(&staticWithComp)

	if err := gw.govSvc.PutLLMRoute(t.Context(), "static-route", []byte(`{"targets":[{"provider":"p1"}]}`), "admin"); !errors.Is(err, brokercp.ErrGovernanceConflict) {
		t.Fatalf("PutLLMRoute static conflict: got %v, want ErrGovernanceConflict", err)
	}
	if err := gw.govSvc.PutA2AAgent(t.Context(), "static-agent", []byte(`{"endpoint":"https://other.example.com"}`), "admin"); !errors.Is(err, brokercp.ErrGovernanceConflict) {
		t.Fatalf("PutA2AAgent static conflict: got %v, want ErrGovernanceConflict", err)
	}
	if err := gw.govSvc.PutComposite(t.Context(), "gateway.composite.static", []byte(`{"inputSchema":{"type":"object"},"steps":[{"id":"s1","tool":"t1"}]}`), "admin"); !errors.Is(err, brokercp.ErrGovernanceConflict) {
		t.Fatalf("PutComposite static conflict: got %v, want ErrGovernanceConflict", err)
	}
}

func TestEgressPreviewUsesUnsavedDraft(t *testing.T) {
	svc := manage.GovernanceService{}
	const input = "中文 CORP-0123456789ABCDEF"
	req := brokercp.EgressPreviewRequest{Text: input, Profile: "shadow", Draft: jsontext.Value(`{
		"customRules":[{"id":"corp.token","infoType":"CREDENTIAL_TOKEN","pattern":"CORP-[0-9A-F]{16}","confidence":0.95}],
		"profiles":{"shadow":{"minConfidence":0.75,"actions":{"corp.token":{"kind":"audit"}}}}
	}`)}
	got, err := svc.PreviewEgress(t.Context(), req)
	if err != nil || got.Changed || got.Report.Audited != 1 || len(got.Report.Findings) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	match := got.Report.Findings[0]
	if input[match.Start:match.End] != "CORP-0123456789ABCDEF" {
		t.Fatalf("unexpected preview span: %+v", match)
	}
	got, err = svc.PreviewEgress(t.Context(), brokercp.EgressPreviewRequest{Text: input})
	if err != nil || got.Changed || len(got.Report.Findings) > 0 {
		t.Fatalf("draft changed live preview: %+v %v", got, err)
	}
}

func TestEgressSyncFailureKeepsAppliedVersion(t *testing.T) {
	t.Setenv("AIRLOCK_GOV_KEY", strings.Repeat("cd", 32))
	cfg := controlplane.Config{
		SecretKey:   controlplane.SecretFromEnv("AIRLOCK_GOV_KEY"),
		Environment: "staging",
		Storage:     controlplane.Storage{Path: filepath.Join(t.TempDir(), "airlock.db")},
	}
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gw.Close() }()

	// Simulate a bad stored overlay arriving through another replica.
	saved, err := gw.govSvc.Store.PutSetting(t.Context(), brokercp.SettingEgress,
		jsontext.Value(`{"defaultProfile":"missing"}`), "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	attempt := gw.requestSync("governance", brokercp.PendingGovernance)
	if _, err = gw.waitSync(t.Context(), attempt); err == nil {
		t.Fatal("invalid overlay applied")
	}
	status, err := (governanceAPI{svc: gw.govSvc, gw: gw}).ListEgressRules(t.Context())
	if err != nil || status.AppliedVersion != 0 || status.SyncState != brokercp.SyncFailed || status.SyncError == "" || saved.Version <= status.AppliedVersion {
		t.Fatalf("unexpected failed sync status: %+v, %v", status, err)
	}
}
