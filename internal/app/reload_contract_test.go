package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/httpserver"

	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestReloadContract: a reload that changes a restart-only setting or
// fails to build leaves the live generation serving unchanged, and the
// asset inventory and coarse limits apply without a restart.
func TestReloadContract(t *testing.T) {
	dir, path := writeConfig(t, opsTools)
	gw, session, _ := start(t, path)
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	base := string(raw)
	live := gw.Plane.Current()
	calls := live.Value.calls

	// A restart-only setting is refused by name, and nothing changes.
	write("airlock.yaml", base+"policy:\n  directory: some-policy-directory\n")
	if _, err := gw.Plane.Sync(t.Context()); err == nil || !strings.Contains(err.Error(), "policy") {
		t.Fatalf("restart-only change accepted: %v", err)
	}
	if gw.Plane.Current() != live {
		t.Fatal("refused reload swapped the runtime")
	}

	// A broken asset file fails the build; the old controls keep serving.
	write("airlock.yaml", base)
	write("assets.yaml", "assets: [not, a, map\n")
	if _, err := gw.Plane.Sync(t.Context()); err == nil {
		t.Fatal("broken assets accepted")
	}
	if gw.Plane.Current() != live || gw.rt().calls != calls {
		t.Fatal("failed reload disturbed the live generation")
	}
	if got := toolNames(t, session); !slices.Contains(got, "ops.run") {
		t.Fatalf("tools lost after failed reload: %v", got)
	}

	// New assets and limits apply on reload.
	write("assets.yaml", "assets:\n  web-prod: {ownerTeam: sre, criticality: P1}\n  db-dr: {ownerTeam: dba, criticality: P1}\n")
	write("airlock.yaml", base+"limits:\n  maxCallsPerSession: 7\n")
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if gw.rt().calls == calls {
		t.Fatal("new call controls were not installed")
	}
	if gw.rt().effectiveCfg.Limits.MaxCallsPerSession != 7 {
		t.Fatal("new limits not live")
	}
}

// A hot generation has the same policy and serving controls as a cold
// gateway built from the same configuration. In-flight evaluation stays on A.
func TestReloadColdEquivalenceAndApproval(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gw, _, auditLog := start(t, path)
	enableProtocols := func(gw *Gateway) {
		t.Helper()
		if _, err := gw.startProtocols(protocolEnv{ctx: t.Context(), logger: gw.logger, sink: gw.Audit}, *gw.rt().effectiveCfg); err != nil {
			t.Fatal(err)
		}
	}
	enableProtocols(gw)
	call := &broker.Call{
		Binding: broker.BindingMeta{Name: "ops.run", Access: broker.AccessWrite, Scope: "upstream", Impact: "change schema"},
		Access:  broker.AccessWrite, Principal: broker.Principal{Subject: "requester", Agent: "ci"},
		Args: map[string]any{"example": "value"},
	}
	eval := func(ctx context.Context, gateway *Gateway, want broker.DecisionKind, reason string) broker.Decision {
		t.Helper()
		d, err := gateway.Policy.Evaluate(ctx, call)
		if err != nil || d.Kind != want || (reason != "" && d.Reason() != reason) {
			t.Fatalf("decision = %+v, error = %v", d, err)
		}
		return d
	}
	before := eval(t.Context(), gw, broker.DecisionRequireApproval, "")
	call.Decision = before
	engine := approval.Engine{Store: gw.Plans}
	planID, err := engine.CreatePlan(t.Context(), call, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plans.Approve(t.Context(), planID, plans.Reviewer{Subject: "reviewer", SystemRoles: []string{iam.RoleApprover}}); err != nil {
		t.Fatal(err)
	}
	call.Facts = map[string]any{"sql": map[string]any{"statementType": "DDL"}}
	eval(t.Context(), gw, broker.DecisionDeny, "sql_ddl")
	write := func(extra string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(string(raw)+extra), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("policy: {guardrails: {sql_ddl: false}}\napproval: {defaultRequireApproval: false}\nlimits: {global: 10}\negress: {pseudonymTtlSeconds: 37}\na2a: {}\nllm: {}\n")
	var after broker.Decision
	inFlight := gw.pinRuntime(func(ctx context.Context, _ *broker.Call) (*broker.Result, error) {
		attempt := gw.requestSync("admin")
		if _, err := gw.waitSync(ctx, attempt); err != nil {
			return nil, err
		}
		pinned := eval(ctx, gw, broker.DecisionDeny, "sql_ddl")
		if pinned.PolicyVersion != before.PolicyVersion {
			t.Fatal("in-flight policy version changed")
		}
		after = eval(t.Context(), gw, broker.DecisionAllow, "")
		return nil, nil
	})
	if _, err := inFlight(t.Context(), call); err != nil {
		t.Fatal(err)
	}
	if after.PolicyVersion == before.PolicyVersion {
		t.Fatal("option-only change reused the old policy")
	}
	if err := engine.ClaimAndVerify(t.Context(), planID, call, after.PolicyVersion); !errors.Is(err, plans.ErrTransition) {
		t.Fatalf("approved plan remained executable: %v", err)
	}
	if !strings.Contains(auditLog(), audit.ConfigSecurityChanged) || !strings.Contains(auditLog(), "\"direction\":\"relaxed\"") {
		t.Fatal("missing security change in audit chain")
	}
	if _, err := audit.Verify(strings.NewReader(auditLog())); err != nil {
		t.Fatal(err)
	}

	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cold, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, gw.logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cold.Close()
	enableProtocols(cold)
	hotRT, coldRT := gw.rt(), cold.rt()
	if !reflect.DeepEqual(hotRT.effectiveCfg.Limits, coldRT.effectiveCfg.Limits) ||
		!reflect.DeepEqual(hotRT.effectiveCfg.Egress, coldRT.effectiveCfg.Egress) ||
		hotRT.calls.egress.PseudonymTTL != 37*time.Second || hotRT.calls.egress.PseudonymTTL != coldRT.calls.egress.PseudonymTTL ||
		!slices.Equal(hotRT.names(), coldRT.names()) || hotRT.catalog.Version() != coldRT.catalog.Version() ||
		gw.Plane.Current().Version != cold.Plane.Current().Version || !reflect.DeepEqual(hotRT.effectiveCfg.Tools, coldRT.effectiveCfg.Tools) {
		t.Fatal("hot and cold generation state diverged")
	}
	if hotRT.protocols.a2a == nil || hotRT.protocols.llm == nil || cold.protocols.Load().a2a == nil || cold.protocols.Load().llm == nil {
		t.Fatal("cold and hot protocol activation diverged")
	}
	if d := eval(t.Context(), cold, broker.DecisionAllow, ""); d.PolicyVersion != after.PolicyVersion {
		t.Fatal("cold and hot policy versions diverged")
	}

	live := gw.Plane.Current()
	write("policy: {guardrails: {unknown_guardrail: false}}\n")
	if _, err := gw.Plane.Sync(t.Context()); err == nil || !strings.Contains(err.Error(), "unknown guardrail") || gw.Plane.Current() != live {
		t.Fatalf("unknown guardrail did not preserve the live generation: %v", err)
	}
	write("")
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if gw.rt().protocols.a2a != nil || gw.rt().protocols.llm != nil {
		t.Fatal("protocol handlers remained enabled")
	}
}

type outOfScopeOverlay struct{}

func (outOfScopeOverlay) Name() string                             { return "test" }
func (outOfScopeOverlay) Revision(context.Context) (string, error) { return "1", nil }
func (outOfScopeOverlay) Apply(_ context.Context, cfg controlplane.Config, _ bool) (controlplane.Config, string, error) {
	cfg.Policy.BundleURL = "https://unexpected.example"
	cfg.SecretKey = controlplane.SecretFromEnv("NEVER_SHOW_THIS_REF")
	return cfg, "1", nil
}

func TestReloadRejectsAndAuditsUnauthorizedOverlay(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, auditLog := start(t, path)
	// Stop revision polling before adding the fixture overlay.
	gw.cancel()
	gw.background.Wait()
	gw.overlays.Providers = append(gw.overlays.Providers, outOfScopeOverlay{})
	live := gw.Plane.Current()
	_, err := gw.Plane.Sync(controlplane.WithSyncSource(t.Context(), "db"))
	if err == nil || !strings.Contains(err.Error(), "policy.bundleUrl") || gw.Plane.Current() != live {
		t.Fatalf("unauthorized overlay result: %v", err)
	}
	log := auditLog()
	if !strings.Contains(log, audit.ConfigGenerationRejected) || !strings.Contains(log, controlplane.Redacted) || strings.Contains(log, "NEVER_SHOW_THIS_REF") {
		t.Fatal("missing or unredacted rejected overlay audit event")
	}
}

func TestReloadProtocolRoutesEnableAndDisable(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gw, _, _ := start(t, path)
	if _, err := gw.startProtocols(protocolEnv{ctx: t.Context(), logger: gw.logger, sink: gw.Audit}, *gw.rt().effectiveCfg); err != nil {
		t.Fatal(err)
	}
	server := httpserver.Server{Data: httpserver.DataPlaneConfig{
		Agent: httpserver.Tokens{"test": {Subject: "agent", Agent: "agent"}},
		A2A:   gw.protocolHandler(a2aHandler), PinA2A: gw.pinProtocol(a2aHandler),
		LLM: gw.protocolHandler(llmHandler), PinLLM: gw.pinProtocol(llmHandler),
	}}
	h := server.DataHandler()
	check := func(want int, auth bool) {
		t.Helper()
		for _, route := range []string{"/.well-known/agent-card.json", "/v1/models"} {
			req := httptest.NewRequest(http.MethodGet, route, nil)
			if auth {
				req.Header.Set("Authorization", "Bearer test")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != want {
				t.Errorf("%s returned %d, want %d", route, w.Code, want)
			}
		}
	}
	check(http.StatusNotFound, false)
	for _, suffix := range []string{"a2a: {}\nllm: {}\n", ""} {
		if err := os.WriteFile(path, []byte(string(raw)+suffix), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := gw.Plane.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		if suffix != "" {
			check(http.StatusOK, true)
			check(http.StatusUnauthorized, false)
		} else {
			check(http.StatusNotFound, false)
		}
	}
}

func TestFileEventAppliesWholeGeneration(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := controlplane.WithFileReads(t.Context())
	cfg, err := controlplane.LoadContext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	sink, closeAudit, err := OpenAudit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAudit()
	observed := &reloadSecurityObservation{}
	gw, err := New(ctx, cfg, sink, slog.New(slog.NewTextHandler(observed, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	alerts, _ := gw.alerts.Load().(alertSink)
	gw.alerts.Store(alertSink{audit.Sinks{alerts.Sink, reloadAlertCapture{observed}}})
	current := gw.Plane.Current()
	replacement := path + ".new"
	next := string(original) + "limits: {global: 12}\npolicy: {guardrails: {sql_ddl: false}}\n"
	if err := os.WriteFile(replacement, []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if snapshot := gw.Plane.Current(); snapshot != current {
			if snapshot.Value.effectiveCfg.Limits.Global != 12 || snapshot.Value.policy.Guardrails()["sql_ddl"] {
				t.Fatal("file event did not apply limits and policy in the same generation")
			}
			raw, err := os.ReadFile(cfg.Audit.File)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), `"source":"file"`) && observed.warn.Load() && observed.alert.Load() {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("did not observe an applied file event with a security warning and alert")
}

type reloadSecurityObservation struct {
	warn, alert atomic.Bool
}

func (o *reloadSecurityObservation) Write(p []byte) (int, error) {
	if line := string(p); strings.Contains(line, "level=WARN") && strings.Contains(line, "security configuration changed") {
		o.warn.Store(true)
	}
	return len(p), nil
}

type reloadAlertCapture struct{ *reloadSecurityObservation }

func (c reloadAlertCapture) Write(_ context.Context, event broker.AuditEvent) error {
	if event.Reason == audit.ConfigSecurityChanged {
		c.alert.Store(true)
	}
	return nil
}
