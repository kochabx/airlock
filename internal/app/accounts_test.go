package app

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"airlock/internal/accounts"
	"airlock/internal/approval"
	"airlock/internal/audit"
	"airlock/internal/broker"
	"airlock/internal/controlplane"
)

// TestAPITokenActsAsItsOwner: an API token authenticates on every plane as
// the user who issued it (with that user's roles), and a JIT window granted
// to the user covers the token's calls.
func TestAPITokenActsAsItsOwner(t *testing.T) {
	cfg, err := controlplane.Load("../../examples/local-stdio/airlock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("AIRLOCK_TEST_CHILD_MARKER", filepath.Join(dir, "closed"))
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	cfg.Approval.Store, cfg.Approval.Path = controlplane.StoreSQLite, filepath.Join(dir, "plans.db")
	t.Setenv("AIRLOCK_TEST_ENCRYPTION_KEY", strings.Repeat("ab", 32))
	cfg.Approval.EncryptionKey = controlplane.SecretFromEnv("AIRLOCK_TEST_ENCRYPTION_KEY")
	public, _, err := audit.GenerateForensicsKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit.ForensicsPublicKeyFile, cfg.Audit.ForensicsFile = filepath.Join(dir, "forensics.pub"), filepath.Join(dir, "forensics.jsonl")
	if err := os.WriteFile(cfg.Audit.ForensicsPublicKeyFile, []byte(public), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Upstreams["k8s"] = controlplane.Upstream{Command: executable, Args: []string{"-test.run=^TestMCPChild$"}, PassEnv: []string{"AIRLOCK_TEST_CHILD_MARKER", "GORACE"}}
	cfg.Tools = append(cfg.Tools, controlplane.Tool{
		Name: "k8s.scale", Description: "Scale a deployment.", Upstream: "k8s", Tool: "scale_deployment", Access: "write", Impact: "Changes replica count.", Approval: true,
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"namespace": map[string]any{"type": "string"}}, "additionalProperties": false},
	})
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	if gw.Accounts == nil || gw.TOTP == nil {
		t.Fatal("sqlite store did not open the account store with required TOTP")
	}
	if _, _, err := gw.Accounts.Create(t.Context(), "alice", accounts.Profile{Environments: []string{cfg.Environment}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gw.Accounts.Create(t.Context(), "bob", accounts.Profile{Roles: []string{"approver", "break-glass"}}); err != nil {
		t.Fatal(err)
	}
	_, secret, err := gw.Accounts.IssueToken(t.Context(), "alice", "sre-agent", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	planes := Authenticators(cfg, gw.Accounts)
	p, err := planes.Agent.Authenticate(t.Context(), secret, nil)
	if err != nil || p.Subject != "alice" || p.Agent != "sre-agent" || p.Environment != cfg.Environment {
		t.Fatalf("agent plane: %+v %v", p, err)
	}
	if _, err := planes.Requester.Authenticate(t.Context(), secret, nil); err != nil {
		t.Fatalf("self-service plane: %v", err)
	}
	for name, plane := range map[string]broker.AuthN{"reviewer": planes.Reviewer, "admin": planes.Admin} {
		if _, err := plane.Authenticate(t.Context(), secret, nil); err == nil {
			t.Errorf("%s plane accepted a token without the role", name)
		}
	}

	run := func() map[string]any {
		t.Helper()
		result, err := gw.Pipeline.Execute(t.Context(), &broker.Call{Kind: "tool", Name: "k8s.scale", RawArgs: []byte(`{"namespace":"orders"}`), Timestamp: time.Now(), Principal: p})
		if err != nil || result.Outcome != "planned" {
			t.Fatalf("plan: %+v %v", result, err)
		}
		return result.Data.(map[string]any)
	}
	if run()["requires_approval"] != true {
		t.Fatal("write did not need approval before the window")
	}
	desk := gw.GrantDesk()
	id, err := desk.RequestGrant(t.Context(), broker.GrantRequest{Environment: cfg.Environment, Upstreams: []string{"k8s"}, TTLSeconds: 600, Reason: "INC-9"}, p)
	if err != nil {
		t.Fatal(err)
	}
	// Approving needs bob's enrolled TOTP: without one it is refused.
	reviewer, _ := gw.Accounts.Get(t.Context(), "bob")
	if err := desk.ApproveGrant(t.Context(), id, reviewer.Principal(""), ""); err == nil {
		t.Fatal("approval without an enrolled TOTP key")
	}
	key := make([]byte, 20)
	if err := gw.Accounts.EnrollTOTP(t.Context(), "bob", key); err != nil {
		t.Fatal(err)
	}
	if err := desk.ApproveGrant(t.Context(), id, reviewer.Principal(""), totpNow(key)); err != nil {
		t.Fatal(err)
	}
	if run()["requires_approval"] != false {
		t.Fatal("the owner's window did not cover the token's call")
	}
	if _, err := gw.Accounts.RevokeToken(t.Context(), "", ""); err == nil {
		t.Fatal("revoked an unknown token")
	}
}

func totpNow(key []byte) string { return approval.TOTPCode(key, time.Now().Unix()/30) }
