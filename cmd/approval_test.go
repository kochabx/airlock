package cmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/kochabx/airlock/internal/storage/planstore"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestApprovalCLI(t *testing.T) {
	ps := planstore.NewMemory()
	plan, _ := ps.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "k8s.scale", Impact: "Scale orders", NeedsApproval: true, Expires: time.Now().Add(time.Hour)})
	server := httptest.NewServer(httpserver.Server{
		Data: httpserver.DataPlaneConfig{Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)},
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				Reviewer: httpserver.Tokens{"rev": {Subject: "oncall", SystemRoles: []string{iam.RoleApprover}}},
				Plans:    approval.Desk{Store: ps, TOTP: approval.InsecureAcceptAnyTOTP()},
			})
		}},
		Shared: httpserver.SharedInfraConfig{Audit: &audit.JSONL{Writer: io.Discard}},
	}.Handler())
	defer server.Close()
	t.Setenv("AIRLOCK_REVIEWER_TOKEN", "rev")
	run := func(args ...string) (string, error) {
		root := NewRoot(slog.New(slog.DiscardHandler))
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs(append([]string{"approval", "--url", server.URL}, args...))
		err := root.ExecuteContext(t.Context())
		return out.String(), err
	}
	out, err := run("list")
	if err != nil || !strings.Contains(out, plan.ID) || !strings.Contains(out, "k8s.scale") || !strings.Contains(out, "0/1") {
		t.Fatalf("list: %v\n%s", err, out)
	}
	if out, err := run("view", plan.ID); err != nil || !strings.Contains(out, "Scale orders") {
		t.Fatalf("view: %v %s", err, out)
	}
	if _, err := run("approve", plan.ID, "--reason", "looks good"); err != nil {
		t.Fatal(err)
	}
	if got, _ := ps.Get(t.Context(), plan.ID); got.State != plans.Approved {
		t.Fatalf("approve did not apply: %s", got.State)
	}
	if _, err := run("approve", plan.ID); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("second approval error not surfaced: %v", err)
	}
	if out, _ := run("list"); strings.Contains(out, plan.ID) {
		t.Fatal("approved plan still listed as waiting")
	}
	if out, err := run("list", "--state", "approved", "--json"); err != nil || !strings.Contains(out, `"plans"`) {
		t.Fatalf("json list: %v %s", err, out)
	}
	if _, err := run("break-glass", plan.ID); err == nil {
		t.Fatal("break-glass without a reason accepted")
	}
	t.Setenv("AIRLOCK_REVIEWER_TOKEN", "")
	if _, err := run("list"); err == nil || !strings.Contains(err.Error(), "AIRLOCK_REVIEWER_TOKEN") {
		t.Fatalf("missing token not reported: %v", err)
	}
}

// TestApprovalCLITOTP: with requireTotp the approve call needs the
// reviewer's current code, a failed code is audited, and a code works once.
func TestApprovalCLITOTP(t *testing.T) {
	ps := planstore.NewMemory()
	plan, _ := ps.Create(t.Context(), plans.Plan{Owner: "agent", Tool: "k8s.scale", Impact: "Scale orders", NeedsApproval: true, Quorum: 2, Expires: time.Now().Add(time.Hour)})
	key := []byte("12345678901234567890")
	totp := &approval.TOTP{Lookup: func(_ context.Context, subject string) ([]byte, error) {
		return map[string][]byte{"oncall": key}[subject], nil
	}, Replay: &approval.MemoryReplay{}}
	var trail bytes.Buffer
	server := httptest.NewServer(httpserver.Server{
		Data: httpserver.DataPlaneConfig{Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)},
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				Reviewer: httpserver.Tokens{"rev": {Subject: "oncall", SystemRoles: []string{iam.RoleApprover}}},
				Plans:    approval.Desk{Store: ps, TOTP: totp},
			})
		}},
		Shared: httpserver.SharedInfraConfig{Audit: &audit.JSONL{Writer: &trail}},
	}.Handler())
	defer server.Close()
	t.Setenv("AIRLOCK_REVIEWER_TOKEN", "rev")
	run := func(args ...string) error {
		root := NewRoot(slog.New(slog.DiscardHandler))
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		root.SetArgs(append([]string{"approval", "--url", server.URL}, args...))
		return root.ExecuteContext(t.Context())
	}
	if err := run("approve", plan.ID); err == nil || !strings.Contains(err.Error(), "totp_invalid") {
		t.Fatalf("approve without a code: %v", err)
	}
	if !strings.Contains(trail.String(), `"totp_rejected"`) {
		t.Fatalf("failed TOTP not audited:\n%s", trail.String())
	}
	code := approval.TOTPCode(key, time.Now().Unix()/30)
	if err := run("approve", plan.ID, "--totp", code); err != nil {
		t.Fatal(err)
	}
	if got, _ := ps.Get(t.Context(), plan.ID); len(got.Approvals) != 1 {
		t.Fatalf("vote not counted: %+v", got.Approvals)
	}
	if err := run("approve", plan.ID, "--totp", code); err == nil || !strings.Contains(err.Error(), "totp_invalid") {
		t.Fatalf("replayed code: %v", err)
	}
}

// TestGrantCLI drives JIT windows: alice requests one for herself over
// /access (an OIDC token in production), bob approves it over /grants.
func TestGrantCLI(t *testing.T) {
	store := planstore.NewMemory()
	var trail bytes.Buffer
	alice := broker.Principal{Subject: "alice", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}}
	options := func(broker.Principal) broker.GrantOptions {
		return broker.GrantOptions{Environments: []string{"production"}, Upstreams: []string{"k8s"}, Scopes: map[string]broker.ScopeGrantOptions{"namespace": {Open: true}}}
	}
	server := httptest.NewServer(httpserver.Server{
		Data: httpserver.DataPlaneConfig{Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)},
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				Reviewer:  httpserver.Tokens{"alice-token": alice, "bob-token": {Subject: "bob", SystemRoles: []string{"break-glass", iam.RoleApprover}}},
				Requester: httpserver.Tokens{"alice-token": alice},
				Plans:     approval.Desk{Store: store, TOTP: approval.InsecureAcceptAnyTOTP()},
				Grants:    approval.GrantDesk{Store: store, Options: options, TOTP: approval.InsecureAcceptAnyTOTP()},
			})
		}},
		Shared: httpserver.SharedInfraConfig{Audit: &audit.JSONL{Writer: &trail}},
	}.Handler())
	defer server.Close()
	run := func(token string, args ...string) (string, error) {
		t.Setenv("AIRLOCK_REVIEWER_TOKEN", token)
		root := NewRoot(slog.New(slog.DiscardHandler))
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(io.Discard)
		root.SetArgs(append([]string{"approval", "--url", server.URL, "grant"}, args...))
		err := root.ExecuteContext(t.Context())
		return strings.TrimSpace(out.String()), err
	}
	id, err := run("alice-token", "request", "--env", "production", "--scope", "namespace=orders", "--ttl", "30m", "--reason", "INC-9")
	if err != nil || id == "" {
		t.Fatalf("request: %q %v", id, err)
	}
	if _, err := run("alice-token", "approve", id); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("requester approved: %v", err)
	}
	if _, err := run("bob-token", "approve", id); err != nil {
		t.Fatal(err)
	}
	if out, err := run("alice-token", "list"); err != nil || !strings.Contains(out, "active") || !strings.Contains(out, "orders") ||
		!strings.Contains(out, "alice") {
		t.Fatalf("list: %v\n%s", err, out)
	}
	if _, err := run("alice-token", "revoke", id); err != nil {
		t.Fatal(err)
	}
	if out, _ := run("alice-token", "list"); !strings.Contains(out, "revoked") {
		t.Fatalf("revoke not listed: %s", out)
	}
	for _, want := range []string{`"jit_request"`, `"jit_approve"`, `"jit_revoke"`} {
		if !strings.Contains(trail.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}
