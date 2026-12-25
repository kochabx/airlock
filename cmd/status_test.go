package cmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/dataplane/connector"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type statusAdmin struct{}

func (statusAdmin) Snapshot(context.Context) map[string]any { return nil }
func (statusAdmin) Status(context.Context) any {
	return app.Status{ConfigVersion: "v7", PolicyVersion: "p3", ToolStates: map[string]int{"active": 12, "discovered": 2, "drifted": 0},
		Upstreams: []app.UpstreamStatus{{Name: "k8s", Transport: "http", Healthy: true, Circuit: "closed", Pins: 12}, {Name: "ssh", Transport: "http", Error: "timeout", Circuit: "open", DriftPaused: true},
			{Name: "local", Transport: "stdio", Error: "unreachable", Circuit: "open", Stderr: &connector.StderrSnapshot{Lines: []connector.StderrLine{{Time: time.Now(), Line: "npm ERR! token=[redacted:token]"}}, Dropped: 7}}}}
}
func (statusAdmin) Sync(context.Context, bool) (string, controlplane.SyncStatus, error) {
	return "", controlplane.SyncStatus{}, nil
}
func (statusAdmin) ResumeUpstream(context.Context, string) error { return nil }

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := NewRoot(slog.New(slog.DiscardHandler))
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(io.Discard)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

func TestStatusCLI(t *testing.T) {
	server := httptest.NewServer(httpserver.Server{
		Data: httpserver.DataPlaneConfig{Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil)},
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				AdminAuth: httpserver.Tokens{"adm": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
				Admin:     statusAdmin{},
			})
		}},
	}.Handler())
	defer server.Close()
	t.Setenv("AIRLOCK_ADMIN_TOKEN", "adm")
	out, err := run(t, "status", "--url", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"v7", "p3", "12 active, 2 discovered, 0 drifted", "k8s", "ok", "DOWN (timeout)", "open", "PAUSED", "stderr local", "7 dropped", "npm ERR! token=[redacted:token]"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	t.Setenv("AIRLOCK_ADMIN_TOKEN", "wrong")
	if _, err := run(t, "status", "--url", server.URL); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("bad token: %v", err)
	}
}

func TestAuditQueryCLI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	sink := &audit.Chained{Writer: file}
	now := time.Now().UTC()
	for i, e := range []audit.Event{
		{Time: now.Add(-3 * time.Hour), TraceID: "01-old", Principal: "sre-bot", Tool: "k8s.scale", Result: "planned"},
		{Time: now.Add(-time.Minute), TraceID: "02-new", Principal: "sre-bot", Tool: "k8s.scale", Result: "submitted"},
		{Time: now, TraceID: "03-deny", Principal: "orders-bot", Tool: "db.query", Result: "denied"},
	} {
		if err := sink.Write(t.Context(), e); err != nil {
			t.Fatal(i, err)
		}
	}
	file.Close()
	out, err := run(t, "audit", "query", path, "--trace", "02-new")
	if err != nil || !strings.Contains(out, "02-new") || strings.Contains(out, "01-old") {
		t.Fatalf("by trace: %v\n%s", err, out)
	}
	out, _ = run(t, "audit", "query", path, "--subject", "sre-bot", "--since", "2h", "--json")
	if lines := strings.Split(strings.TrimSpace(out), "\n"); len(lines) != 1 || !strings.Contains(lines[0], `"trace_id":"02-new"`) {
		t.Fatalf("subject + since: %s", out)
	}
	out, _ = run(t, "audit", "query", path, "--outcome", "denied")
	if !strings.Contains(out, "03-deny") || strings.Contains(out, "02-new") {
		t.Fatalf("by outcome: %s", out)
	}
	if _, err := run(t, "audit", "query", path, "--since", "yesterday"); err == nil {
		t.Fatal("bad --since accepted")
	}
}
