package app

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// approveAll discovers the tools path's rules match and approves every
// pending descriptor, as a reviewer would with `airlock exports approve`.
func approveAll(t *testing.T, path string) {
	t.Helper()
	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	store, closeStore, err := OpenReviews(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeStore() }()
	found, err := Discover(t.Context(), cfg, store, slog.New(slog.DiscardHandler), nil)
	if err != nil || len(found.Failed) > 0 {
		t.Fatalf("discover: %v %v", found.Failed, err)
	}
	pending, err := store.List(t.Context(), brokercp.ReviewPending)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pending {
		if _, err := store.Approve(t.Context(), r.ID, "test-reviewer"); err != nil {
			t.Fatal(err)
		}
	}
}

func toolNames(t *testing.T, session *mcp.ClientSession) []string {
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

// TestReloadPinsAndBackends: newly approved tools and a new backend both
// take effect through reload, without a restart, and an approved descriptor
// that does not match the live downstream is refused.
func TestReloadPinsAndBackends(t *testing.T) {
	dir, path := writeConfig(t, "rules:\n  - {upstream: ops, match: [\"events_*\"], access: read, scope: upstream}\n")
	approveAll(t, path)
	gw, session, _ := start(t, path)
	before := gw.rt().downstreams["ops"]
	if got := toolNames(t, session); !slices.Equal(got, []string{"ops.events_list"}) {
		t.Fatalf("initial tools %v", got)
	}

	// Widen the rule and re-sync: new pins on the same live backend.
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("exports.yaml", "rules:\n  - {upstream: ops, match: [\"events_*\", \"pods_*\"], access: read, scope: upstream}\n")
	approveAll(t, path)
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatalf("reload with new pins: %v", err)
	}
	if gw.rt().downstreams["ops"] != before {
		t.Fatal("unchanged backend was reconnected")
	}
	if got := toolNames(t, session); !slices.Contains(got, "ops.pods_get") {
		t.Fatalf("new pinned tools not exposed: %v", got)
	}
	if r, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.pods_get", Arguments: map[string]any{}}); err != nil || r.IsError {
		t.Fatalf("newly pinned tool failed: %v %v", text(r), err)
	}

	// An approved descriptor that does not match the live downstream is refused.
	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	store, closeStore, err := OpenReviews(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	stale := broker.Descriptor{Name: "pods_get", Description: "A different description than the server reports.", InputSchema: map[string]any{"type": "object"}}
	seq, err := store.BeginScan(t.Context(), "ops")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.CommitScan(t.Context(), "ops", seq, []broker.Descriptor{stale}, manage.DescriptorSignals, nil); err != nil {
		t.Fatal(err)
	}
	pending, _ := store.List(t.Context(), brokercp.ReviewPending)
	if len(pending) != 1 {
		t.Fatalf("stale descriptor not pending: %v", pending)
	}
	if _, err := store.Approve(t.Context(), pending[0].ID, "test-reviewer"); err != nil {
		t.Fatal(err)
	}
	closeStore()
	version := gw.Plane.Current().Version
	if _, err := gw.Plane.Sync(t.Context()); err == nil || !strings.Contains(err.Error(), "pods_get") || gw.Plane.Current().Version != version {
		t.Fatalf("stale approved descriptor accepted: %v", err)
	}
	approveAll(t, path)

	// Add a second backend at runtime.
	raw, _ := os.ReadFile(filepath.Join(dir, "upstreams.yaml"))
	write("upstreams.yaml", string(raw)+strings.Replace(strings.SplitN(string(raw), "\n", 2)[1], "  ops:", "  ops2:", 1))
	write("exports.yaml", "rules:\n  - {upstream: ops, match: [\"events_*\", \"pods_*\"], access: read, scope: upstream}\n  - {upstream: ops2, match: [\"hidden\"], access: read, scope: upstream}\n")
	approveAll(t, path)
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatalf("reload with a new upstream: %v", err)
	}
	if r, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops2.hidden", Arguments: map[string]any{}}); err != nil || r.IsError {
		t.Fatalf("tool on the new backend failed: %v %v", text(r), err)
	}
	if gw.rt().downstreams["ops"] != before {
		t.Fatal("adding a backend reconnected an unchanged one")
	}

	// The hot path resolves execution controls without allocating.
	if allocs := testing.AllocsPerRun(1000, func() { _ = gw.callControl(context.Background(), "ops.pods_get") }); allocs != 0 {
		t.Fatalf("control() allocates %.0f times per call", allocs)
	}
}

// TestCoarseQuotaRunsFirst: once a principal is over its quota, requests are
// refused before the canonicalizer or policy runs.
func TestCoarseQuotaRunsFirst(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(raw, []byte("limits: {perPrincipal: 2}\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	_, session, auditLog := start(t, path)
	for range 3 {
		_, _ = session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: map[string]any{"command": "echo $(id)", "host": "web-stg"}})
	}
	log := auditLog()
	if strings.Count(log, `"reason":"canonicalize_rejected"`) != 2 || !strings.Contains(log, `"reason":"quota_principal:sre-bot"`) {
		t.Fatalf("over-quota request reached the canonicalizer:\n%s", log)
	}
}

func TestCallKeepsRuntimeAcrossReload(t *testing.T) {
	const tool = "ops.pods_get"
	executionControl := connector.NewControl(0, 0, 0, 0)
	initial := &runtime{controls: map[string]*control{tool: {Control: executionControl}}}
	next := &runtime{}
	plane := controlplane.New(&controlplane.Snapshot[*runtime]{Value: initial})
	plane.Build = func(context.Context) (*controlplane.Snapshot[*runtime], error) {
		return &controlplane.Snapshot[*runtime]{Value: next}, nil
	}
	gateway := &Gateway{Plane: plane}
	call := gateway.pinRuntime(func(ctx context.Context, _ *broker.Call) (*broker.Result, error) {
		if _, err := plane.Sync(ctx); err != nil {
			return nil, err
		}
		if gateway.callRuntime(ctx) != initial || gateway.callControl(ctx, tool) != executionControl {
			t.Fatal("in-flight call switched to the new runtime")
		}
		return nil, nil
	})
	if _, err := call(t.Context(), &broker.Call{}); err != nil {
		t.Fatal(err)
	}
	if gateway.callRuntime(t.Context()) != next {
		t.Fatal("new call did not see the new runtime")
	}
}
