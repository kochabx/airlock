package app

import (
	"encoding/json/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestCatalogDiscoveryApproveAndSnapshot(t *testing.T) {
	_, path := writeConfig(t, "")
	t.Setenv("AIRLOCK_TEST_DESCRIPTION", "Fixture tool.")
	gw, session, _ := start(t, path)
	if got := toolNames(t, session); slices.ContainsFunc(got, func(n string) bool { return strings.HasPrefix(n, "ops.") }) {
		t.Fatalf("tools exposed before approval: %v", got)
	}
	if _, _, _, err := gw.SyncCapabilities(t.Context()); err != nil {
		t.Fatalf("SyncCapabilities: err=%v", err)
	}
	discovered, err := gw.Capabilities.ListTools(t.Context(), "ops", brokercp.ToolDiscovered)
	if err != nil || len(discovered) < 4 {
		t.Fatalf("expected >=4 discovered ops tools, got %d err=%v", len(discovered), err)
	}
	for _, tc := range []struct {
		downstream string
		spec       brokercp.ToolSpec
	}{
		{"events_list", brokercp.ToolSpec{Access: "read", Scope: "upstream"}},
		{"pods_get", brokercp.ToolSpec{Access: "read", Scope: "upstream"}},
		{"pods_list_in_namespace", brokercp.ToolSpec{Access: "read", Scope: "upstream"}},
		{"scale_deployment", brokercp.ToolSpec{Access: "write", Scope: "upstream", Impact: "Scale", Approval: true}},
	} {
		if _, err := gw.Capabilities.ApproveTool(t.Context(), "ops", tc.downstream, "", &tc.spec, "alice", 0); err != nil {
			t.Fatalf("ApproveTool %s: %v", tc.downstream, err)
		}
	}
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
		if !strings.HasPrefix(tool.Name, "gateway.") && tool.Description != "Fixture tool." {
			t.Errorf("%s did not inherit downstream description", tool.Name)
		}
	}
	slices.Sort(names)
	want := []string{"gateway.execute_plan", "gateway.plan_status", "ops.events_list", "ops.pods_get", "ops.pods_list_in_namespace", "ops.scale_deployment"}
	if !slices.Equal(names, want) {
		t.Fatalf("exposed %v, want %v", names, want)
	}
	extra, _ := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.events_list", Arguments: map[string]any{"undeclared": 1}})
	if extra == nil || !extra.IsError {
		t.Fatalf("undeclared argument accepted: %+v", extra)
	}

	snap, err := ExportSnapshot(t.Context(), gw.Capabilities)
	if err != nil || len(snap.Tools) != 4 {
		t.Fatalf("ExportSnapshot: %d %v", len(snap.Tools), err)
	}
	snapRaw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}

	cfg, _ := controlplane.Load(path)
	cfg.Storage.Path = filepath.Join(t.TempDir(), "other.db")
	otherStore, closeOther, err := OpenCapabilities(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeOther() }()
	if _, err := ImportSnapshot(t.Context(), otherStore, snapRaw, true, "snapshot:test"); err != nil {
		t.Fatalf("ImportSnapshot approve: %v", err)
	}
	active, err := otherStore.ListTools(t.Context(), "", brokercp.ToolActive)
	if err != nil || len(active) != 4 {
		t.Fatalf("imported active = %d, err=%v", len(active), err)
	}
	snap.Tools[0].Descriptor.Description = "edited"
	tamperedRaw, _ := json.Marshal(snap)
	if _, err := ImportSnapshot(t.Context(), otherStore, tamperedRaw, true, "x"); err == nil {
		t.Fatal("tampered snapshot imported")
	}
}

func waitPending(t *testing.T, gw *Gateway, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		pending, err := gw.Capabilities.ListTools(t.Context(), "", brokercp.ToolDiscovered)
		if err == nil && len(pending) == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("discovered = %d (%v), want %d", len(pending), err, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestChangedToolRecordedFromLiveSession(t *testing.T) {
	_, path := writeConfig(t, "")
	t.Setenv("AIRLOCK_TEST_DESCRIPTION", "Fixture tool.")
	gw, session, _ := start(t, path)
	if _, _, _, err := gw.SyncCapabilities(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, dn := range []string{"pods_get", "mutate"} {
		if _, err := gw.Capabilities.ApproveTool(t.Context(), "ops", dn, "", &brokercp.ToolSpec{Access: "read", Scope: "upstream"}, "alice", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.mutate", Arguments: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		drifted, err := gw.Capabilities.ListTools(t.Context(), "ops", brokercp.ToolDrifted)
		if err == nil && len(drifted) == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("drifted = %d (%v), want 1", len(drifted), err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
