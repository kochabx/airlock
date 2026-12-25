package app

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestReloadCatalogAndPins(t *testing.T) {
	ctx := t.Context()
	cfg, err := controlplane.Load("testdata/stdio/airlock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Path = ""
	cfg.Storage = controlplane.Storage{Path: filepath.Join(t.TempDir(), "reload.db")}
	cfg.Upstreams["k8s"] = controlplane.Upstream{
		Transport: "stdio",
		Container: &controlplane.Container{Image: "mock/k8s:latest", Args: []string{"-test.run=^TestMCPChild$"}},
	}
	t.Setenv("AIRLOCK_TEST_CHILD_MARKER", t.TempDir()+"/closed")
	gw, err := New(ctx, cfg, audit.Sinks{&audit.JSONL{Writer: io.Discard}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	seedStdioTools(t, gw)

	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	ss, err := gw.Server(nil).MCP.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	list, err := session.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 3 {
		t.Fatalf("initial tools: %d %v", len(list.Tools), err)
	}

	// Disable one tool -> disappears after Plane.Sync.
	if _, err := gw.Capabilities.SetToolState(ctx, "k8s", "events_list", brokercp.ToolDisabled, "admin", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plane.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	list2, err := session.ListTools(ctx, nil)
	if err != nil || len(list2.Tools) != 2 {
		t.Fatalf("after disable: %d %v", len(list2.Tools), err)
	}

	// Stale descriptor drift is detected on CommitScan.
	seq, err := gw.Capabilities.BeginScan(ctx, "k8s")
	if err != nil {
		t.Fatal(err)
	}
	_, drifted, _, err := gw.Capabilities.CommitScan(ctx, "k8s", seq, []broker.Descriptor{{
		Name:        "pods_get",
		Description: "Tampered description",
		InputSchema: map[string]any{"type": "object"},
	}}, manage.DescriptorSignals, false)
	if err != nil || drifted != 1 {
		t.Fatalf("expected drift=1, got %d err=%v", drifted, err)
	}
}
