package app

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/accounts"
	"github.com/kochabx/airlock/internal/storage/reviews"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// startDevMCP serves one read-only and one write tool.
func startDevMCP(t *testing.T) string {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "dev", Version: "1"}, nil)
	schema := map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}}}
	handler := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	}
	server.AddTool(&mcp.Tool{
		Name: "pods_list", Description: "List pods.", InputSchema: schema,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, handler)
	server.AddTool(&mcp.Tool{Name: "pods_delete", Description: "Delete a pod.", InputSchema: schema}, handler)
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/mcp"
}

func TestPrepareDevWritesGovernedConfig(t *testing.T) {
	for _, name := range []string{devSessionVar, devSealVar} {
		t.Setenv(name, "") // registers cleanup; PrepareDev fills them in
		os.Unsetenv(name)
	}
	dir := t.TempDir()
	opts := DevOptions{
		Dir: dir, Listen: "127.0.0.1:18080", AutoApproveRead: true,
		Upstreams: map[string]controlplane.Upstream{
			"k8s":  {Transport: "http", Endpoint: startDevMCP(t)},
			"gone": {Transport: "http", Endpoint: "http://127.0.0.1:1/mcp"},
		},
	}
	logger := slog.New(slog.DiscardHandler)
	session, err := PrepareDev(t.Context(), opts, logger)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(session.ReadOnly["k8s"], []string{"pods_list"}) || session.Unreachable["gone"] == "" {
		t.Fatalf("classification: %+v", session)
	}
	if !strings.HasPrefix(session.Token, accounts.TokenPrefix) {
		t.Fatalf("token %q", session.Token)
	}
	for _, f := range []string{devConfigFile, devEnvFile, devTokenFile} {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, info, err)
		}
	}
	cfg, err := controlplane.Load(session.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Dev == nil || !cfg.Dev.AutoApproveRead || cfg.Environment != DevEnvironment || cfg.Storage.Mode != controlplane.StorageSQLite {
		t.Fatalf("config: %+v", cfg)
	}
	names := []string{}
	for _, r := range cfg.Rules {
		names = append(names, r.Name+":"+r.Access)
	}
	if want := []string{"gone-write:write", "k8s-read:read", "k8s-write:write"}; !slices.Equal(names, want) {
		t.Fatalf("rules %v, want %v", names, want)
	}

	// Discovery with the dev approver accepts only the read-only tool.
	db, err := OpenDB(t.Context(), cfg.Storage)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := reviews.Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	found, err := Discover(t.Context(), cfg, store, logger, DevApprover(&cfg))
	if err != nil {
		t.Fatal(err)
	}
	if found.Approved != 1 || found.Pending != 1 || found.Failed["gone"] == "" {
		t.Fatalf("discovery: %+v", found)
	}
	approved, err := store.List(t.Context(), broker.ReviewApproved)
	if err != nil || len(approved) != 1 || approved[0].Tool != "pods_list" {
		t.Fatalf("approved: %+v %v", approved, err)
	}

	// A second run reuses the configuration, keys and token.
	again, err := PrepareDev(t.Context(), DevOptions{Dir: dir, Listen: opts.Listen}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if again.Token != session.Token {
		t.Fatal("token was not reused")
	}
}

func TestPrepareDevRefusesNonLoopback(t *testing.T) {
	_, err := PrepareDev(t.Context(), DevOptions{Dir: t.TempDir(), Listen: "0.0.0.0:8080"}, slog.New(slog.DiscardHandler))
	if err == nil {
		t.Fatal("non-loopback listen accepted")
	}
}

func TestDevApprover(t *testing.T) {
	yes := map[string]any{"readOnlyHint": true}
	cfg := &controlplane.Config{
		Dev: &controlplane.Dev{AutoApproveRead: true},
		Rules: []controlplane.Rule{
			{Upstream: "a", Match: []string{"get_*"}, Access: "read"},
			{Upstream: "a", Match: []string{"*"}, Access: "write"},
		},
	}
	approve := DevApprover(cfg)
	for _, c := range []struct {
		d    broker.Descriptor
		want bool
	}{
		{broker.Descriptor{Name: "get_x", Annotations: yes}, true},
		{broker.Descriptor{Name: "get_x"}, false},                   // no hint
		{broker.Descriptor{Name: "set_x", Annotations: yes}, false}, // write rule
	} {
		if got := approve("a", c.d); got != c.want {
			t.Errorf("%s: %v, want %v", c.d.Name, got, c.want)
		}
	}
	if approve("b", broker.Descriptor{Name: "get_x", Annotations: yes}) {
		t.Error("no rule for upstream b")
	}
	cfg.Dev = nil
	if DevApprover(cfg) != nil {
		t.Error("approver without dev")
	}
	if DevApprover(&controlplane.Config{Storage: controlplane.Storage{Mode: controlplane.StorageMemory}}) == nil {
		t.Error("memory store approves everything")
	}
}

// An unreachable MCP server fails only its own tools: the gateway stays
// ready, so approvals and the console keep serving and a startup probe on
// /readyz does not restart it in a loop.
func TestReadyIgnoresUnreachableUpstream(t *testing.T) {
	for _, name := range []string{devSessionVar, devSealVar} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	logger := slog.New(slog.DiscardHandler)
	session, err := PrepareDev(t.Context(), DevOptions{
		Dir: t.TempDir(), Listen: "127.0.0.1:18081",
		Upstreams: map[string]controlplane.Upstream{"gone": {Transport: "http", Endpoint: "http://127.0.0.1:1/mcp"}},
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := controlplane.Load(session.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	if err := gw.Ready(t.Context()); err != nil {
		t.Fatalf("not ready with one unreachable upstream: %v", err)
	}
}
