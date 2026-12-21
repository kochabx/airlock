package app

import (
	"context"

	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/controlplane"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// slowUpstream serves one tool over stateless HTTP, delaying every request.
func slowUpstream(t *testing.T, delay time.Duration) string {
	server := mcp.NewServer(&mcp.Implementation{Name: "slow", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: "events_list", Description: "List events.", InputSchema: map[string]any{"type": "object"}},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true})
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(delay)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(httpServer.Close)
	return httpServer.URL
}

// discoverTime runs one discovery over n slow upstreams and returns how long
// it took and how many descriptors it recorded.
func discoverTime(t *testing.T, n int) (time.Duration, int) {
	db, err := sqldb.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store, err := sqlstore.OpenReviews(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	cfg := controlplane.Config{Upstreams: map[string]controlplane.Upstream{}}
	for i := range n {
		name := string(rune('a' + i))
		cfg.Upstreams[name] = controlplane.Upstream{Transport: "http", Endpoint: slowUpstream(t, 150*time.Millisecond)}
		cfg.Rules = append(cfg.Rules, controlplane.Rule{Upstream: name, Match: []string{"events_*"}, Access: "read", Scope: "upstream"})
	}
	start := time.Now()
	out, err := Discover(t.Context(), cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil || len(out.Failed) > 0 {
		t.Fatalf("discover: %v %v", err, out.Failed)
	}
	return time.Since(start), out.Pending
}

// TestDiscoverFetchesUpstreamsInParallel: four slow upstreams take about as
// long as one, and every upstream's tool is still recorded.
func TestDiscoverFetchesUpstreamsInParallel(t *testing.T) {
	one, _ := discoverTime(t, 1)
	four, pending := discoverTime(t, 4)
	if pending != 4 {
		t.Fatalf("pending = %d, want 4", pending)
	}
	if four > 2*one {
		t.Fatalf("4 upstreams took %v, 1 took %v: fetched one after another", four, one)
	}
}
