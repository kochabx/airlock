package app

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/dataplane/connector"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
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

func discoverTime(t *testing.T, n int) (time.Duration, int) {
	db, err := sqldb.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store, err := sqlstore.OpenCapabilities(t.Context(), db, nil)
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]*connector.MCP{}
	for i := range n {
		name := string(rune('a' + i))
		src := connector.NewMCP(connector.Upstream{Transport: broker.TransportHTTP, Endpoint: slowUpstream(t, 150*time.Millisecond)})
		if err := src.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = src.Stop() })
		sources[name] = src
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	start := time.Now()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		total int
	)
	for name, src := range sources {
		wg.Go(func() {
			added, _, _, err := manage.DiscoverUpstream(t.Context(), store, name, src, false, logger)
			if err != nil {
				t.Errorf("discover %s: %v", name, err)
				return
			}
			mu.Lock()
			total += added
			mu.Unlock()
		})
	}
	wg.Wait()
	return time.Since(start), total
}

func TestDiscoverFetchesUpstreamsInParallel(t *testing.T) {
	one, _ := discoverTime(t, 1)
	four, added := discoverTime(t, 4)
	if added != 4 {
		t.Fatalf("added = %d, want 4", added)
	}
	if four > 2*one {
		t.Fatalf("4 upstreams took %v, 1 took %v: fetched one after another", four, one)
	}
}
