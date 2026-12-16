package mcp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func manyToolsCatalog(t testing.TB, n int) *exports.Catalog {
	return catalogWithHidden(t, n, 0)
}

// catalogWithHidden adds hidden tools only the sre role may see,
// interleaved with the public ones so visibility is sparse.
func catalogWithHidden(t testing.TB, n, hidden int) *exports.Catalog {
	t.Helper()
	schema := map[string]any{"type": "object", "additionalProperties": false}
	tools := make([]exports.Tool, 0, n+hidden+1)
	for i := range n {
		tools = append(tools, exports.Tool{Name: fmt.Sprintf("k8s.t%04d", i), Description: "Tool.", Upstream: "k8s", Tool: fmt.Sprintf("t%04d", i), Access: "read", InputSchema: schema})
	}
	for i := range hidden {
		tools = append(tools, exports.Tool{Name: fmt.Sprintf("k8s.t%04d_sre", i), Description: "SRE tool.", Upstream: "k8s", Tool: fmt.Sprintf("t%04d_sre", i), Access: "read", InputSchema: schema})
	}
	tools = append(tools, exports.Tool{Name: "k8s.admin", Description: "Admin only.", Upstream: "k8s", Tool: "admin", Access: "read", InputSchema: schema})
	c, err := exports.Compile(exports.Spec{Upstreams: map[string]bool{"k8s": true}, Tools: tools})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AssignRoles(func(b exports.Binding) []string {
		if b.Meta.Name == "k8s.admin" || strings.HasSuffix(b.Meta.Name, "_sre") {
			return []string{"sre"}
		}
		return []string{"reader", "sre"}
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

// countingCatalog counts visibility checks against the catalog.
type countingCatalog struct {
	*exports.Catalog
	resolves *atomic.Int64
}

func (c countingCatalog) Resolve(ctx context.Context, p broker.Principal, kind, name string) (broker.BindingMeta, error) {
	c.resolves.Add(1)
	return c.Catalog.Resolve(ctx, p, kind, name)
}

type optimizedListFixture struct {
	server   *Server
	catalog  atomic.Pointer[exports.Catalog]
	client   *mcp.ClientSession
	tokens   httpserver.Tokens
	resolves atomic.Int64
}

func newOptimizedListFixture(t testing.TB, n int, composites ...protocol.Composite) *optimizedListFixture {
	t.Helper()
	return newOptimizedListFixtureWith(t, manyToolsCatalog(t, n), []string{"k8s.*"}, composites...)
}

func newOptimizedListFixtureWith(t testing.TB, catalog *exports.Catalog, alwaysList []string, composites ...protocol.Composite) *optimizedListFixture {
	t.Helper()
	f := &optimizedListFixture{tokens: httpserver.Tokens{"token": {Subject: "reader", Roles: []string{"reader"}}}}
	f.catalog.Store(catalog)
	view := func() broker.CapabilityCatalog { return countingCatalog{f.catalog.Load(), &f.resolves} }
	f.server = NewServer(echoPipeline(f.catalog.Load()), view, broker.Principal{}, false, nil)
	f.server.ConfigureOptimization(OptimizationSettings{CompactDescriptions: true, Artifacts: true, Composites: composites})
	f.server.Search = &ToolSearch{AlwaysList: alwaysList}
	f.server.Sync(nil)
	handler := httpserver.Server{Data: httpserver.DataPlaneConfig{Agent: f.tokens, Server: f.server.MCP}}.Handler()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(httpserver.SessionHeader, "stable-session")
		handler.ServeHTTP(w, r)
	})
	f.client = connect(t, wrapped, "token")
	return f
}

func toolNames(tools []*mcp.Tool) []string {
	names := make([]string, len(tools))
	for i, tool := range tools {
		names[i] = tool.Name
	}
	return names
}

// listAll pages through tools/list and returns every name and the number of
// pages.
func (f *optimizedListFixture) listAll(t testing.TB) ([]string, int) {
	t.Helper()
	var names []string
	cursor, pages := "", 0
	for {
		page, err := f.client.ListTools(context.Background(), &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if len(page.Tools) > optimizedListPageSize {
			t.Fatalf("page of %d tools exceeds %d", len(page.Tools), optimizedListPageSize)
		}
		names = append(names, toolNames(page.Tools)...)
		if page.NextCursor == "" {
			return names, pages
		}
		cursor = page.NextCursor
	}
}

func assertInvalidParams(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error")
	}
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || wire.Code != jsonrpc.CodeInvalidParams {
		t.Fatalf("want JSON-RPC %d, got %v", jsonrpc.CodeInvalidParams, err)
	}
}

func TestOptimizedListPaginatesSortedWithoutDuplicates(t *testing.T) {
	f := newOptimizedListFixture(t, 150)
	first, err := f.client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Tools) != optimizedListPageSize || first.NextCursor == "" {
		t.Fatalf("first page: %d tools, cursor %q", len(first.Tools), first.NextCursor)
	}
	second, err := f.client.ListTools(t.Context(), &mcp.ListToolsParams{Cursor: first.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if second.NextCursor != "" {
		t.Fatalf("second page should be last, cursor %q", second.NextCursor)
	}
	names := append(toolNames(first.Tools), toolNames(second.Tools)...)
	if !slices.IsSorted(names) {
		t.Fatal("tools not sorted across pages")
	}
	if len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Fatal("duplicate tools across pages")
	}
	for i := range 150 {
		if !slices.Contains(names, fmt.Sprintf("k8s.t%04d", i)) {
			t.Fatalf("k8s.t%04d missing", i)
		}
	}
	if slices.Contains(names, "k8s.admin") {
		t.Fatal("tool the caller cannot resolve was listed")
	}
	for _, meta := range []string{SearchToolsTool, CallToolTool, ReadArtifactTool} {
		if !slices.Contains(names, meta) {
			t.Fatalf("meta tool %s missing", meta)
		}
	}
}

func TestOptimizedListCatalogChangeInvalidatesCursor(t *testing.T) {
	f := newOptimizedListFixture(t, 150)
	first, err := f.client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.catalog.Store(manyToolsCatalog(t, 151))
	f.server.Sync(nil)
	_, err = f.client.ListTools(t.Context(), &mcp.ListToolsParams{Cursor: first.NextCursor})
	assertInvalidParams(t, err)
}

func TestOptimizedListRejectsMalformedCursors(t *testing.T) {
	f := newOptimizedListFixture(t, 150)
	first, err := f.client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(first.NextCursor)
	if err != nil {
		t.Fatal(err)
	}
	version := string(decoded[:64])
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, cursor := range map[string]string{
		"not base64":    "!!!",
		"no separator":  encode(version),
		"negative":      encode(version + ":-1"),
		"past end":      encode(version + ":100000"),
		"not a number":  encode(version + ":x"),
		"wrong version": encode("deadbeef:100"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.client.ListTools(t.Context(), &mcp.ListToolsParams{Cursor: cursor})
			assertInvalidParams(t, err)
		})
	}
}

func TestOptimizedListHidesUnavailableComposite(t *testing.T) {
	visible := protocol.Composite{Name: "gateway.composite.reads", Description: "Reads.", InputSchema: map[string]any{"type": "object"},
		Steps: []protocol.CompositeStep{{ID: "a", Tool: "k8s.t0000"}}}
	hidden := protocol.Composite{Name: "gateway.composite.admin", Description: "Admin.", InputSchema: map[string]any{"type": "object"},
		Steps: []protocol.CompositeStep{{ID: "a", Tool: "k8s.admin"}}}
	f := newOptimizedListFixture(t, 3, visible, hidden)
	list, err := f.client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := toolNames(list.Tools)
	if !slices.Contains(names, visible.Name) {
		t.Fatal("visible composite missing")
	}
	if slices.Contains(names, hidden.Name) {
		t.Fatal("composite with an unresolvable step was listed")
	}
}

// TestOptimizedListBeyondSDKPage covers more tools than one SDK page with
// sparse visibility: every visible tool appears once, sorted, and the whole
// listing checks each tool about once rather than once per page.
func TestOptimizedListBeyondSDKPage(t *testing.T) {
	visible := mcp.DefaultPageSize + 1
	f := newOptimizedListFixtureWith(t, catalogWithHidden(t, visible, visible), []string{"k8s.*"})
	f.resolves.Store(0)
	names, pages := f.listAll(t)
	if !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Fatal("listing not sorted or has duplicates")
	}
	var public int
	for _, name := range names {
		if strings.HasSuffix(name, "_sre") {
			t.Fatalf("hidden tool %s listed", name)
		}
		if strings.HasPrefix(name, "k8s.t") {
			public++
		}
	}
	if public != visible {
		t.Fatalf("listed %d of %d visible tools", public, visible)
	}
	// Each tool is resolved once, plus one re-check per page boundary.
	total := 2*visible + 1
	if got := f.resolves.Load(); got > int64(total+pages) {
		t.Fatalf("%d visibility checks for %d tools over %d pages", got, total, pages)
	}
}

func TestOptimizedListPermissionChangeInvalidatesCursor(t *testing.T) {
	f := newOptimizedListFixtureWith(t, catalogWithHidden(t, 150, 150), []string{"k8s.*"})
	first, err := f.client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.tokens["token"] = broker.Principal{Subject: "reader", Roles: []string{"sre"}}
	_, err = f.client.ListTools(t.Context(), &mcp.ListToolsParams{Cursor: first.NextCursor})
	assertInvalidParams(t, err)
	names, _ := f.listAll(t)
	if !slices.Contains(names, "k8s.t0000_sre") {
		t.Fatal("new role did not reveal its tools")
	}
}

func TestOptimizedListActivationChangeInvalidatesCursor(t *testing.T) {
	f := newOptimizedListFixtureWith(t, catalogWithHidden(t, 150, 0), []string{"k8s.t00*"})
	first, err := f.client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.NextCursor == "" || slices.Contains(toolNames(first.Tools), "k8s.t0149") {
		t.Fatalf("unexpected first page: %v", toolNames(first.Tools))
	}
	f.server.activate(t.Context(), broker.Principal{Subject: "reader", Roles: []string{"reader"}, SessionID: "reader/stable-session"}, []string{"k8s.t0149"})
	_, err = f.client.ListTools(t.Context(), &mcp.ListToolsParams{Cursor: first.NextCursor})
	assertInvalidParams(t, err)
	names, _ := f.listAll(t)
	if !slices.Contains(names, "k8s.t0149") {
		t.Fatal("activated tool not listed")
	}
}

// BenchmarkOptimizedListFullPaging measures a full tools/list walk; the
// checks/op metric is the number of visibility checks it needs.
func BenchmarkOptimizedListFullPaging(b *testing.B) {
	f := newOptimizedListFixtureWith(b, catalogWithHidden(b, mcp.DefaultPageSize+1, 500), []string{"k8s.*"})
	f.resolves.Store(0)
	b.ReportAllocs()
	for b.Loop() {
		f.listAll(b)
	}
	b.ReportMetric(float64(f.resolves.Load())/float64(b.N), "checks/op")
}
