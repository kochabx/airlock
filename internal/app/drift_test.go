package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestDriftPausesEveryReplica: replica A sees a downstream descriptor
// change; replica B, whose own checks still pass, refuses calls at once
// because the drift is shared through Redis. An administrator resume or a
// lock update lifts the pause.
func TestDriftPausesEveryReplica(t *testing.T) {
	redis := miniredis.RunT(t)
	tools := func(pin string) string {
		return `tools:
  - name: ops.pods_get
    description: Get a pod.
    upstream: ops
    tool: pods_get
    access: read
    scope: upstream
    schemaSha256: "` + pin + `"
    inputSchema: {type: object, additionalProperties: false}
  - name: ops.mutate
    description: Change the downstream.
    upstream: ops
    tool: mutate
    access: read
    scope: upstream
    inputSchema: {type: object, additionalProperties: false}
`
	}
	dir, path := writeConfig(t, tools(strings.Repeat("0", 64)))
	gateway, _ := os.ReadFile(path)
	// Replicas share the audit file here, so it cannot be one hash chain.
	gateway = []byte(strings.Replace(string(gateway), "hashChain: true", "hashChain: false", 1))
	sharedStorage(t, &controlplane.Redis{Address: redis.Addr()})
	if err := os.WriteFile(path, gateway, 0o600); err != nil {
		t.Fatal(err)
	}
	servers, _ := os.ReadFile(filepath.Join(dir, "upstreams.yaml"))
	if err := os.WriteFile(filepath.Join(dir, "upstreams.yaml"), append(servers, "    schemaCheckSeconds: -1\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := controlplane.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := Fingerprints(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pins {
		if p.Tool == "ops.pods_get" {
			if err := os.WriteFile(filepath.Join(dir, "binding.yaml"), []byte(tools(p.SHA256)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	_, a, _ := start(t, path)
	gwB, b, _ := start(t, path)
	call := func(session *mcp.ClientSession, name string) *mcp.CallToolResult {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if r := call(b, "ops.pods_get"); r.IsError {
		t.Fatalf("replica B not serving: %s", text(r))
	}
	// A's downstream changes the pinned descriptor; A notices on next use.
	if r := call(a, "ops.mutate"); r.IsError {
		t.Fatalf("mutate failed: %s", text(r))
	}
	if r := call(a, "ops.pods_get"); !r.IsError || !strings.Contains(text(r), "paused") {
		t.Fatalf("replica A did not pause: %s", text(r))
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		r := call(b, "ops.pods_get")
		if r.IsError && strings.Contains(text(r), "paused") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replica B still serves after A reported drift: %s", text(r))
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Unpinned tools on the same server are paused too: the server is suspect.
	if r := call(b, "ops.mutate"); !r.IsError {
		t.Fatal("server-wide pause did not cover other tools")
	}
	// A new replica adopts the existing mark at startup.
	_, c, _ := start(t, path)
	if r := call(c, "ops.pods_get"); !r.IsError {
		t.Fatal("a replica started after the drift ignored the shared mark")
	}
	// An administrator who checked B's downstream resumes it.
	if err := gwB.ResumeUpstream(t.Context(), "ops"); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		r := call(b, "ops.pods_get")
		if !r.IsError {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("resume did not lift the pause on a healthy downstream: %s", text(r))
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The resume reaches the other replicas too: C's downstream is healthy.
	deadline = time.Now().Add(5 * time.Second)
	for {
		r := call(c, "ops.pods_get")
		if !r.IsError {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("resume on B did not reach replica C: %s", text(r))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// sharedStorage makes the gateways this test starts share one database and
// the given Redis, as replicas with storage.postgres do (SQLite stands in
// for PostgreSQL).
func sharedStorage(t *testing.T, r *controlplane.Redis) {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "shared.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	prev := openBackend
	openBackend = func(ctx context.Context, st controlplane.Storage, opts StoreOptions) (*Stores, error) {
		st.Postgres, st.Path, st.Redis = &controlplane.Postgres{}, "", r
		opts.DB = db
		return prev(ctx, st, opts)
	}
	t.Cleanup(func() { openBackend = prev })
}

// TestDriftDuringSyncRecordsCatalogDrifted verifies that when a pinned tool's
// downstream descriptor changes before a config sync (Gateway.reuse), sync
// succeeds instead of failing, marks the drifted tool as `drifted` in the
// catalog for UI review, and prevents calls to the drifted tool.
func TestDriftDuringSyncRecordsCatalogDrifted(t *testing.T) {
	_, path := writeConfig(t, "")
	gw, session, _ := start(t, path)
	if _, _, _, err := gw.SyncCatalog(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, dn := range []string{"pods_get", "mutate"} {
		if _, err := gw.Catalog.ApproveTool(t.Context(), "ops", dn, "", &brokercp.ToolSpec{Access: "read", Scope: "upstream"}, "alice", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}

	// Mutate the downstream descriptor for pods_get before the next sync.
	if r, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.mutate", Arguments: map[string]any{}}); err != nil || r.IsError {
		t.Fatalf("mutate failed: err=%v res=%+v", err, r)
	}

	// Approve another tool so rt.pins changes and Gateway.reuse checks pins.
	if _, err := gw.Catalog.ApproveTool(t.Context(), "ops", "events_list", "", &brokercp.ToolSpec{Access: "read", Scope: "upstream"}, "alice", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatalf("Plane.Sync failed on drift: %v", err)
	}

	rec, err := gw.Catalog.GetTool(t.Context(), "ops", "pods_get")
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != brokercp.ToolDrifted {
		t.Fatalf("pods_get state = %q, want %q", rec.State, brokercp.ToolDrifted)
	}
	if rec.PendingSHA256 == "" || rec.PendingSHA256 == rec.ApprovedSHA256 {
		t.Fatalf("pods_get pendingSha256 = %q, approved = %q", rec.PendingSHA256, rec.ApprovedSHA256)
	}

	// Drifted tool must not be callable (paused or removed from active bindings).
	r, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.pods_get", Arguments: map[string]any{}})
	if err == nil && (r == nil || !r.IsError) {
		t.Fatalf("drifted tool pods_get unexpectedly succeeded: %+v", r)
	}
}
