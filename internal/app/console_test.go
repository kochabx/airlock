package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/ingress"
)

func TestAuditSearcherReturnsNewestMatches(t *testing.T) {
	file := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	sink := &audit.Chained{Writer: f}
	now := time.Now().UTC()
	for i := range 5 {
		_ = sink.Write(t.Context(), audit.Event{Time: now.Add(time.Duration(i) * time.Second), TraceID: "t-" + string(rune('a'+i)), Principal: "sre-bot", Tool: "k8s.scale", Result: "denied"})
	}
	_ = sink.Write(t.Context(), audit.Event{Time: now, TraceID: "other", Principal: "dev", Tool: "k8s.list", Result: "succeeded"})
	f.Close()
	search := AuditSearcher(nil, file)
	got, err := search(t.Context(), ingress.AuditQuery{Tool: "k8s.scale", Outcome: "denied", Limit: 2})
	if err != nil || len(got) != 2 || got[0].TraceID != "t-d" || got[1].TraceID != "t-e" {
		t.Fatalf("newest matches: %v %v", got, err)
	}
	if got, _ := search(t.Context(), ingress.AuditQuery{TraceID: "other", Limit: 10}); len(got) != 1 {
		t.Fatalf("trace lookup: %v", got)
	}
	if _, err := AuditSearcher(nil, "")(t.Context(), ingress.AuditQuery{}); !errors.Is(err, ingress.ErrAuditUnsearchable) {
		t.Fatalf("no audit file: %v", err)
	}
}

func TestSnapshotReadOnlyView(t *testing.T) {
	_, path := writeConfig(t, lockedTool)
	gw, _, _ := start(t, path)
	snap := adminAPI{gw}.Snapshot(context.Background())
	ups := snap["upstreams"].([]map[string]any)
	if len(ups) != 1 || ups[0]["name"] != "ops" || ups[0]["transport"] != "stdio" || ups[0]["command"] == "" {
		t.Fatalf("upstreams: %v", ups)
	}
	exported := snap["exports"].([]map[string]any)
	if len(exported) != 1 || exported[0]["paramLockMode"] != "reject" || exported[0]["upstream"] != "ops" {
		t.Fatalf("exports: %v", exported)
	}
	if _, ok := snap["plugins"].([]map[string]any); !ok {
		t.Fatalf("plugins missing: %v", snap)
	}
}

func TestServeUIRequiresHTTP(t *testing.T) {
	_, path := writeConfig(t, lockedTool)
	err := Serve(t.Context(), path, nil, ServeOptions{UI: true})
	if err == nil || !strings.Contains(err.Error(), "--ui needs HTTP mode") {
		t.Fatalf("--ui in stdio mode: %v", err)
	}
}

const lockedTool = `tools:
  - name: ops.locked
    description: Locked.
    upstream: ops
    tool: run_command
    access: read
    scope: namespace
    paramLocks: {namespace: orders}
    inputSchema:
      type: object
      properties:
        namespace: {type: string}
      additionalProperties: false
`
