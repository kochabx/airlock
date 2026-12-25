package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/ingress/admin"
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
	got, err := search(t.Context(), admin.AuditQuery{Tool: "k8s.scale", Outcome: "denied", Limit: 2})
	if err != nil || got.Total != 5 || len(got.Events) != 2 || got.Events[0].TraceID != "t-d" || got.Events[1].TraceID != "t-e" {
		t.Fatalf("newest matches: %+v %v", got, err)
	}
	if page, _ := search(t.Context(), admin.AuditQuery{Tool: "k8s.scale", Outcome: "denied", Limit: 2, Offset: 2}); len(page.Events) != 2 || page.Events[0].TraceID != "t-b" || page.Events[1].TraceID != "t-c" {
		t.Fatalf("second page: %+v", page)
	}
	if got, _ := search(t.Context(), admin.AuditQuery{TraceID: "other", Limit: 10}); len(got.Events) != 1 || got.Total != 1 {
		t.Fatalf("trace lookup: %+v", got)
	}
	if _, err := AuditSearcher(nil, "")(t.Context(), admin.AuditQuery{}); !errors.Is(err, admin.ErrAuditUnsearchable) {
		t.Fatalf("no audit file: %v", err)
	}
}

func TestAuditSummarizerAggregatesFileAndReportsUnsearchable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "audit-summary.jsonl")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	sink := &audit.Chained{Writer: f}
	now := time.Now().UTC()
	_ = sink.Write(t.Context(), audit.Event{Time: now.Add(-2 * time.Hour), TraceID: "t-1", Tool: "k8s.list", Result: "succeeded", DownstreamMS: 100, EstimatedTokens: 150})
	_ = sink.Write(t.Context(), audit.Event{Time: now.Add(-30 * time.Minute), TraceID: "t-2", Tool: "k8s.scale", Result: "denied", DownstreamMS: 300, EstimatedTokens: 250, DLPFindings: map[string]int{"secret": 2}})
	f.Close()

	summarize := AuditSummarizer(nil, file)
	summary, err := summarize(t.Context(), now.Add(-24*time.Hour), now.Add(time.Minute), 12)
	if err != nil || summary.Requests != 2 || summary.DLPFindings != 2 || summary.EstimatedTokens != 400 {
		t.Fatalf("summarize: %+v %v", summary, err)
	}
	if summary.AvgLatencyMs == nil || *summary.AvgLatencyMs != 200 {
		t.Fatalf("avgLatencyMs = %v, want 200", summary.AvgLatencyMs)
	}
	if _, err := AuditSummarizer(nil, "")(t.Context(), now.Add(-time.Hour), now, 4); !errors.Is(err, admin.ErrAuditUnsearchable) {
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
	if len(exported) != 1 || exported[0]["upstream"] != "ops" {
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
