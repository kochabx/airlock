package sqlstore

import (
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"path/filepath"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func TestStoreSearchesNewestAndPrunes(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := OpenAudit(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, who := range []string{"alice", "bob", "alice", "alice"} {
		event := audit.Event{Time: base.Add(time.Duration(i) * time.Minute), TraceID: string(rune('a' + i)), Principal: who, Tool: "fs/read", Result: "ok"}
		if err := store.Write(t.Context(), event); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.Search(t.Context(), broker.AuditQuery{Subject: "alice", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].TraceID != "c" || got[1].TraceID != "d" {
		t.Fatalf("want newest two alice events oldest first, got %+v", got)
	}
	if got, _ := store.Search(t.Context(), broker.AuditQuery{TraceID: "b"}); len(got) != 1 || got[0].Principal != "bob" {
		t.Fatalf("trace lookup: %+v", got)
	}
	n, err := store.Prune(t.Context(), base.Add(2*time.Minute))
	if err != nil || n != 2 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if got, _ := store.Search(t.Context(), broker.AuditQuery{}); len(got) != 2 {
		t.Fatalf("after prune: %+v", got)
	}
}

func TestAuditStoreSummarize(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "audit-summary.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := OpenAudit(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	events := []audit.Event{
		{Time: base.Add(-5 * time.Minute), TraceID: "before", Tool: "fs/read", Result: "ok", DownstreamMS: 999},
		{Time: base.Add(10 * time.Minute), TraceID: "e1", Tool: "fs/read", Result: "ok", DownstreamMS: 100, EstimatedTokens: 120, DLPFindings: map[string]int{"email": 2}},
		{Time: base.Add(20 * time.Minute), TraceID: "e2", Tool: "fs/write", Decision: broker.DecisionRequireApproval, PlanID: "p1", Result: "ok", DownstreamMS: 200, EstimatedTokens: 80},
		{Time: base.Add(50 * time.Minute), TraceID: "e3", Tool: "fs/read", Result: "ok", DownstreamMS: 300, EstimatedTokens: 50, DLPFindings: map[string]int{"ssn": 1}},
		{Time: base.Add(60 * time.Minute), TraceID: "after", Tool: "fs/read", Result: "ok", DownstreamMS: 999},
	}
	for _, ev := range events {
		if err := store.Write(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}
	summary, err := store.Summarize(t.Context(), base, base.Add(60*time.Minute), 4)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Requests != 3 || summary.DLPFindings != 3 || summary.EstimatedTokens != 250 {
		t.Fatalf("unexpected totals: %+v", summary)
	}
	if summary.AvgLatencyMs == nil || *summary.AvgLatencyMs != 200 {
		t.Fatalf("avgLatencyMs = %v, want 200", summary.AvgLatencyMs)
	}
	if len(summary.Buckets) != 4 {
		t.Fatalf("buckets len = %d, want 4", len(summary.Buckets))
	}
	if summary.Buckets[0].Requests != 1 || summary.Buckets[1].Requests != 1 || summary.Buckets[2].Requests != 0 || summary.Buckets[3].Requests != 1 {
		t.Fatalf("unexpected bucket distribution: %+v", summary.Buckets)
	}
}

func TestAuditStoreSearchPage(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "audit-page.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := OpenAudit(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	events := []audit.Event{
		{Time: base.Add(1 * time.Minute), TraceID: "t1", Tool: "k8s.get", Result: "ok"},
		{Time: base.Add(2 * time.Minute), TraceID: "t2", Tool: "k8s.get", Result: "planned"},
		{Time: base.Add(3 * time.Minute), TraceID: "t3", Tool: "k8s.get", Result: "ok"},
		{Time: base.Add(4 * time.Minute), TraceID: "t4", Tool: "k8s.get", Result: "dispatch_intent"},
		{Time: base.Add(5 * time.Minute), TraceID: "t5", Tool: "k8s.get", Result: "ok"},
	}
	for _, ev := range events {
		if err := store.Write(t.Context(), ev); err != nil {
			t.Fatal(err)
		}
	}

	page1, err := store.SearchPage(t.Context(), broker.AuditQuery{Limit: 2, Offset: 0})
	if err != nil {
		t.Fatal(err)
	}
	if page1.Total != 5 || len(page1.Events) != 2 || page1.Events[0].TraceID != "t4" || page1.Events[1].TraceID != "t5" {
		t.Fatalf("page1 = %+v", page1)
	}

	page2, err := store.SearchPage(t.Context(), broker.AuditQuery{Limit: 2, Offset: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page2.Total != 5 || len(page2.Events) != 2 || page2.Events[0].TraceID != "t2" || page2.Events[1].TraceID != "t3" {
		t.Fatalf("page2 = %+v", page2)
	}

	page3, err := store.SearchPage(t.Context(), broker.AuditQuery{Limit: 2, Offset: 4})
	if err != nil {
		t.Fatal(err)
	}
	if page3.Total != 5 || len(page3.Events) != 1 || page3.Events[0].TraceID != "t1" {
		t.Fatalf("page3 = %+v", page3)
	}

	outOfRange, err := store.SearchPage(t.Context(), broker.AuditQuery{Limit: 2, Offset: 10})
	if err != nil {
		t.Fatal(err)
	}
	if outOfRange.Total != 5 || len(outOfRange.Events) != 0 {
		t.Fatalf("outOfRange = %+v", outOfRange)
	}

	filtered, err := store.SearchPage(t.Context(), broker.AuditQuery{Limit: 2, Offset: 0, HidePre: true})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Total != 3 || len(filtered.Events) != 2 || filtered.Events[0].TraceID != "t3" || filtered.Events[1].TraceID != "t5" {
		t.Fatalf("filtered = %+v", filtered)
	}
}
