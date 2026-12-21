package sqlstore

import (
	"github.com/kochabx/airlock/internal/audit"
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
