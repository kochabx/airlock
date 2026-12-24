package sqlstore

import (
	"encoding/json/jsontext"
	"errors"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/broker/controlplane"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func openTestExports(t *testing.T, withSeal bool) *ExportStore {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var sealer *Sealer
	if withSeal {
		s, err := ParseEncryptionKey("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
		if err != nil {
			t.Fatal(err)
		}
		if sealer, err = s.Derive("airlock:exports:v1"); err != nil {
			t.Fatal(err)
		}
	}
	st, err := OpenExports(t.Context(), db, sealer)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestExportStoreCRUDSealingAndReorder(t *testing.T) {
	st := openTestExports(t, true)
	ctx := t.Context()

	rev0, err := st.Revision(ctx)
	if err != nil || rev0 != "1" {
		t.Fatalf("initial revision = %q, %v", rev0, err)
	}

	toolSpec := jsontext.Value(`{"name":"k8s.pods_log","upstream":"k8s","tool":"pods_log","access":"read"}`)
	rec, err := st.Put(ctx, controlplane.ExportRecord{
		Kind:    controlplane.ExportKindTool,
		ID:      "k8s.pods_log",
		Enabled: true,
		Spec:    toolSpec,
	}, "alice", 0)
	if err != nil {
		t.Fatalf("Put create: %v", err)
	}
	if rec.Version != 1 || rec.CreatedBy != "alice" || string(rec.Spec) != string(toolSpec) {
		t.Fatalf("unexpected created record: %+v", rec)
	}

	// Duplicate create must conflict.
	if _, err := st.Put(ctx, controlplane.ExportRecord{
		Kind: controlplane.ExportKindTool, ID: "k8s.pods_log", Enabled: true, Spec: toolSpec,
	}, "alice", 0); !errors.Is(err, controlplane.ErrExportConflict) {
		t.Fatalf("expected ErrExportConflict, got %v", err)
	}

	// CAS update with stale version must conflict.
	if _, err := st.Put(ctx, controlplane.ExportRecord{
		Kind: controlplane.ExportKindTool, ID: "k8s.pods_log", Enabled: false, Spec: toolSpec,
	}, "bob", 99); !errors.Is(err, controlplane.ErrExportConflict) {
		t.Fatalf("expected ErrExportConflict on stale version, got %v", err)
	}

	// Valid CAS update.
	updated, err := st.Put(ctx, controlplane.ExportRecord{
		Kind: controlplane.ExportKindTool, ID: "k8s.pods_log", Enabled: false, Spec: toolSpec,
	}, "bob", 1)
	if err != nil || updated.Version != 2 || updated.Enabled || updated.UpdatedBy != "bob" {
		t.Fatalf("unexpected updated record: %+v, err=%v", updated, err)
	}

	// Create two rules and reorder them.
	for _, id := range []string{"r1", "r2"} {
		if _, err := st.Put(ctx, controlplane.ExportRecord{
			Kind: controlplane.ExportKindRule, ID: id, Priority: 10, Enabled: true,
			Spec: jsontext.Value(`{"upstream":"k8s","match":["pods_*"],"access":"read"}`),
		}, "alice", 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ReorderRules(ctx, []string{"r2", "r1"}, "carol"); err != nil {
		t.Fatalf("ReorderRules: %v", err)
	}
	rules, err := st.List(ctx, controlplane.ExportKindRule)
	if err != nil || len(rules) != 2 || rules[0].ID != "r2" || rules[1].ID != "r1" {
		t.Fatalf("unexpected reordered rules: %+v, err=%v", rules, err)
	}

	// Delete with CAS.
	if err := st.Delete(ctx, controlplane.ExportKindTool, "k8s.pods_log", 2); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st.Get(ctx, controlplane.ExportKindTool, "k8s.pods_log"); !errors.Is(err, controlplane.ErrExportNotFound) {
		t.Fatalf("expected ErrExportNotFound after delete, got %v", err)
	}

	rev1, err := st.Revision(ctx)
	if err != nil || rev1 == rev0 {
		t.Fatalf("expected revision bump from %q, got %q (%v)", rev0, rev1, err)
	}
}

func TestExportStoreMetaOnce(t *testing.T) {
	st := openTestExports(t, false)
	ctx := t.Context()

	if _, ok, err := st.GetMeta(ctx, "bootstrap_seeded"); err != nil || ok {
		t.Fatalf("expected missing meta, got ok=%v err=%v", ok, err)
	}
	if inserted, err := st.SetMetaOnce(ctx, "bootstrap_seeded", "true"); err != nil || !inserted {
		t.Fatalf("first SetMetaOnce = %v, %v", inserted, err)
	}
	if inserted, err := st.SetMetaOnce(ctx, "bootstrap_seeded", "false"); err != nil || inserted {
		t.Fatalf("second SetMetaOnce = %v, %v", inserted, err)
	}
	val, ok, err := st.GetMeta(ctx, "bootstrap_seeded")
	if err != nil || !ok || val != "true" {
		t.Fatalf("GetMeta = %q, %v, %v", val, ok, err)
	}
}

func TestExportStoreBatchPutRollbackAndReplaceAll(t *testing.T) {
	st := openTestExports(t, false)
	ctx := t.Context()

	_, err := st.BatchPut(ctx, []controlplane.ExportBatchPutItem{
		{
			Record: controlplane.ExportRecord{
				Kind:    controlplane.ExportKindTool,
				ID:      "t1",
				Enabled: true,
				Spec:    jsontext.Value(`{"name":"t1","upstream":"k8s","tool":"a","access":"read"}`),
			},
		},
		{
			Record: controlplane.ExportRecord{
				Kind:    controlplane.ExportKindTool,
				ID:      "t2",
				Enabled: true,
				Spec:    jsontext.Value(`{"name":"t2","upstream":"k8s","tool":"b","access":"read"}`),
			},
			ExpectedVersion: 99, // triggers ErrExportNotFound -> rolls back t1
		},
	}, "alice")
	if !errors.Is(err, controlplane.ErrExportNotFound) {
		t.Fatalf("expected ErrExportNotFound, got %v", err)
	}
	if list, err := st.List(ctx, ""); err != nil || len(list) != 0 {
		t.Fatalf("expected rolled-back empty store, got %d items (err=%v)", len(list), err)
	}

	if err := st.ReplaceAll(ctx, []controlplane.ExportRecord{
		{
			Kind:    controlplane.ExportKindTool,
			ID:      "t3",
			Enabled: true,
			Spec:    jsontext.Value(`{"name":"t3","upstream":"k8s","tool":"c","access":"read"}`),
		},
	}, "alice"); err != nil {
		t.Fatalf("ReplaceAll: %v", err)
	}
	list, err := st.List(ctx, "")
	if err != nil || len(list) != 1 || list[0].ID != "t3" {
		t.Fatalf("unexpected ReplaceAll state: %+v (err=%v)", list, err)
	}
}
