package cmd

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/spf13/cobra"
)

func TestSnapshotImportPendingReportsAddedCount(t *testing.T) {
	dir := t.TempDir()
	cfg := controlplane.Config{
		Storage: controlplane.Storage{Mode: controlplane.StorageSQLite, Path: filepath.Join(dir, "reviews.db")},
		Rules:   []controlplane.Rule{{Upstream: "ops", Match: []string{"list"}}},
	}
	descriptor := broker.Descriptor{Name: "list"}
	sum, err := broker.Fingerprint(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := app.Snapshot{Kind: app.SnapshotKind, Version: 1, Reviews: []app.SnapshotEntry{
		{Upstream: "ops", Tool: "list", SHA256: sum, Descriptor: descriptor},
		{Upstream: "unmatched", Tool: "list", SHA256: sum, Descriptor: descriptor},
	}}
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1", "0"} {
		cmd := snapshotCommand(func(cmd *cobra.Command) (controlplane.Config, *app.ReviewStore, func() error, error) {
			store, closeStore, err := app.OpenReviews(cmd.Context(), cfg)
			return cfg, store, closeStore, err
		})
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"import", path, "--pending"})
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "no-rule") || !strings.HasSuffix(out.String(), "added to pending review: "+want+"\n") {
			t.Fatalf("want %s added to pending review, got %q", want, out.String())
		}
	}
}
