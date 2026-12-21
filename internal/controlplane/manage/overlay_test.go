package manage

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/kochabx/airlock/internal/controlplane"
)

type stubProvider struct {
	name  string
	rev   string
	err   error
	order *[]string
}

func (s stubProvider) Name() string { return s.name }
func (s stubProvider) Revision(context.Context) (string, error) {
	return s.rev, s.err
}
func (s stubProvider) Apply(_ context.Context, cfg controlplane.Config, _ bool) (controlplane.Config, string, error) {
	if s.order != nil {
		*s.order = append(*s.order, s.name)
	}
	if s.err != nil {
		return cfg, "", s.err
	}
	return cfg, s.rev, nil
}

func TestOverlayPipelineApplyAndRevisions(t *testing.T) {
	var order []string
	pipe := &OverlayPipeline{
		Providers: []OverlayProvider{
			stubProvider{name: "upstreams", rev: "3", order: &order},
			stubProvider{name: "governance", rev: "7", order: &order},
			stubProvider{name: "roles", rev: "2", order: &order},
			stubProvider{name: "future", rev: "9", order: &order},
		},
	}

	_, rev, err := pipe.Apply(t.Context(), controlplane.Config{Audit: controlplane.Audit{Stderr: true}, Stdio: controlplane.Stdio{Principal: "fixture", Agent: "test"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(order, []string{"upstreams", "governance", "roles", "future"}) {
		t.Fatalf("order=%v", order)
	}
	if rev["upstreams"] != "3" || rev["governance"] != "7" || rev["roles"] != "2" || rev["future"] != "9" {
		t.Fatalf("rev=%+v", rev)
	}

	desired, err := pipe.Revisions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(desired, rev) {
		t.Fatalf("desired=%+v, want %+v", desired, rev)
	}
}

func TestOverlayPipelineErrorPropagation(t *testing.T) {
	want := errors.New("boom")
	pipe := &OverlayPipeline{
		Providers: []OverlayProvider{
			stubProvider{name: "upstreams", rev: "1"},
			stubProvider{name: "governance", err: want},
		},
	}
	if _, _, err := pipe.Apply(t.Context(), controlplane.Config{}, false); !errors.Is(err, want) {
		t.Fatalf("Apply err=%v, want %v", err, want)
	}
	if _, err := pipe.Revisions(t.Context()); !errors.Is(err, want) {
		t.Fatalf("Revisions err=%v, want %v", err, want)
	}
}
