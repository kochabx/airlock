package connector

import "testing"

func TestAdoptDriftPausesOrClearsStaleMarks(t *testing.T) {
	store := &MemoryDrift{}
	_ = store.Report(t.Context(), DriftMark{Upstream: "k8s", Tool: "pods_get", Expected: "v1", Actual: "evil"})
	source := NewMCP(Upstream{})
	source.Name, source.Drift, source.SchemaPins = "k8s", store, map[string]string{"pods_get": "v1"}
	if err := source.AdoptDrift(t.Context()); err != nil || !source.Paused() {
		t.Fatalf("mark against the current pin did not pause: %v", err)
	}
	// The lock moved on (reviewed new descriptor): the old mark is stale.
	source.SetPins(map[string]string{"pods_get": "v2"})
	if err := source.AdoptDrift(t.Context()); err != nil || source.Paused() {
		t.Fatalf("stale mark kept the server paused: %v", err)
	}
	if marks, _ := store.Marks(t.Context(), "k8s"); len(marks) != 0 {
		t.Fatalf("stale marks not cleared: %v", marks)
	}
}
