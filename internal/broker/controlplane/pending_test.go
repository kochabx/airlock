package controlplane

import (
	"slices"
	"testing"
)

func TestPendingHubCoalescesPerListener(t *testing.T) {
	var hub PendingHub
	a, b := hub.Listen(), hub.Listen()
	defer b.Close()
	hub.Publish(PendingCapabilities)
	hub.Publish(PendingPlans)
	hub.Publish(PendingCapabilities)
	select {
	case <-a.Ready():
	default:
		t.Fatal("listener not signalled")
	}
	if got := a.Take(); !slices.Equal(got, []PendingKind{PendingPlans, PendingCapabilities}) {
		t.Fatalf("took %v", got)
	}
	if got := a.Take(); got != nil {
		t.Fatalf("second take %v, want nothing", got)
	}
	a.Close()
	hub.Publish(PendingGrants)
	if got := a.Take(); got != nil {
		t.Fatalf("closed listener got %v", got)
	}
	if got := b.Take(); !slices.Equal(got, []PendingKind{PendingPlans, PendingGrants, PendingCapabilities}) {
		t.Fatalf("other listener took %v", got)
	}
}
