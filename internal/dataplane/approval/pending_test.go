package approval

import (
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"slices"
	"testing"
	"time"
)

func TestPendingWrappersSignalSuccessfulWrites(t *testing.T) {
	var got []controlplane.PendingKind
	notify := func(k controlplane.PendingKind) { got = append(got, k) }
	mem := memstore.NewPlanStore()
	ps := PendingPlans{Store: mem, Notify: notify}
	gs := PendingGrants{GrantStore: mem, Notify: notify}
	ctx := t.Context()

	plan, err := ps.Create(ctx, plans.Plan{Owner: "agent", NeedsApproval: true, Quorum: 1, Expires: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.Reject(ctx, plan.ID, plans.Reviewer{Subject: "alice", SystemRoles: []string{iam.RoleApprover}}); err != nil {
		t.Fatal(err)
	}
	// A failed write (the plan is already rejected) signals nothing.
	if err := ps.Reject(ctx, plan.ID, plans.Reviewer{Subject: "bob", SystemRoles: []string{iam.RoleApprover}}); err == nil {
		t.Fatal("second reject succeeded")
	}
	// Reads and expiry sweeps that move nothing signal nothing.
	if _, err := ps.Get(ctx, plan.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Expire(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	grant, err := gs.CreateGrant(ctx, plans.Grant{Subject: "carol", State: plans.GrantPending, Expires: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gs.UpdateGrant(ctx, grant.ID, func(g *plans.Grant) error { g.State = plans.GrantRevoked; return nil }); err != nil {
		t.Fatal(err)
	}
	want := []controlplane.PendingKind{controlplane.PendingPlans, controlplane.PendingPlans, controlplane.PendingGrants, controlplane.PendingGrants}
	if !slices.Equal(got, want) {
		t.Fatalf("signals %v, want %v", got, want)
	}
}
