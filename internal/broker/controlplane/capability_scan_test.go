package controlplane

import "testing"

func TestEvaluateToolScan(t *testing.T) {
	cases := []struct {
		name        string
		sha         string
		cur         *ToolScanCurrent
		autoApprove bool
		want        ToolScanOutcome
	}{
		{
			name:        "new_discovered",
			sha:         "sha1",
			cur:         nil,
			autoApprove: false,
			want:        ToolScanOutcome{Action: ToolScanInsertDiscovered, Added: 1},
		},
		{
			name:        "new_auto_approve",
			sha:         "sha1",
			cur:         nil,
			autoApprove: true,
			want:        ToolScanOutcome{Action: ToolScanInsertActive, Approved: 1, ChangedCatalog: true},
		},
		{
			name: "active_unchanged_no_pending",
			sha:  "sha1",
			cur:  &ToolScanCurrent{State: ToolActive, ApprovedSHA256: "sha1"},
			want: ToolScanOutcome{Action: ToolScanNone},
		},
		{
			name: "active_unchanged_clear_pending",
			sha:  "sha1",
			cur:  &ToolScanCurrent{State: ToolActive, ApprovedSHA256: "sha1", PendingSHA256: "sha2"},
			want: ToolScanOutcome{Action: ToolScanClearPending},
		},
		{
			name:        "active_drifted",
			sha:         "sha2",
			cur:         &ToolScanCurrent{State: ToolActive, ApprovedSHA256: "sha1"},
			autoApprove: false,
			want:        ToolScanOutcome{Action: ToolScanMarkDrifted, Drifted: 1, ChangedCatalog: true},
		},
		{
			name:        "active_auto_approve_drift",
			sha:         "sha2",
			cur:         &ToolScanCurrent{State: ToolActive, ApprovedSHA256: "sha1"},
			autoApprove: true,
			want:        ToolScanOutcome{Action: ToolScanApproveDrift, Approved: 1, ChangedCatalog: true},
		},
		{
			name: "drifted_restored",
			sha:  "sha1",
			cur:  &ToolScanCurrent{State: ToolDrifted, ApprovedSHA256: "sha1", PendingSHA256: "sha2"},
			want: ToolScanOutcome{Action: ToolScanRestoreActive, ChangedCatalog: true},
		},
		{
			name: "drifted_new_pending",
			sha:  "sha3",
			cur:  &ToolScanCurrent{State: ToolDrifted, ApprovedSHA256: "sha1", PendingSHA256: "sha2"},
			want: ToolScanOutcome{Action: ToolScanUpdatePending, Drifted: 1},
		},
		{
			name: "discovered_new_pending",
			sha:  "sha2",
			cur:  &ToolScanCurrent{State: ToolDiscovered, PendingSHA256: "sha1"},
			want: ToolScanOutcome{Action: ToolScanUpdatePending, Added: 1},
		},
		{
			name: "discovered_seed_auto_approve",
			sha:  "sha1",
			cur:  &ToolScanCurrent{State: ToolDiscovered, SeedAutoApprove: true},
			want: ToolScanOutcome{Action: ToolScanApproveSeed, Approved: 1, ChangedCatalog: true},
		},
		{
			name: "disabled_does_not_seed_auto_approve",
			sha:  "sha2",
			cur:  &ToolScanCurrent{State: ToolDisabled, SeedAutoApprove: true, PendingSHA256: "sha1"},
			want: ToolScanOutcome{Action: ToolScanUpdatePending, Added: 1},
		},
		{
			name: "rejected_reopened",
			sha:  "sha2",
			cur:  &ToolScanCurrent{State: ToolRejected, PendingSHA256: "sha1"},
			want: ToolScanOutcome{Action: ToolScanReopenRejected, Added: 1},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateToolScan(tc.sha, tc.cur, tc.autoApprove)
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
