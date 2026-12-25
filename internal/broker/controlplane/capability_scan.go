package controlplane

// ToolScanAction describes the storage transition for one discovered tool.
type ToolScanAction int

const (
	ToolScanNone ToolScanAction = iota
	ToolScanInsertActive
	ToolScanInsertDiscovered
	ToolScanClearPending
	ToolScanApproveDrift
	ToolScanMarkDrifted
	ToolScanRestoreActive
	ToolScanUpdatePending
	ToolScanReopenRejected
	ToolScanApproveSeed
)

// ToolScanCurrent captures the existing persisted state of a tool before a scan.
type ToolScanCurrent struct {
	State           ToolState
	ApprovedSHA256  string
	PendingSHA256   string
	SeedAutoApprove bool
}

// ToolScanOutcome is the pure state-machine decision for one discovered tool.
type ToolScanOutcome struct {
	Action         ToolScanAction
	Added          int
	Drifted        int
	Approved       int
	ChangedCatalog bool
}

// EvaluateToolScan computes the state transition for a discovered downstream tool.
func EvaluateToolScan(sha string, cur *ToolScanCurrent, autoApprove bool) ToolScanOutcome {
	if cur == nil {
		if autoApprove {
			return ToolScanOutcome{Action: ToolScanInsertActive, Approved: 1, ChangedCatalog: true}
		}
		return ToolScanOutcome{Action: ToolScanInsertDiscovered, Added: 1}
	}
	switch cur.State {
	case ToolActive:
		if sha == cur.ApprovedSHA256 {
			if cur.PendingSHA256 != "" {
				return ToolScanOutcome{Action: ToolScanClearPending}
			}
			return ToolScanOutcome{}
		}
		if autoApprove {
			return ToolScanOutcome{Action: ToolScanApproveDrift, Approved: 1, ChangedCatalog: true}
		}
		return ToolScanOutcome{Action: ToolScanMarkDrifted, Drifted: 1, ChangedCatalog: true}
	case ToolDrifted:
		if sha == cur.ApprovedSHA256 {
			return ToolScanOutcome{Action: ToolScanRestoreActive, ChangedCatalog: true}
		}
		if sha != cur.PendingSHA256 {
			return ToolScanOutcome{Action: ToolScanUpdatePending, Drifted: 1}
		}
	case ToolDiscovered:
		if cur.ApprovedSHA256 == "" && cur.SeedAutoApprove {
			return ToolScanOutcome{Action: ToolScanApproveSeed, Approved: 1, ChangedCatalog: true}
		}
		if sha != cur.PendingSHA256 {
			return ToolScanOutcome{Action: ToolScanUpdatePending, Added: 1}
		}
	case ToolDisabled:
		if sha != cur.PendingSHA256 {
			return ToolScanOutcome{Action: ToolScanUpdatePending, Added: 1}
		}
	case ToolRejected:
		if sha != cur.PendingSHA256 {
			return ToolScanOutcome{Action: ToolScanReopenRejected, Added: 1}
		}
	}
	return ToolScanOutcome{}
}
