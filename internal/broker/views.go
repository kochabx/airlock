package broker

import "time"

// Typed views the review desks return to transports. JSON fields are
// camelCase like every other admin API response.

// PlanApproval is one recorded approval.
type PlanApproval struct {
	Subject string    `json:"subject"`
	At      time.Time `json:"at"`
}

// PlanView is a plan as reviewers see it. Arguments are included for
// review; the stored result was filtered by egress before it was stored.
type PlanView struct {
	ID               string         `json:"id"`
	TraceID          string         `json:"traceId"`
	Owner            string         `json:"owner"`
	Tool             string         `json:"tool"`
	Impact           string         `json:"impact,omitzero"`
	Args             map[string]any `json:"args,omitzero"`
	PolicyVersion    string         `json:"policyVersion"`
	Created          time.Time      `json:"created"`
	Expires          time.Time      `json:"expires"`
	NeedsApproval    bool           `json:"needsApproval"`
	Quorum           int            `json:"quorum"`
	ApproverRoles    []string       `json:"approverRoles,omitzero"`
	DryRun           string         `json:"dryRun,omitzero"`
	State            string         `json:"state"`
	Approvals        []PlanApproval `json:"approvals"`
	BreakGlass       bool           `json:"breakGlass,omitzero"`
	BreakGlassReason string         `json:"breakGlassReason,omitzero"`
	ExecutionID      string         `json:"executionId,omitzero"`
	Result           any            `json:"result,omitzero"`
	Connector        string         `json:"connector"`
	Environment      string         `json:"environment,omitzero"`
}

// GrantView is a just-in-time access window with its effective state.
type GrantView struct {
	ID          string              `json:"id"`
	State       string              `json:"state"`
	Subject     string              `json:"subject"`
	Environment string              `json:"environment"`
	Scopes      map[string][]string `json:"scopes,omitzero"`
	Upstreams   []string            `json:"upstreams,omitzero"`
	TTLSeconds  int                 `json:"ttlSeconds"`
	Reason      string              `json:"reason"`
	RequestedBy string              `json:"requestedBy"`
	ApprovedBy  string              `json:"approvedBy,omitzero"`
	RevokedBy   string              `json:"revokedBy,omitzero"`
	Created     time.Time           `json:"created"`
	Expires     time.Time           `json:"expires"`
}
