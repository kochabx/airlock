package broker

import (
	"errors"
	"time"
)

// Tool review: the downstream descriptors exposure rules match are recorded
// and exposed only once an approver accepted them (internal/exports keeps
// them in the approval database).

// ReviewState is a recorded descriptor's review state.
type ReviewState string

const (
	// ReviewPending descriptors wait for an approver; they are not exposed.
	ReviewPending ReviewState = "pending"
	// ReviewApproved descriptors are exposed. At most one per upstream tool.
	ReviewApproved ReviewState = "approved"
	// ReviewRejected descriptors stay withheld; rediscovering them changes nothing.
	ReviewRejected ReviewState = "rejected"
	// ReviewSuperseded descriptors were approved until a newer one replaced them.
	ReviewSuperseded ReviewState = "superseded"
)

var (
	ErrReviewNotFound = errors.New("tool review not found")
	ErrReviewConflict = errors.New("tool review cannot take this decision in its current state")
	// ErrReviewSaved marks a decision that was stored but is not live on
	// this replica yet; the replica's poll and other replicas pick it up.
	ErrReviewSaved = errors.New("decision saved, but the gateway could not reload")
)

// ToolReview is one descriptor of one downstream tool.
type ToolReview struct {
	ID         string      `json:"id"`
	Upstream   string      `json:"upstream"`
	Tool       string      `json:"tool"`
	SHA256     string      `json:"sha256"`
	State      ReviewState `json:"state"`
	Descriptor Descriptor  `json:"descriptor"`
	// Signals are prompt-injection findings in the descriptor's text.
	Signals    []string  `json:"signals"`
	Discovered time.Time `json:"discovered"`
	Decided    time.Time `json:"decided,omitzero"`
	DecidedBy  string    `json:"decidedBy,omitempty"`
	// Rule is the exposure rule that matches this tool in the live
	// configuration; nil when no rule matches it any more (prunable).
	Rule *ReviewRule `json:"rule"`
	// Version is the row version decisions compare-and-swap on.
	Version int64 `json:"-"`
}

// ReviewBatch reports a batch approval: what was approved, and why the
// other entries were not (gone, or no longer pending).
type ReviewBatch struct {
	Approved []ToolReview      `json:"approved"`
	Failed   map[string]string `json:"failed"`
}

// ReviewRule is the policy side of a review record: the first exposure
// rule (in file order) that matches the tool, and what it would expose.
type ReviewRule struct {
	// Index is the 1-based position in exports.yaml rules.
	Index int    `json:"index"`
	Name  string `json:"name,omitempty"`
	// Access is deny, read or write; deny means the tool is never exposed.
	Access   string `json:"access"`
	Approval bool   `json:"approval"`
	// Exposed is the name agents see.
	Exposed string `json:"exposed"`
}
