package controlplane

import (
	"context"
	"errors"
	"time"

	"github.com/kochabx/airlock/internal/broker"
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
)

// ToolReview is one descriptor of one downstream tool.
type ToolReview struct {
	ID         string            `json:"id"`
	Upstream   string            `json:"upstream"`
	Tool       string            `json:"tool"`
	SHA256     string            `json:"sha256"`
	State      ReviewState       `json:"state"`
	Descriptor broker.Descriptor `json:"descriptor"`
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

// RegistryView is the tool registry as one caller sees it: the tools that are live.
type RegistryView struct {
	Tools []RegistryTool `json:"tools"`
}

// RegistryTool is one live tool. Available is whether the caller may call it
// with their own roles; administrators also see tools reserved for others.
type RegistryTool struct {
	Name         string                `json:"name"`
	Description  string                `json:"description"`
	Upstream     string                `json:"upstream"`
	Protocol     string                `json:"protocol"`
	Access       string                `json:"access"`
	Scope        string                `json:"scope"`
	ScopeArg     string                `json:"scopeArg,omitempty"`
	Impact       string                `json:"impact,omitempty"`
	Approval     bool                  `json:"approval"`
	Aliases      []string              `json:"aliases,omitempty"`
	Keywords     []string              `json:"keywords,omitempty"`
	Roles        []string              `json:"roles"`
	InputSchema  map[string]any        `json:"inputSchema,omitempty"`
	Available    bool                  `json:"available"`
	Status       string                `json:"status,omitempty"`
	Timeout      int                   `json:"timeoutSeconds,omitempty"`
	Retries      int                   `json:"retries,omitempty"`
	Concurrency  int                   `json:"concurrency,omitempty"`
	Rate         int                   `json:"ratePerSecond,omitempty"`
	MaxBytes     int                   `json:"maxBytes,omitempty"`
	MaxLines     int                   `json:"maxLines,omitempty"`
	CacheSeconds int                   `json:"cacheSeconds,omitempty"`
	MaxTokens    int                   `json:"maxTokens,omitempty"`
	RedactFields []string              `json:"redactFields,omitempty"`
	Canonical    *broker.CanonicalSpec `json:"canonical,omitempty"`
	SecretRef    string                `json:"secretRef,omitempty"`
	DryRunTool   string                `json:"dryRunTool,omitempty"`
	DryRunArgs   map[string]any        `json:"dryRunArgs,omitempty"`
	StatusTool   string                `json:"statusTool,omitempty"`
	ParamLocks   map[string]any        `json:"paramLocks,omitempty"`
	ContextArgs  map[string]string     `json:"contextArgs,omitempty"`
}

// ReviewStore persists discovered tool descriptors and approval decisions.
type ReviewStore interface {
	SetOnChange(fn func())
	Record(ctx context.Context, upstream string, tool broker.Descriptor, signals []string) (bool, error)
	List(ctx context.Context, state ReviewState) ([]ToolReview, error)
	Get(ctx context.Context, id string) (ToolReview, error)
	Approve(ctx context.Context, id, reviewer string) (ToolReview, error)
	Reject(ctx context.Context, id, reviewer string) (ToolReview, error)
	Approved(ctx context.Context) ([]ToolReview, error)
	Revision(ctx context.Context) (string, error)
	Delete(ctx context.Context, ids []string) (int, error)
	Find(ctx context.Context, upstream, tool, sha256 string) (ToolReview, error)
	BeginScan(ctx context.Context, upstream string) (int64, error)
	CommitScan(
		ctx context.Context,
		upstream string,
		seq int64,
		tools []broker.Descriptor,
		signals func(broker.Descriptor) []string,
		approve func(broker.Descriptor) bool,
	) (added, approved int, err error)
}
