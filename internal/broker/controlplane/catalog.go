package controlplane

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

var (
	ErrToolNotFound    = errors.New("catalog tool not found")
	ErrToolConflict    = errors.New("catalog version or name conflict")
	ErrToolInvalid     = errors.New("catalog configuration invalid")
	ErrCatalogDisabled = errors.New("catalog store is not configured")
)

// ToolState represents the single lifecycle state of a discovered downstream tool.
type ToolState string

const (
	ToolDiscovered ToolState = "discovered"
	ToolActive     ToolState = "active"
	ToolDisabled   ToolState = "disabled"
	ToolRejected   ToolState = "rejected"
	ToolDrifted    ToolState = "drifted"
)

func ValidToolState(s ToolState) bool {
	switch s {
	case ToolDiscovered, ToolActive, ToolDisabled, ToolRejected, ToolDrifted:
		return true
	default:
		return false
	}
}

// SeedDefaultMetaPrefix prefixes catalog metadata keys storing per-upstream
// wildcard seed ToolSpec templates (keyed as seed_default:<upstream>).
const SeedDefaultMetaPrefix = "seed_default:"

// ToolSpec holds the administrator-configured governance attributes for a tool.
type ToolSpec struct {
	ExposedName      string                `json:"exposedName,omitempty"`
	Access           string                `json:"access,omitempty"`
	Scope            string                `json:"scope,omitempty"`
	ScopeArg         string                `json:"scopeArg,omitempty"`
	Impact           string                `json:"impact,omitempty"`
	Approval         bool                  `json:"approval,omitempty"`
	AutoApproveFirst bool                  `json:"autoApproveFirst,omitempty"`
	DryRunTool   string                `json:"dryRunTool,omitempty"`
	DryRunArgs   map[string]any        `json:"dryRunArgs,omitempty"`
	StatusTool   string                `json:"statusTool,omitempty"`
	Canonical    *broker.CanonicalSpec `json:"canonical,omitempty"`
	ParamLocks   map[string]any        `json:"paramLocks,omitempty"`
	ContextArgs  map[string]string     `json:"contextArgs,omitempty"`
	SecretRef    string                `json:"secretRef,omitempty"`
	Aliases      []string              `json:"aliases,omitempty"`
	Keywords     []string              `json:"keywords,omitempty"`
	Timeout      int                   `json:"timeoutSeconds,omitempty"`
	Retries      int                   `json:"retries,omitempty"`
	Concurrency  int                   `json:"concurrency,omitempty"`
	Rate         int                   `json:"ratePerSecond,omitempty"`
	MaxBytes     int                   `json:"maxBytes,omitempty"`
	MaxLines     int                   `json:"maxLines,omitempty"`
	CacheSeconds int                   `json:"cacheSeconds,omitempty"`
	MaxTokens    int                   `json:"maxTokens,omitempty"`
	RedactFields []string              `json:"redactFields,omitempty"`
}

// ToolRecord unifies downstream contract trust state and governance spec for one tool.
type ToolRecord struct {
	Upstream           string            `json:"upstream"`
	Downstream         string            `json:"downstream"`
	ExposedName        string            `json:"exposedName"`
	State              ToolState         `json:"state"`
	ApprovedSHA256     string            `json:"approvedSha256,omitempty"`
	ApprovedDescriptor broker.Descriptor `json:"approvedDescriptor,omitzero"`
	PendingSHA256      string            `json:"pendingSha256,omitempty"`
	PendingDescriptor  broker.Descriptor `json:"pendingDescriptor,omitzero"`
	InjectionSignals   []string          `json:"injectionSignals,omitempty"`
	ApprovedBy         string            `json:"approvedBy,omitempty"`
	ApprovedAt         time.Time         `json:"approvedAt,omitzero"`
	DiscoveredAt       time.Time         `json:"discoveredAt"`
	Spec               ToolSpec          `json:"spec"`
	Version            int64             `json:"version"`
	UpdatedBy          string            `json:"updatedBy,omitempty"`
	UpdatedAt          time.Time         `json:"updatedAt,omitzero"`
}

// VariantSpec defines restricted overrides for a derived tool view.
type VariantSpec struct {
	ExposedName  string            `json:"exposedName,omitempty"`
	ParamLocks   map[string]any    `json:"paramLocks,omitempty"`
	ContextArgs  map[string]string `json:"contextArgs,omitempty"`
	SecretRef    string            `json:"secretRef,omitempty"`
	Aliases      []string          `json:"aliases,omitempty"`
	Keywords     []string          `json:"keywords,omitempty"`
	Timeout      int               `json:"timeoutSeconds,omitempty"`
	Retries      int               `json:"retries,omitempty"`
	Concurrency  int               `json:"concurrency,omitempty"`
	Rate         int               `json:"ratePerSecond,omitempty"`
	MaxBytes     int               `json:"maxBytes,omitempty"`
	MaxLines     int               `json:"maxLines,omitempty"`
	CacheSeconds int               `json:"cacheSeconds,omitempty"`
	MaxTokens    int               `json:"maxTokens,omitempty"`
	RedactFields []string          `json:"redactFields,omitempty"`
}

// ToolVariant is a derived view bound to a parent Tool's contract and fingerprint.
type ToolVariant struct {
	Name       string      `json:"name"`
	Upstream   string      `json:"upstream"`
	Downstream string      `json:"downstream"`
	Enabled    bool        `json:"enabled"`
	Spec       VariantSpec `json:"spec"`
	Version    int64       `json:"version"`
	UpdatedBy  string      `json:"updatedBy,omitempty"`
	UpdatedAt  time.Time   `json:"updatedAt,omitzero"`
}

// ResourceSpec configures an exposed MCP resource template.
type ResourceSpec struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Upstream    string   `json:"upstream"`
	URITemplate string   `json:"uriTemplate"`
	Allow       []string `json:"allow,omitempty"`
	MaxBytes    int      `json:"maxBytes,omitempty"`
}

// ResourceRecord is a persisted MCP resource declaration.
type ResourceRecord struct {
	Name      string       `json:"name"`
	Upstream  string       `json:"upstream"`
	Enabled   bool         `json:"enabled"`
	Spec      ResourceSpec `json:"spec"`
	Version   int64        `json:"version"`
	UpdatedBy string       `json:"updatedBy,omitempty"`
	UpdatedAt time.Time    `json:"updatedAt,omitzero"`
}

// PromptSpec configures an exposed MCP prompt.
type PromptSpec struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Upstream    string `json:"upstream"`
	Prompt      string `json:"prompt"`
}

// PromptRecord is a persisted MCP prompt declaration.
type PromptRecord struct {
	Name      string     `json:"name"`
	Upstream  string     `json:"upstream"`
	Enabled   bool       `json:"enabled"`
	Spec      PromptSpec `json:"spec"`
	Version   int64      `json:"version"`
	UpdatedBy string     `json:"updatedBy,omitempty"`
	UpdatedAt time.Time  `json:"updatedAt,omitzero"`
}

// ToolsView is the tool list returned to callers and administrators.
type ToolsView struct {
	Tools []ToolView `json:"tools"`
}

// ToolView is one tool entry in the tools view.
type ToolView struct {
	Name               string                `json:"name"`
	Upstream           string                `json:"upstream"`
	Downstream         string                `json:"downstream"`
	Protocol           string                `json:"protocol"`
	State              ToolState             `json:"state"`
	Description        string                `json:"description"`
	Access             string                `json:"access"`
	Scope              string                `json:"scope"`
	ScopeArg           string                `json:"scopeArg,omitempty"`
	Impact             string                `json:"impact,omitempty"`
	Approval           bool                  `json:"approval"`
	Aliases            []string              `json:"aliases,omitempty"`
	Keywords           []string              `json:"keywords,omitempty"`
	Roles              []string              `json:"roles"`
	InputSchema        map[string]any        `json:"inputSchema,omitempty"`
	Available          bool                  `json:"available"`
	ApprovedSHA256     string                `json:"approvedSha256,omitempty"`
	PendingSHA256      string                `json:"pendingSha256,omitempty"`
	InjectionSignals   []string              `json:"injectionSignals,omitempty"`
	ApprovedBy         string                `json:"approvedBy,omitempty"`
	ApprovedAt         time.Time             `json:"approvedAt,omitzero"`
	Version            int64                 `json:"version,omitempty"`
	Timeout            int                   `json:"timeoutSeconds,omitempty"`
	Retries            int                   `json:"retries,omitempty"`
	Concurrency        int                   `json:"concurrency,omitempty"`
	Rate               int                   `json:"ratePerSecond,omitempty"`
	MaxBytes           int                   `json:"maxBytes,omitempty"`
	MaxLines           int                   `json:"maxLines,omitempty"`
	CacheSeconds       int                   `json:"cacheSeconds,omitempty"`
	MaxTokens          int                   `json:"maxTokens,omitempty"`
	RedactFields       []string              `json:"redactFields,omitempty"`
	Canonical          *broker.CanonicalSpec `json:"canonical,omitempty"`
	SecretRef          string                `json:"secretRef,omitempty"`
	DryRunTool         string                `json:"dryRunTool,omitempty"`
	DryRunArgs         map[string]any        `json:"dryRunArgs,omitempty"`
	StatusTool         string                `json:"statusTool,omitempty"`
	ParamLocks         map[string]any        `json:"paramLocks,omitempty"`
	ContextArgs        map[string]string     `json:"contextArgs,omitempty"`
	VariantOf          string                `json:"variantOf,omitempty"`
	VariantCount       int                   `json:"variantCount,omitempty"`
}

// BatchToolItem identifies one tool in a batch approve/reject request.
type BatchToolItem struct {
	Upstream   string `json:"upstream"`
	Downstream string `json:"downstream"`
	SHA256     string `json:"sha256,omitempty"`
	Version    int64  `json:"version,omitempty"`
}

// BatchToolFailure records a per-tool error during a batch operation.
type BatchToolFailure struct {
	Upstream   string `json:"upstream"`
	Downstream string `json:"downstream"`
	Error      string `json:"error"`
}

// CatalogStore persists unified tools, derived variants, resources, prompts,
// and discovery scan state.
type CatalogStore interface {
	SetOnChange(fn func())

	ListTools(ctx context.Context, upstream string, state ToolState) ([]ToolRecord, error)
	GetTool(ctx context.Context, upstream, downstream string) (ToolRecord, error)
	UpsertToolSpec(ctx context.Context, upstream, downstream, exposedName string, spec ToolSpec, actor string, expectedVersion int64) (ToolRecord, error)
	ApproveTool(ctx context.Context, upstream, downstream, expectedSHA256 string, spec *ToolSpec, actor string, expectedVersion int64) (ToolRecord, error)
	BatchApproveTools(ctx context.Context, items []BatchToolItem, actor string, prepare func(ToolSpec) (ToolSpec, error)) ([]ToolRecord, []BatchToolFailure, error)
	SetToolState(ctx context.Context, upstream, downstream string, state ToolState, actor string, expectedVersion int64) (ToolRecord, error)
	BatchSetToolState(ctx context.Context, items []BatchToolItem, state ToolState, actor string) ([]ToolRecord, []BatchToolFailure, error)
	DeleteTool(ctx context.Context, upstream, downstream string) error

	BeginScan(ctx context.Context, upstream string) (int64, error)
	CommitScan(
		ctx context.Context,
		upstream string,
		seq int64,
		tools []broker.Descriptor,
		signals func(broker.Descriptor) []string,
		autoApprove bool,
	) (added, drifted, approved int, err error)

	ListVariants(ctx context.Context, upstream, downstream string) ([]ToolVariant, error)
	PutVariant(ctx context.Context, v ToolVariant, actor string, expectedVersion int64) (ToolVariant, error)
	DeleteVariant(ctx context.Context, name string, expectedVersion int64) error

	ListResources(ctx context.Context) ([]ResourceRecord, error)
	GetResource(ctx context.Context, name string) (ResourceRecord, error)
	PutResource(ctx context.Context, r ResourceRecord, actor string, expectedVersion int64) (ResourceRecord, error)
	DeleteResource(ctx context.Context, name string, expectedVersion int64) error

	ListPrompts(ctx context.Context) ([]PromptRecord, error)
	GetPrompt(ctx context.Context, name string) (PromptRecord, error)
	PutPrompt(ctx context.Context, p PromptRecord, actor string, expectedVersion int64) (PromptRecord, error)
	DeletePrompt(ctx context.Context, name string, expectedVersion int64) error

	Revision(ctx context.Context) (string, error)
	GetMeta(ctx context.Context, key string) (string, bool, error)
	SetMetaOnce(ctx context.Context, key, value string) (bool, error)
}

// RequiresSignForSpecUpdate reports whether updating an existing tool's spec
// changes security-sensitive attributes while active (Tier 2 out-of-band signature).
func RequiresSignForSpecUpdate(cur ToolRecord, next ToolSpec) bool {
	if cur.State != ToolActive {
		return false
	}
	old := cur.Spec
	if next.ExposedName != "" && next.ExposedName != cur.ExposedName {
		return true
	}
	if old.Access != next.Access ||
		old.Approval != next.Approval ||
		old.Scope != next.Scope ||
		old.ScopeArg != next.ScopeArg ||
		old.SecretRef != next.SecretRef ||
		old.DryRunTool != next.DryRunTool ||
		old.StatusTool != next.StatusTool {
		return true
	}
	if !maps.Equal(old.ParamLocks, next.ParamLocks) ||
		!maps.Equal(old.ContextArgs, next.ContextArgs) ||
		!maps.Equal(old.DryRunArgs, next.DryRunArgs) {
		return true
	}
	return !reflect.DeepEqual(old.Canonical, next.Canonical)
}
