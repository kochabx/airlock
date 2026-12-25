package controlplane

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"github.com/kochabx/airlock/internal/dataplane/dlp"
	"time"
)

// Governance setting keys stored in airlock_settings.
const (
	SettingEgress = "egress"
	SettingLimits = "limits"
	SettingNotify = "notify"
)

// GovernanceResource identifies a versioned governance table.
type GovernanceResource string

const (
	ResourceSettings   GovernanceResource = "airlock_settings"
	ResourceAssets     GovernanceResource = "airlock_assets"
	ResourceLLMRoutes  GovernanceResource = "airlock_llm_routes"
	ResourceA2AAgents  GovernanceResource = "airlock_a2a_agents"
	ResourceComposites GovernanceResource = "airlock_composites"
	ResourcePolicies   GovernanceResource = "airlock_custom_policies"
)

type GovernanceSetting struct {
	Key       string         `json:"key"`
	Value     jsontext.Value `json:"value"`
	Version   int64          `json:"version"`
	UpdatedBy string         `json:"updatedBy"`
	UpdatedAt time.Time      `json:"updatedAt"`
}

type AssetRecord struct {
	Version     int64             `json:"version,omitempty"`
	Name        string            `json:"name"`
	OwnerTeam   string            `json:"ownerTeam,omitempty"`
	Criticality string            `json:"criticality,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	UpdatedBy   string            `json:"updatedBy,omitempty"`
	UpdatedAt   time.Time         `json:"updatedAt,omitzero"`
}

type NamedJSONRecord struct {
	Version   int64          `json:"version,omitempty"`
	Name      string         `json:"name"`
	Spec      jsontext.Value `json:"spec"`
	Source    string         `json:"source,omitempty"`
	UpdatedBy string         `json:"updatedBy,omitempty"`
	UpdatedAt time.Time      `json:"updatedAt,omitzero"`
}

type CustomPolicyRecord struct {
	Name      string    `json:"name"`
	Rego      string    `json:"rego"`
	TestRego  string    `json:"testRego,omitempty"`
	Mode      string    `json:"mode"` // enforce | shadow
	Enabled   bool      `json:"enabled"`
	Version   int64     `json:"version"`
	Source    string    `json:"source,omitempty"`
	UpdatedBy string    `json:"updatedBy,omitempty"`
	UpdatedAt time.Time `json:"updatedAt,omitzero"`
}

// EgressSettings carries the revision the editor must submit when saving.
type EgressSettings struct {
	Config  jsontext.Value `json:"config"`
	Version *int64         `json:"version"`
}

type EgressRuleList struct {
	BuiltinProfiles map[string]dlp.Profile `json:"builtinProfiles"`
	AppliedVersion  int64                  `json:"appliedVersion"`
	SyncState       SyncState              `json:"syncState"`
	SyncError       string                 `json:"syncError,omitempty"`
	Rules           []dlp.RuleStatus       `json:"rules"`
}

type EgressPreviewRequest struct {
	Text    string         `json:"text"`
	Profile string         `json:"profile,omitempty"`
	Draft   jsontext.Value `json:"draft,omitempty"`
}

type EgressPreviewResult struct {
	Scrubbed string     `json:"scrubbed"`
	Changed  bool       `json:"changed"`
	Report   dlp.Report `json:"report"`
}

type NotifyTestRequest struct {
	Message string `json:"message,omitempty"`
}

type NotifyTestResult struct {
	Sent   int      `json:"sent"`
	Errors []string `json:"errors,omitempty"`
}

var (
	ErrGovernanceConflict = errors.New("governance record version conflict")
	ErrGovernanceDisabled = errors.New("dynamic governance requires durable storage")
	ErrGovernanceNotFound = errors.New("governance record not found")
	ErrGovernanceInvalid  = errors.New("invalid governance configuration")
)

// AnyGovernanceVersion requests a mutation without a record precondition.
const AnyGovernanceVersion int64 = -1

// GovernanceStore persists dynamic governance settings, assets, routes,
// agents, composites, and custom OPA policies. Expected versions may be
// AnyGovernanceVersion for mutations that do not require a precondition.
type GovernanceStore interface {
	Revision(ctx context.Context) (string, error)
	Version(ctx context.Context, resource GovernanceResource, name string) (int64, error)
	GetSetting(ctx context.Context, key string) (GovernanceSetting, error)
	PutSetting(ctx context.Context, key string, value jsontext.Value, actor string, expected int64) (GovernanceSetting, error)
	ListAssets(ctx context.Context) ([]AssetRecord, error)
	PutAsset(ctx context.Context, r AssetRecord, actor string, expected int64) error
	DeleteAsset(ctx context.Context, name string, expected int64) error
	ListLLMRoutes(ctx context.Context) ([]NamedJSONRecord, error)
	PutLLMRoute(ctx context.Context, name string, spec jsontext.Value, actor string, expected int64) error
	DeleteLLMRoute(ctx context.Context, name string, expected int64) error
	ListA2AAgents(ctx context.Context) ([]NamedJSONRecord, error)
	PutA2AAgent(ctx context.Context, name string, spec jsontext.Value, actor string, expected int64) error
	DeleteA2AAgent(ctx context.Context, name string, expected int64) error
	ListComposites(ctx context.Context) ([]NamedJSONRecord, error)
	PutComposite(ctx context.Context, name string, spec jsontext.Value, actor string, expected int64) error
	DeleteComposite(ctx context.Context, name string, expected int64) error
	ListPolicies(ctx context.Context) ([]CustomPolicyRecord, error)
	PutPolicy(ctx context.Context, p CustomPolicyRecord, actor string) (CustomPolicyRecord, error)
	DeletePolicy(ctx context.Context, name string, expected int64) error
}

// Limits are cluster-wide rate limits per second; zero disables a dimension.
// MaxCallsPerSession, RepeatFailureLimit and LoopGuard stop agents stuck in a loop.
type Limits struct {
	PerPrincipal       int  `json:"perPrincipal" validate:"min=0"`
	Global             int  `json:"global" validate:"min=0"`
	MaxCallsPerSession int  `json:"maxCallsPerSession" validate:"min=0"`
	RepeatFailureLimit int  `json:"repeatFailureLimit" validate:"min=0,max=100"`
	LoopGuard          bool `json:"loopGuard"`
}

// NotifyDTO is the API representation of an approval notification channel.
type NotifyDTO struct {
	ID        string   `json:"id,omitempty"`
	Type      string   `json:"type"`
	URLEnv    string   `json:"urlEnv,omitempty"`
	URL       string   `json:"url,omitempty"`
	HasURL    bool     `json:"hasUrl,omitempty"`
	SecretEnv string   `json:"secretEnv,omitempty"`
	Secret    string   `json:"secret,omitempty"`
	HasSecret bool     `json:"hasSecret,omitempty"`
	ChatID    string   `json:"chatId,omitempty"`
	Events    []string `json:"events,omitempty"`
}
