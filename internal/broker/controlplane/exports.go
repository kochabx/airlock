package controlplane

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"time"
)

var (
	ErrExportNotFound = errors.New("dynamic export not found")
	ErrExportConflict = errors.New("dynamic export version conflict")
	ErrExportInvalid  = errors.New("dynamic export configuration invalid")
	ErrExportDisabled = errors.New("dynamic exports store is not configured")
)

type ExportKind string

const (
	ExportKindTool     ExportKind = "tool"
	ExportKindRule     ExportKind = "rule"
	ExportKindResource ExportKind = "resource"
	ExportKindPrompt   ExportKind = "prompt"
)

func ValidExportKind(k ExportKind) bool {
	switch k {
	case ExportKindTool, ExportKindRule, ExportKindResource, ExportKindPrompt:
		return true
	default:
		return false
	}
}

type ExportRecord struct {
	Kind      ExportKind     `json:"kind"`
	ID        string         `json:"id"`
	Priority  int64          `json:"priority"`
	Enabled   bool           `json:"enabled"`
	Spec      jsontext.Value `json:"spec"`
	Version   int64          `json:"version"`
	CreatedBy string         `json:"createdBy,omitempty"`
	UpdatedBy string         `json:"updatedBy,omitempty"`
	CreatedAt time.Time      `json:"createdAt"`
	UpdatedAt time.Time      `json:"updatedAt"`
}

type ExportPreviewItem struct {
	ExposedName string `json:"exposedName"`
	Upstream    string `json:"upstream"`
	Downstream  string `json:"downstream"`
	Access      string `json:"access"`
	Source      string `json:"source"`
	ReviewState string `json:"reviewState"`
	ShadowedBy  string `json:"shadowedBy,omitempty"`
}

type ExportPreviewResult struct {
	Matched  []ExportPreviewItem `json:"matched"`
	Warnings []string            `json:"warnings,omitempty"`
}

type ExportBatchPutItem struct {
	Record          ExportRecord
	ExpectedVersion int64
}

type ExportsStore interface {
	List(ctx context.Context, kind ExportKind) ([]ExportRecord, error)
	Get(ctx context.Context, kind ExportKind, id string) (ExportRecord, error)
	Put(ctx context.Context, rec ExportRecord, actor string, expectedVersion int64) (ExportRecord, error)
	BatchPut(ctx context.Context, items []ExportBatchPutItem, actor string) ([]ExportRecord, error)
	ReplaceAll(ctx context.Context, records []ExportRecord, actor string) error
	Delete(ctx context.Context, kind ExportKind, id string, expectedVersion int64) error
	ReorderRules(ctx context.Context, ids []string, actor string) error
	Revision(ctx context.Context) (string, error)
	GetMeta(ctx context.Context, key string) (string, bool, error)
	SetMetaOnce(ctx context.Context, key, value string) (bool, error)
}

// ExportToolBatchItem represents one tool entry in a batch upsert request.
type ExportToolBatchItem struct {
	Name    string         `json:"name"`
	Enabled *bool          `json:"enabled"`
	Version int64          `json:"version"`
	Spec    jsontext.Value `json:"spec"`
}
