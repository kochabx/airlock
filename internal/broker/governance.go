package broker

import (
	"encoding/json/jsontext"
	"errors"
	"time"
)

// Governance setting keys stored in airlock_settings.
const (
	SettingEgress      = "egress"
	SettingEnvironment = "environment"
	SettingLimits      = "limits"
	SettingNotify      = "notify"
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
	Environment string            `json:"environment"`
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
	UpdatedBy string    `json:"updatedBy,omitempty"`
	UpdatedAt time.Time `json:"updatedAt,omitzero"`
}

type EgressPreviewRequest struct {
	Text string `json:"text"`
}

type EgressPreviewResult struct {
	Scrubbed string `json:"scrubbed"`
	Changed  bool   `json:"changed"`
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
