package controlplane

import (
	"context"
	"errors"
	"time"
)

var ErrSyncUnavailable = errors.New("shared sync epoch is unavailable")

type SyncState string

const (
	SyncSynced  SyncState = "synced"
	SyncPending SyncState = "pending"
	SyncRunning SyncState = "syncing"
	SyncFailed  SyncState = "failed"
)

// RevisionVector maps each source to its latest observed revision.
type RevisionVector map[string]string

type ReplicaSyncStatus struct {
	ReplicaID        string         `json:"replicaId"`
	State            SyncState      `json:"state"`
	ConfigVersion    string         `json:"configVersion,omitempty"`
	AppliedRevisions RevisionVector `json:"appliedRevisions"`
	AppliedEpoch     uint64         `json:"appliedEpoch,omitempty"`
	Reason           string         `json:"reason,omitempty"`
	StartedAt        *time.Time     `json:"startedAt,omitempty"`
	FinishedAt       *time.Time     `json:"finishedAt,omitempty"`
	UpdatedAt        time.Time      `json:"updatedAt"`
	LastError        string         `json:"lastError,omitempty"`
}

type SyncStatus struct {
	State            SyncState           `json:"state"`
	TotalReplicas    int                 `json:"totalReplicas"`
	SyncedReplicas   int                 `json:"syncedReplicas"`
	GenerationCount  int                 `json:"generationCount,omitempty"`
	FailedReplicas   int                 `json:"failedReplicas"`
	DesiredRevisions RevisionVector      `json:"desiredRevisions"`
	DesiredEpoch     uint64              `json:"desiredEpoch,omitempty"`
	LastError        string              `json:"lastError,omitempty"`
	Replicas         []ReplicaSyncStatus `json:"replicas,omitempty"`
}

type SyncStatusStore interface {
	Report(context.Context, ReplicaSyncStatus, time.Duration) error
	Remove(context.Context, string) error
	List(context.Context) ([]ReplicaSyncStatus, error)
	BumpEpoch(context.Context) (uint64, error)
	CurrentEpoch(context.Context) (uint64, error)
}
