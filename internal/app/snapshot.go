package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/reviews"
)

// Review snapshots carry approved downstream descriptors between
// environments (staging -> production) and into a fresh database (cold
// start, disaster recovery). A snapshot is a record of trust decisions, not
// configuration: exports.yaml says what may be exposed, the snapshot says
// which downstream contracts someone already reviewed.

// SnapshotKind identifies a review snapshot document.
const SnapshotKind = "airlock.toolReviewSnapshot"

// Snapshot is the approved review records of one environment.
type Snapshot struct {
	Kind     string          `json:"kind"`
	Version  int             `json:"version"`
	Exported time.Time       `json:"exported"`
	Reviews  []SnapshotEntry `json:"reviews"`
}

// SnapshotEntry is one approved descriptor and who approved it.
type SnapshotEntry struct {
	Upstream   string            `json:"upstream"`
	Tool       string            `json:"tool"`
	SHA256     string            `json:"sha256"`
	Descriptor broker.Descriptor `json:"descriptor"`
	DecidedBy  string            `json:"decidedBy,omitempty"`
	Decided    time.Time         `json:"decided,omitzero"`
}

// ExportSnapshot captures every approved descriptor.
func ExportSnapshot(ctx context.Context, store *reviews.Store) (Snapshot, error) {
	approved, err := store.Approved(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	out := Snapshot{Kind: SnapshotKind, Version: 1, Exported: time.Now().UTC(), Reviews: []SnapshotEntry{}}
	for _, r := range approved {
		out.Reviews = append(out.Reviews, SnapshotEntry{
			Upstream: r.Upstream, Tool: r.Tool, SHA256: r.SHA256, Descriptor: r.Descriptor,
			DecidedBy: r.DecidedBy, Decided: r.Decided,
		})
	}
	return out, nil
}

// ImportMode says what an import does with the snapshot's descriptors.
type ImportMode int

const (
	// ImportPlan only reports what would change.
	ImportPlan ImportMode = iota
	// ImportPending records them as pending, for review in the console.
	ImportPending
	// ImportApprove approves them: the operator reviewed the snapshot.
	ImportApprove
)

// ImportLine reports one snapshot entry: unchanged (already approved),
// new, replace (another version is approved now), rejected (this version
// was rejected here; approving overrides that), or no-rule (no exposure
// rule matches it here, so it is skipped).
type ImportLine struct {
	Upstream, Tool, SHA256, Action string
	AddedPending                   bool // Record inserted or reopened a pending review.
}

// ImportSnapshot applies a snapshot to store. Every descriptor's
// fingerprint is checked before any writes.
func ImportSnapshot(ctx context.Context, store *reviews.Store, snap Snapshot, rules []controlplane.Rule,
	mode ImportMode, reviewer string,
) ([]ImportLine, error) {
	if snap.Kind != SnapshotKind || snap.Version != 1 {
		return nil, fmt.Errorf("not a tool review snapshot (kind %q, version %d)", snap.Kind, snap.Version)
	}
	for _, e := range snap.Reviews {
		sum, err := broker.Fingerprint(e.Descriptor)
		if err != nil {
			return nil, err
		}
		if sum != e.SHA256 || e.Descriptor.Name != e.Tool {
			return nil, fmt.Errorf("%s/%s: descriptor does not match its fingerprint; the snapshot was edited", e.Upstream, e.Tool)
		}
	}
	approved, err := store.Approved(ctx)
	if err != nil {
		return nil, err
	}
	current := map[string]string{}
	for _, r := range approved {
		current[r.Upstream+"/"+r.Tool] = r.SHA256
	}
	var lines []ImportLine
	for _, e := range snap.Reviews {
		line := ImportLine{Upstream: e.Upstream, Tool: e.Tool, SHA256: e.SHA256}
		existing, err := store.Find(ctx, e.Upstream, e.Tool, e.SHA256)
		switch sha, ok := current[e.Upstream+"/"+e.Tool]; {
		case controlplane.MatchingRule(rules, e.Upstream, e.Tool) == 0:
			line.Action = "no-rule"
		case ok && sha == e.SHA256:
			line.Action = "unchanged"
		case err == nil && existing.State == broker.ReviewRejected:
			line.Action = "rejected"
		case ok:
			line.Action = "replace"
		default:
			line.Action = "new"
		}
		if err != nil && !errors.Is(err, broker.ErrReviewNotFound) {
			return nil, err
		}
		lines = append(lines, line)
		if mode == ImportPlan || line.Action == "unchanged" || line.Action == "no-rule" {
			continue
		}
		added, err := store.Record(ctx, e.Upstream, e.Descriptor, descriptorSignals(e.Descriptor))
		if err != nil {
			return lines, err
		}
		if mode != ImportApprove {
			lines[len(lines)-1].AddedPending = added
			continue
		}
		record, err := store.Find(ctx, e.Upstream, e.Tool, e.SHA256)
		if err != nil {
			return lines, err
		}
		if _, err := store.Approve(ctx, record.ID, reviewer); err != nil {
			return lines, fmt.Errorf("%s/%s: %w", e.Upstream, e.Tool, err)
		}
	}
	return lines, nil
}
