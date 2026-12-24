package broker

import (
	"math"
	"time"
)

// AuditSummaryBucket holds aggregated audit metrics for a single time slice.
type AuditSummaryBucket struct {
	Requests        int   `json:"requests"`
	DLPFindings     int   `json:"dlpFindings"`
	EstimatedTokens int64 `json:"estimatedTokens"`
	AvgLatencyMs    *int  `json:"avgLatencyMs"`
}

// AuditSummary holds aggregated audit metrics over [Since, Until).
type AuditSummary struct {
	Window          string               `json:"window,omitempty"`
	Since           time.Time            `json:"since"`
	Until           time.Time            `json:"until"`
	Requests        int                  `json:"requests"`
	DLPFindings     int                  `json:"dlpFindings"`
	EstimatedTokens int64                `json:"estimatedTokens"`
	AvgLatencyMs    *int                 `json:"avgLatencyMs"`
	Buckets         []AuditSummaryBucket `json:"buckets"`
}

type summaryBucketState struct {
	requests        int
	dlpFindings     int
	estimatedTokens int64
	latencySum      int64
	latencyCount    int
}

// AuditSummaryAccumulator aggregates AuditEvent records into fixed time buckets.
type AuditSummaryAccumulator struct {
	since        time.Time
	until        time.Time
	span         time.Duration
	total        summaryBucketState
	buckets      []summaryBucketState
}

// NewAuditSummaryAccumulator creates an accumulator covering [since, until) split into buckets.
func NewAuditSummaryAccumulator(since, until time.Time, buckets int) *AuditSummaryAccumulator {
	if buckets < 1 {
		buckets = 1
	}
	return &AuditSummaryAccumulator{
		since:   since,
		until:   until,
		span:    until.Sub(since),
		buckets: make([]summaryBucketState, buckets),
	}
}

// Add incorporates event if its timestamp lies within [since, until).
func (a *AuditSummaryAccumulator) Add(event AuditEvent) {
	if event.Time.Before(a.since) || !event.Time.Before(a.until) {
		return
	}
	idx := 0
	if a.span > 0 && len(a.buckets) > 1 {
		raw := int(float64(event.Time.Sub(a.since)) / float64(a.span) * float64(len(a.buckets)))
		if raw >= len(a.buckets) {
			idx = len(a.buckets) - 1
		} else if raw > 0 {
			idx = raw
		}
	}

	dlpCount := 0
	for _, n := range event.DLPFindings {
		if n > 0 {
			dlpCount += n
		}
	}

	a.total.requests++
	a.total.dlpFindings += dlpCount
	b := &a.buckets[idx]
	b.requests++
	b.dlpFindings += dlpCount

	if event.DownstreamMS > 0 {
		a.total.latencySum += event.DownstreamMS
		a.total.latencyCount++
		b.latencySum += event.DownstreamMS
		b.latencyCount++
	}
	if event.EstimatedTokens > 0 {
		tokens := int64(event.EstimatedTokens)
		a.total.estimatedTokens += tokens
		b.estimatedTokens += tokens
	}
}

func avgLatencyPtr(sum int64, count int) *int {
	if count <= 0 {
		return nil
	}
	v := int(math.Round(float64(sum) / float64(count)))
	return &v
}

// Build finalizes the aggregated AuditSummary.
func (a *AuditSummaryAccumulator) Build() AuditSummary {
	outBuckets := make([]AuditSummaryBucket, len(a.buckets))
	for i, b := range a.buckets {
		outBuckets[i] = AuditSummaryBucket{
			Requests:        b.requests,
			DLPFindings:     b.dlpFindings,
			EstimatedTokens: b.estimatedTokens,
			AvgLatencyMs:    avgLatencyPtr(b.latencySum, b.latencyCount),
		}
	}
	return AuditSummary{
		Since:           a.since,
		Until:           a.until,
		Requests:        a.total.requests,
		DLPFindings:     a.total.dlpFindings,
		EstimatedTokens: a.total.estimatedTokens,
		AvgLatencyMs:    avgLatencyPtr(a.total.latencySum, a.total.latencyCount),
		Buckets:         outBuckets,
	}
}
