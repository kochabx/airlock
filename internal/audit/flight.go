package audit

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/trace"
	"sync"
	"time"

	"airlock/internal/broker"
)

const (
	// flightWindow is how much recent execution trace a snapshot keeps;
	// flightMaxBytes caps the in-memory trace.
	flightWindow   = 10 * time.Second
	flightMaxBytes = 16 << 20
)

// FlightRecorder keeps the last few seconds of execution trace in memory
// and writes a snapshot when a call is unusually slow or ends abnormally,
// so latency spikes and incidents can be diagnosed after the fact.
type FlightRecorder struct {
	recorder  *trace.FlightRecorder
	dir       string
	threshold time.Duration
	cooldown  time.Duration
	logger    *slog.Logger
	mu        sync.Mutex
	last      time.Time
}

// abnormal outcomes always trigger a snapshot.
var abnormal = map[string]bool{
	broker.OutcomeError:         true,
	broker.OutcomeSchemaPaused:  true,
	broker.OutcomeLaunchUnknown: true,
	broker.OutcomeAuditFailed:   true,
}

// StartFlightRecorder starts recording. Snapshots go to dir as
// airlock-<time>-<trace>.trace, at most one per cooldown.
func StartFlightRecorder(dir string, threshold time.Duration, logger *slog.Logger) (*FlightRecorder, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	recorder := trace.NewFlightRecorder(trace.FlightRecorderConfig{MinAge: flightWindow, MaxBytes: flightMaxBytes})
	if err := recorder.Start(); err != nil {
		return nil, err
	}
	return &FlightRecorder{
		recorder:  recorder,
		dir:       dir,
		threshold: threshold,
		cooldown:  time.Minute,
		logger:    logger,
	}, nil
}

func (f *FlightRecorder) Stop() { f.recorder.Stop() }

// Snapshot writes the recorded window to a file and returns its path.
func (f *FlightRecorder) Snapshot(reason, traceID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.last) < f.cooldown {
		return "", nil
	}
	f.last = time.Now()
	path := filepath.Join(f.dir, fmt.Sprintf("airlock-%s-%s.trace", f.last.UTC().Format("20060102T150405Z"), traceID))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if _, err := f.recorder.WriteTo(file); err != nil {
		return "", err
	}
	f.logger.Warn("flight recorder snapshot written", "path", path, "reason", reason, "trace_id", traceID)
	return path, nil
}

// Middleware snapshots calls slower than the threshold or ending abnormally.
func (f *FlightRecorder) Middleware() broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			start := time.Now()
			result, err := next(ctx, call)
			elapsed, outcome := time.Since(start), broker.Outcome(result, err)
			switch {
			case abnormal[outcome]:
				_, _ = f.Snapshot("outcome "+outcome, call.TraceID)
			case f.threshold > 0 && elapsed > f.threshold:
				_, _ = f.Snapshot(fmt.Sprintf("latency %s", elapsed.Round(time.Millisecond)), call.TraceID)
			}
			return result, err
		}
	}
}
