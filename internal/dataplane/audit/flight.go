package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/trace"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

const (
	// flightWindow is how much recent execution trace a snapshot keeps;
	// flightMaxBytes caps the in-memory trace.
	flightWindow    = 10 * time.Second
	flightMaxBytes  = 16 << 20
	flightMaxFiles  = 16
	flightDiskBytes = 128 << 20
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
	mu        sync.Mutex // guards last, stopped and writing.Go
	last      time.Time
	stopped   bool
	writing   sync.WaitGroup
	diskMu    sync.Mutex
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

// Stop waits for a snapshot being written and stops recording.
func (f *FlightRecorder) Stop() {
	f.mu.Lock()
	f.stopped = true // no writing.Go may start once Wait has begun
	f.mu.Unlock()
	f.writing.Wait()
	f.recorder.Stop()
}

// goWrite starts an off-path snapshot unless the recorder stopped.
func (f *FlightRecorder) goWrite(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopped {
		return
	}
	f.writing.Go(fn)
}

// claim takes the cooldown slot; only the lock-free check and the
// timestamp are serialized, never the disk write.
func (f *FlightRecorder) claim() (time.Time, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopped || time.Since(f.last) < f.cooldown {
		return time.Time{}, false
	}
	f.last = time.Now()
	return f.last, true
}

// Snapshot writes the recorded window to a file and returns its path ("" when
// still cooling down from the last one).
func (f *FlightRecorder) Snapshot(reason, traceID string) (string, error) {
	at, ok := f.claim()
	if !ok {
		return "", nil
	}
	return f.write(at, reason, traceID)
}

func (f *FlightRecorder) write(at time.Time, reason, traceID string) (string, error) {
	f.diskMu.Lock()
	defer f.diskMu.Unlock()
	path := filepath.Join(f.dir, fmt.Sprintf("airlock-%s-%s.trace", at.UTC().Format("20060102T150405Z"), safeTraceID(traceID)))
	// Write a temporary file and rename it: readers never see a partial
	// trace, and the final name is created exactly once.
	file, err := os.CreateTemp(f.dir, ".airlock-trace-*")
	if err != nil {
		return "", err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if _, err := f.recorder.WriteTo(file); err != nil {
		_ = file.Close()
		return "", err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	if _, err := os.Lstat(path); err == nil {
		return "", fmt.Errorf("flight recorder snapshot %s exists", path)
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	if err := pruneFlightSnapshots(f.dir, flightMaxFiles, flightDiskBytes); err != nil {
		return path, err
	}
	if f.logger != nil {
		f.logger.Warn("flight recorder snapshot written", "path", path, "reason", reason, "trace_id", traceID)
	}
	return path, nil
}

func pruneFlightSnapshots(dir string, maxFiles int, maxBytes int64) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type snapshot struct {
		name string
		size int64
	}
	var snapshots []snapshot
	var total int64
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasPrefix(entry.Name(), "airlock-") || !strings.HasSuffix(entry.Name(), ".trace") {
			continue
		}
		name := entry.Name()
		if len(name) < len("airlock-20060102T150405Z-a.trace") {
			continue
		}
		if _, err := time.Parse("20060102T150405Z", name[8:24]); err != nil || name[24] != '-' {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		snapshots = append(snapshots, snapshot{name, info.Size()})
		total += info.Size()
	}
	slices.SortFunc(snapshots, func(a, b snapshot) int { return strings.Compare(a.name, b.name) })
	for i, file := range snapshots {
		if len(snapshots)-i <= maxFiles && total <= maxBytes {
			break
		}
		if err := os.Remove(filepath.Join(dir, file.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		total -= file.size
	}
	return nil
}

// Middleware snapshots calls slower than the threshold or ending abnormally.
func (f *FlightRecorder) Middleware() broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			start := time.Now()
			result, err := next(ctx, call)
			elapsed, outcome := time.Since(start), broker.Outcome(result, err)
			reason := ""
			switch {
			case abnormal[outcome]:
				reason = "outcome " + outcome
			case f.threshold > 0 && elapsed > f.threshold:
				reason = fmt.Sprintf("latency %s", elapsed.Round(time.Millisecond))
			}
			// The snapshot is written off the request path.
			if at, ok := f.claimIf(reason); ok {
				traceID := call.TraceID
				f.goWrite(func() {
					if _, err := f.write(at, reason, traceID); err != nil && f.logger != nil {
						f.logger.Warn("flight recorder snapshot failed", "error", err)
					}
				})
			}
			return result, err
		}
	}
}

func (f *FlightRecorder) claimIf(reason string) (time.Time, bool) {
	if reason == "" {
		return time.Time{}, false
	}
	return f.claim()
}

// safeTraceID keeps a trace ID usable in a file name: no separators, no
// dot segments, bounded length.
func safeTraceID(id string) string {
	out := make([]byte, 0, min(len(id), 64))
	for i := 0; i < len(id) && len(out) < 64; i++ {
		c := id[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "unknown"
	}
	return string(out)
}
