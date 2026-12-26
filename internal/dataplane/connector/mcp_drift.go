package connector

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Descriptor pins: fingerprint verification, event-driven checks and the
// drift pause that stops calls to a tool whose schema changed.

// currentPins returns the pins in force.
func (s *MCP) currentPins() map[string]string {
	if p := s.pins.Load(); p != nil {
		return *p
	}
	return s.SchemaPins
}

// SetPins replaces the expected fingerprints (after a reviewed lock change)
// and clears pauses so the next call re-verifies against the new pins.
func (s *MCP) SetPins(pins map[string]string) {
	s.pinGeneration.Add(1)
	s.pins.Store(&pins)
	s.paused.Clear()
	s.upstreamPaused.Store(false)
	s.verified.Store(0)
}

// PauseUpstream stops every tool call to this server until SetPins.
func (s *MCP) PauseUpstream() { s.upstreamPaused.Store(true) }

// Paused reports whether the whole server is paused.
func (s *MCP) Paused() bool { return s.upstreamPaused.Load() }

// AdoptDrift applies the shared drift marks for this upstream: a mark raised
// against a current pin pauses the server. Marks raised against other pins
// are ignored but kept, since replicas on a different lock (a rolling
// upgrade) may still need them; only an explicit resume clears the store.
func (s *MCP) AdoptDrift(ctx context.Context) error {
	if s.Drift == nil {
		return nil
	}
	marks, err := s.Drift.Marks(ctx, s.Name)
	if err != nil {
		return err
	}
	pins := s.currentPins()
	for _, mark := range marks {
		if expected := pins[mark.Tool]; expected != "" && expected == mark.Expected {
			s.paused.Store(mark.Tool, true)
			s.PauseUpstream()
		}
	}
	return nil
}

// checkInterval is how long a successful pin check stays valid. A negative
// schema_check_seconds re-checks on every call.
func (s *MCP) checkInterval() time.Duration {
	switch seconds := s.Settings.SchemaCheckSeconds; {
	case seconds < 0:
		return 0
	case seconds == 0:
		return defaultSchemaCheck
	default:
		return time.Duration(seconds) * time.Second
	}
}

// verify re-fingerprints pinned tools when the last check is older than
// the interval. Concurrent callers share one tools/list round trip.
func (s *MCP) verify(ctx context.Context, session *mcp.ClientSession, force bool) error {
	if !force && s.checkInterval() > 0 && time.Since(time.Unix(0, s.verified.Load())) < s.checkInterval() {
		return nil
	}
	// The shared check outlives any one caller; each caller waits on its
	// own context.
	ch := s.checks.DoChan("verify", func() (any, error) {
		if !force && s.checkInterval() > 0 && time.Since(time.Unix(0, s.verified.Load())) < s.checkInterval() {
			return nil, nil
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), controlTimeout)
		defer cancel()
		if _, err := s.schemaHashes(ctx, session); err != nil {
			if errors.Is(err, errDriftReport) && s.scanCtx != nil {
				// Calls stop verifying once the upstream is paused, so hand
				// the retry of the shared mark to the scan loop.
				s.Rescan()
			}
			return nil, err
		}
		s.verified.Store(time.Now().UnixNano())
		return nil, nil
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case res := <-ch:
		return res.Err
	}
}

// errPinsChanged means the pins were replaced while a check read the
// downstream; its verdict is stale and the next call checks again.
var errPinsChanged = errors.New("schema pins changed during the check; retry")

var ErrSchemaDrift = errors.New("downstream tool schema changed")

// errDriftReport marks a scan that saw drift but could not publish it to
// the shared store; the scan loop retries it with backoff.
var errDriftReport = errors.New("report drift")

// SchemaHashes returns the full-descriptor fingerprint of every pinned tool.
func (s *MCP) SchemaHashes(ctx context.Context) (map[string]string, error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	return s.schemaHashes(ctx, session)
}

// Inventory lists the downstream's tools and fingerprints the pinned ones
// in one tools/list, pausing any whose fingerprint no longer matches.
func (s *MCP) Inventory(ctx context.Context) (names map[string]bool, hashes map[string]string, err error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, nil, err
	}
	hashes, descriptors, err := s.readTools(ctx, session, true)
	if err != nil {
		return nil, nil, err
	}
	names = make(map[string]bool, len(descriptors))
	for _, d := range descriptors {
		names[d.Name] = true
	}
	return names, hashes, nil
}

// schemaHashes fingerprints name, description, annotations and both schemas of
// each pinned tool, and pauses any tool whose fingerprint no longer matches.
func (s *MCP) schemaHashes(ctx context.Context, session *mcp.ClientSession) (map[string]string, error) {
	hashes, _, err := s.readTools(ctx, session, false)
	return hashes, err
}

func (s *MCP) readTools(ctx context.Context, session *mcp.ClientSession, collect bool) (map[string]string, []broker.Descriptor, error) {
	hashes := map[string]string{}
	generation := s.pinGeneration.Load()
	pins := s.currentPins()
	var all []broker.Descriptor
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			if s.broken(err) {
				s.invalidate(session, err)
			}
			return nil, nil, err
		}
		if pins[tool.Name] == "" && !collect {
			continue
		}
		descriptor, err := Describe(tool)
		if err != nil {
			return nil, nil, err
		}
		sum, err := broker.Fingerprint(descriptor)
		if err != nil {
			return nil, nil, err
		}
		if pins[tool.Name] != "" {
			hashes[tool.Name] = sum
		}
		if collect {
			all = append(all, descriptor)
		}
	}
	// Pins replaced during the read (a reviewed lock change) make this
	// verdict stale: pausing on it would undo the reviewer's SetPins.
	if s.pinGeneration.Load() != generation {
		return nil, nil, errPinsChanged
	}
	// The local pause and the operator alert happen once per tool; the shared
	// mark is published on every scan that still sees the drift, so a failed
	// publish is retried (with the scan backoff) instead of being lost.
	var reportErrs []error
	for tool, expected := range pins {
		if hashes[tool] == expected {
			continue
		}
		if err := s.MarkDrifted(ctx, tool, expected, hashes[tool]); err != nil {
			reportErrs = append(reportErrs, err)
		}
	}
	if err := errors.Join(reportErrs...); err != nil {
		return nil, nil, err
	}
	return hashes, all, nil
}

// MarkDrifted pauses the upstream for a drifted tool, fires OnDrift once
// (and triggers a catalog rescan when configured), and reports the drift mark.
func (s *MCP) MarkDrifted(ctx context.Context, tool, expected, actual string) error {
	s.PauseUpstream()
	if _, already := s.paused.LoadOrStore(tool, true); !already {
		if s.OnDrift != nil {
			s.OnDrift(tool, expected, actual)
		}
		if s.Discover != nil && s.scanCtx != nil {
			s.Rescan()
		}
	}
	if s.Drift != nil {
		mark := broker.DriftMark{Upstream: s.Name, Tool: tool, Expected: expected, Actual: actual}
		if err := s.Drift.Report(ctx, mark); err != nil {
			return fmt.Errorf("%w for %s: %w", errDriftReport, tool, err)
		}
	}
	return nil
}

// Describe converts a downstream MCP tool into a capability descriptor.
func Describe(tool *mcp.Tool) (broker.Descriptor, error) {
	d := broker.Descriptor{Name: tool.Name, Description: tool.Description}
	fields := map[*map[string]any]any{
		&d.Annotations:  tool.Annotations,
		&d.InputSchema:  tool.InputSchema,
		&d.OutputSchema: tool.OutputSchema,
	}
	for target, source := range fields {
		if source == nil || reflect.ValueOf(source).IsZero() {
			continue
		}
		raw, err := json.Marshal(source)
		if err != nil {
			return d, err
		}
		if err := json.Unmarshal(raw, target); err != nil {
			return d, err
		}
	}
	return d, nil
}

// Descriptors lists every downstream tool with its full descriptor.
func (s *MCP) Descriptors(ctx context.Context) ([]broker.Descriptor, error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	var out []broker.Descriptor
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			if s.broken(err) {
				s.invalidate(session, err)
			}
			return nil, err
		}
		d, err := Describe(tool)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// Fingerprints returns the current fingerprint of every downstream tool
// without pausing anything, so new pins can be checked before they apply.
func (s *MCP) Fingerprints(ctx context.Context) (map[string]string, error) {
	descriptors, err := s.Descriptors(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(descriptors))
	for _, d := range descriptors {
		if out[d.Name], err = broker.Fingerprint(d); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Pins returns the fingerprints currently enforced.
func (s *MCP) Pins() map[string]string { return s.currentPins() }
