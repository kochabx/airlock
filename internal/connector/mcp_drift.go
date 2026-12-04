package connector

import (
	"context"
	"encoding/json/v2"
	"errors"
	"reflect"
	"time"

	"airlock/internal/broker"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Descriptor pins: fingerprint verification, background sweeps and the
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
// against a current pin pauses the server; marks raised against older pins
// (the lock has moved on since) are stale and cleared.
func (s *MCP) AdoptDrift(ctx context.Context) error {
	if s.Drift == nil {
		return nil
	}
	marks, err := s.Drift.Marks(ctx, s.Name)
	if err != nil {
		return err
	}
	pins := s.currentPins()
	stale := len(marks) > 0
	for _, mark := range marks {
		if pins[mark.Tool] != "" && pins[mark.Tool] == mark.Expected {
			s.paused.Store(mark.Tool, true)
			s.PauseUpstream()
			stale = false
		}
	}
	if stale {
		return s.Drift.Clear(ctx, s.Name)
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
	_, err, _ := s.checks.Do("verify", func() (any, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), controlTimeout)
		defer cancel()
		if _, err := s.schemaHashes(ctx, session); err != nil {
			return nil, err
		}
		s.verified.Store(time.Now().UnixNano())
		return nil, nil
	})
	return err
}

// sweep re-checks pins in the background so drift is caught even when no
// call arrives and the downstream sends no list_changed notification.
func (s *MCP) sweep() {
	interval := s.checkInterval() * 2
	if interval <= 0 {
		interval = 2 * defaultSchemaCheck
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			if len(s.currentPins()) == 0 {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), controlTimeout)
			if session, err := s.connect(ctx); err == nil {
				if err := s.verify(ctx, session, true); err != nil && s.Logger != nil {
					s.Logger.Warn("background schema check failed", "upstream", s.Name, "error", err)
				}
			}
			cancel()
		}
	}
}

var ErrSchemaDrift = errors.New("downstream tool schema changed")

// SchemaHashes returns the full-descriptor fingerprint of every pinned tool.
func (s *MCP) SchemaHashes(ctx context.Context) (map[string]string, error) {
	session, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	return s.schemaHashes(ctx, session)
}

// schemaHashes fingerprints name, description, annotations and both schemas of
// each pinned tool, and pauses any tool whose fingerprint no longer matches.
func (s *MCP) schemaHashes(ctx context.Context, session *mcp.ClientSession) (map[string]string, error) {
	hashes := map[string]string{}
	pins := s.currentPins()
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			if s.broken(err) {
				s.invalidate(session, err)
			}
			return nil, err
		}
		if pins[tool.Name] == "" {
			continue
		}
		descriptor, err := Describe(tool)
		if err != nil {
			return nil, err
		}
		if hashes[tool.Name], err = broker.Fingerprint(descriptor); err != nil {
			return nil, err
		}
	}
	for tool, expected := range pins {
		if hashes[tool] != expected {
			s.PauseUpstream()
			if _, already := s.paused.LoadOrStore(tool, true); !already {
				if s.OnDrift != nil {
					s.OnDrift(tool, expected, hashes[tool])
				}
				if s.Drift != nil {
					_ = s.Drift.Report(
						ctx,
						DriftMark{Upstream: s.Name, Tool: tool, Expected: expected, Actual: hashes[tool]},
					)
				}
			}
		}
	}
	return hashes, nil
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
			s.invalidate(session, err)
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
