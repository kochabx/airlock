package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"sync/atomic"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/kochabx/airlock/internal/broker/protocol"
)

// DefaultArtifactThreshold is the result size above which artifact mode
// replaces a result with a temporary result reference.
const DefaultArtifactThreshold = 32 << 10

// OptimizationSettings shape what agents see and receive. The zero value
// lists tools as they are and returns results inline.
type OptimizationSettings struct {
	// CompactDescriptions shortens listed tool descriptions and schemas.
	CompactDescriptions bool
	// Artifacts replaces results larger than ArtifactThreshold bytes with a
	// reference readable through read_artifact.
	Artifacts         bool
	ArtifactThreshold int
	// MaxResponseBytes overrides the default downstream response envelope limit.
	MaxResponseBytes int
	Composites       []protocol.Composite

	// Derived by ConfigureOptimization: resolved composite input schemas
	// and a digest of the settings for artifact versions.
	compositeSchemas map[string]*jsonschema.Resolved
	compositeByName  map[string]protocol.Composite
	version          string
}

type optimizationState struct {
	current atomic.Pointer[OptimizationSettings]
}

// ConfigureOptimization publishes immutable settings before a directory Sync.
// A composite whose input schema does not resolve is refused when called.
func (s *Server) ConfigureOptimization(settings OptimizationSettings) {
	settings.compositeSchemas = make(map[string]*jsonschema.Resolved, len(settings.Composites))
	settings.compositeByName = make(map[string]protocol.Composite, len(settings.Composites))
	for _, plan := range settings.Composites {
		settings.compositeByName[plan.Name] = plan
		if resolved, err := resolveSchema(plan.InputSchema); err == nil {
			settings.compositeSchemas[plan.Name] = resolved
		} else if s.logger != nil {
			s.logger.Warn("composite input schema invalid; the composite is refused", "composite", plan.Name, "error", err)
		}
	}
	raw, _ := json.Marshal(settings, json.Deterministic(true))
	sum := sha256.Sum256(raw)
	settings.version = hex.EncodeToString(sum[:])
	s.optimization.current.Store(&settings)
}

// ResolveSchema resolves schema for validation in tests.
func ResolveSchema(schema map[string]any) (*jsonschema.Resolved, error) { return resolveSchema(schema) }

func resolveSchema(schema map[string]any) (*jsonschema.Resolved, error) {
	raw, err := json.Marshal(schema)
	if err != nil {
		return nil, err
	}
	var parsed jsonschema.Schema
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	return parsed.Resolve(nil)
}

func (s *Server) settings() *OptimizationSettings {
	if settings := s.optimization.current.Load(); settings != nil {
		return settings
	}
	return &OptimizationSettings{}
}

func (s *Server) compactDescriptions() bool { return s.settings().CompactDescriptions }

func (s *Server) artifactsEnabled() bool { return s.settings().Artifacts }

func (s *OptimizationSettings) artifactThreshold() int {
	if t := s.ArtifactThreshold; t > 0 {
		return t
	}
	return DefaultArtifactThreshold
}

func (s *Server) compositePlans() []protocol.Composite { return s.settings().Composites }

// sessionScoped reports whether calls need a session principal even over
// stdio: search activations and artifacts are kept per session.
func (s *Server) sessionScoped() bool { return s.Search != nil || s.artifactsEnabled() }
