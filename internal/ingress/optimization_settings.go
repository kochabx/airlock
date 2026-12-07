package ingress

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"sync/atomic"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/kochabx/airlock/internal/broker"
)

// DefaultArtifactThreshold is the result size above which artifact mode
// replaces a result with a preview and an artifact_id.
const DefaultArtifactThreshold = 6 << 10

// OptimizationSettings shape what agents see and receive. The zero value
// lists tools as they are and returns results inline.
type OptimizationSettings struct {
	// CompactDescriptions shortens listed tool descriptions and schemas.
	CompactDescriptions bool
	// Artifacts replaces results larger than ArtifactThreshold bytes with a
	// preview read further through gateway.query_artifact.
	Artifacts         bool
	ArtifactThreshold int
	Composites        []broker.Composite
	// Projection and MaxItems are per-tool result shaping from the exports.
	Projection map[string][]string
	MaxItems   map[string]int

	// Derived by ConfigureOptimization: resolved composite input schemas
	// and a digest of the settings for artifact versions.
	compositeSchemas map[string]*jsonschema.Resolved
	version          string
}

type optimizationState struct {
	current atomic.Pointer[OptimizationSettings]
}

// ConfigureOptimization publishes immutable settings before a directory Sync.
// A composite whose input schema does not resolve is refused when called.
func (s *Server) ConfigureOptimization(settings OptimizationSettings) {
	settings.compositeSchemas = make(map[string]*jsonschema.Resolved, len(settings.Composites))
	for _, plan := range settings.Composites {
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

func (s *Server) artifactThreshold() int {
	if t := s.settings().ArtifactThreshold; t > 0 {
		return t
	}
	return DefaultArtifactThreshold
}

func (s *Server) compositePlans() []broker.Composite { return s.settings().Composites }

func (s *Server) projectionFields(name string) []string { return s.settings().Projection[name] }

func (s *Server) arrayLimit(name string) int { return s.settings().MaxItems[name] }

// sessionScoped reports whether calls need a session principal even over
// stdio: search activations and artifacts are kept per session.
func (s *Server) sessionScoped() bool { return s.Search != nil || s.artifactsEnabled() }
