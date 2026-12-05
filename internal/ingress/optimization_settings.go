package ingress

import (
	"airlock/internal/broker"
	"sync/atomic"
)

type OptimizationSettings struct {
	MaxItems   map[string]int
	Enabled    bool
	Composites []broker.Composite
	Projection map[string][]string
}
type optimizationState struct {
	current atomic.Pointer[OptimizationSettings]
}

// ConfigureOptimization publishes immutable settings before a directory Sync.
func (s *Server) ConfigureOptimization(settings OptimizationSettings) {
	s.optimization.current.Store(&settings)
}
func (s *Server) optimizationEnabled() bool {
	if settings := s.optimization.current.Load(); settings != nil {
		return settings.Enabled
	}
	return s.Optimized
}
func (s *Server) compositePlans() []broker.Composite {
	if settings := s.optimization.current.Load(); settings != nil {
		if !settings.Enabled {
			return nil
		}
		return settings.Composites
	}
	return s.Composites
}
func (s *Server) projectionFields(name string) []string {
	if settings := s.optimization.current.Load(); settings != nil {
		return settings.Projection[name]
	}
	return s.Projection[name]
}

func (s *Server) arrayLimit(name string) int {
	if settings := s.optimization.current.Load(); settings != nil {
		return settings.MaxItems[name]
	}
	return 0
}
