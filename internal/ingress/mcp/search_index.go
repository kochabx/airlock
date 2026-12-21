package mcp

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
)

type indexedTool struct {
	binding                              broker.BindingMeta
	composite                            *protocol.Composite
	name, description, aliases, keywords string
}
type toolIndex struct{ entries []indexedTool }
type searchIndex struct{ current atomic.Pointer[toolIndex] }

func (s *Server) rebuildIndex(bindings []broker.BindingMeta) {
	index := &toolIndex{}
	for _, binding := range bindings {
		if binding.Name == ReadArtifactTool {
			continue
		}
		index.entries = append(
			index.entries,
			indexedTool{
				binding:     binding,
				name:        strings.ToLower(binding.Name),
				description: strings.ToLower(binding.Description),
				aliases:     strings.ToLower(strings.Join(binding.Aliases, " ")),
				keywords:    strings.ToLower(strings.Join(binding.Keywords, " ")),
			},
		)
	}
	composites := s.compositePlans()
	for i := range composites {
		plan := &composites[i]
		index.entries = append(index.entries, indexedTool{
			binding:     broker.BindingMeta{Name: plan.Name, Description: plan.Description, Access: broker.AccessRead},
			composite:   plan,
			name:        strings.ToLower(plan.Name),
			description: strings.ToLower(plan.Description),
		})
	}
	s.index.current.Store(index)
}

func queryTerms(query string) []string {
	// Split identifiers and script boundaries while preserving Chinese phrases.
	var builder strings.Builder
	var previousHan bool
	for _, r := range strings.ToLower(query) {
		han := unicode.Is(unicode.Han, r)
		if builder.Len() > 0 && han != previousHan && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
			builder.WriteByte(' ')
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			builder.WriteRune(r)
		} else {
			builder.WriteByte(' ')
		}
		previousHan = han
	}
	terms := strings.Fields(builder.String())
	slices.Sort(terms)
	return slices.Compact(terms)
}

func (s *Server) indexedSearch(ctx context.Context, p broker.Principal, query string, limit int) []searchHit {
	index := s.index.current.Load()
	if index == nil {
		return nil
	}
	terms := queryTerms(query)
	exact := strings.ToLower(strings.TrimSpace(query))
	type candidate struct {
		entry *indexedTool
		score int
	}
	candidates := []candidate{}
	for i := range index.entries {
		entry := &index.entries[i]
		score, covered := 0, 0
		for _, term := range terms {
			part := searchTermScore(entry, term)
			if part > 0 {
				score += part
				covered++
			}
		}
		if covered == 0 {
			continue
		}
		score += covered * 100
		if entry.name == exact {
			score += 100000
		}
		for _, alias := range entry.binding.Aliases {
			if strings.EqualFold(strings.TrimSpace(alias), exact) {
				score += 50000
				break
			}
		}
		candidates = append(candidates, candidate{entry: entry, score: score})
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return strings.Compare(a.entry.name, b.entry.name)
	})
	hits := []searchHit{}
	compact := s.compactDescriptions()
	for _, candidate := range candidates {
		var hit searchHit
		if plan := candidate.entry.composite; plan != nil {
			if !s.compositeVisible(ctx, p, *plan) {
				continue
			}
			hit = searchHit{Name: plan.Name, Description: plan.Description, InputSchema: plan.InputSchema, ReadOnly: true}
		} else {
			b, err := s.current().Resolve(ctx, p, broker.KindTool, candidate.entry.binding.Name)
			if err != nil {
				continue
			}
			d := b.Exposed()
			hit = searchHit{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema, ReadOnly: b.Access == broker.AccessRead}
		}
		if compact {
			hit.Description = shortDescription(hit.Description)
			if schema, ok := compactSchema(hit.InputSchema).(map[string]any); ok {
				hit.InputSchema = schema
			}
		}
		hit.score = candidate.score
		hits = append(hits, hit)
		if len(hits) == limit {
			break
		}
	}
	return hits
}

func searchTermScore(entry *indexedTool, term string) int {
	score := 0
	if strings.Contains(entry.name, term) {
		score += 8
	}
	if strings.Contains(entry.aliases, term) {
		score += 6
	}
	if strings.Contains(entry.keywords, term) {
		score += 4
	}
	if strings.Contains(entry.description, term) {
		score++
	}
	return score
}
