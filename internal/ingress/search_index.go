package ingress

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"

	"airlock/internal/broker"
)

type indexedTool struct {
	binding                              broker.BindingMeta
	name, description, aliases, keywords string
}
type toolIndex struct{ entries []indexedTool }
type searchIndex struct{ current atomic.Pointer[toolIndex] }

func (s *Server) rebuildIndex(bindings []broker.BindingMeta) {
	index := &toolIndex{}
	for _, binding := range bindings {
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
	type candidate struct {
		entry *indexedTool
		score int
	}
	candidates := []candidate{}
	for i := range index.entries {
		entry := &index.entries[i]
		score, covered := 0, 0
		for _, term := range terms {
			matched := false
			for i, text := range []string{entry.name, entry.aliases, entry.keywords, entry.description} {
				if strings.Contains(text, term) {
					score += []int{8, 6, 4, 1}[i]
					matched = true
				}
			}
			if matched {
				covered++
			}
		}
		if covered == 0 {
			continue
		}
		score += covered * 100
		exact := strings.ToLower(strings.TrimSpace(query))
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
	for _, candidate := range candidates {
		b, err := s.current().Resolve(ctx, p, broker.KindTool, candidate.entry.binding.Name)
		if err != nil {
			continue
		}
		d := b.Exposed()
		hits = append(
			hits,
			searchHit{
				Name:        d.Name,
				Description: shortDescription(d.Description),
				InputSchema: compactSchema(d.InputSchema).(map[string]any),
				ReadOnly:    b.Access == broker.AccessRead,
				score:       candidate.score,
			},
		)
		if len(hits) == limit {
			break
		}
	}
	return hits
}
