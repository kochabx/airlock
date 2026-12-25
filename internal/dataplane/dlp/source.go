package dlp

import (
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

type sourceSpan struct{ start, end int }

// locateFindings maps preview findings back onto the original YAML or JSON
// scalar. A nested encoding is highlighted at the nearest source scalar.
func locateFindings(text string, report *Report) {
	needed := false
	for _, f := range report.Findings {
		needed = needed || f.Start < 0 && f.Path != ""
	}
	if !needed {
		return
	}
	var lines []int
	lines = append(lines, 0)
	for i := range len(text) {
		if text[i] == '\n' {
			lines = append(lines, i+1)
		}
	}
	spans := make(map[string]sourceSpan)
	ambiguous := make(map[string]bool)
	var visit func(*yaml.Node, string)
	visit = func(node *yaml.Node, path string) {
		switch node.Kind {
		case yaml.DocumentNode:
			for _, child := range node.Content {
				visit(child, path)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(node.Content); i += 2 {
				visit(node.Content[i+1], childPath(path, node.Content[i].Value))
			}
		case yaml.SequenceNode:
			for i, child := range node.Content {
				visit(child, path+"["+strconv.Itoa(i)+"]")
			}
		case yaml.ScalarNode:
			indexScalarSpan(node, path, text, lines, spans, ambiguous)
		case yaml.AliasNode: // The alias does not contain a scalar span at this source location.
		}
	}
	reader := yaml.NewDecoder(strings.NewReader(text))
	for {
		var doc yaml.Node
		if err := reader.Decode(&doc); err != nil {
			if !errors.Is(err, io.EOF) {
				return
			}
			break
		}
		visit(&doc, "$")
	}
	for i := range report.Findings {
		f := &report.Findings[i]
		if f.Start >= 0 {
			continue
		}
		for path := f.Path; path != ""; {
			if span, ok := spans[path]; ok && !ambiguous[path] {
				f.Start, f.End = span.start, span.end
				break
			}
			end := strings.LastIndexAny(path, ".[")
			if end < 0 {
				break
			}
			path = path[:end]
		}
	}
}

func indexScalarSpan(node *yaml.Node, path, text string, lines []int, spans map[string]sourceSpan, ambiguous map[string]bool) {
	if node.Line <= 0 || node.Line > len(lines) || node.Column <= 0 {
		return
	}
	at := lines[node.Line-1]
	for col := 1; col < node.Column && at < len(text); col++ {
		_, width := utf8.DecodeRuneInString(text[at:])
		at += width
	}
	if at >= len(text) {
		return
	}
	end := at
	if text[at] == '"' || text[at] == '\'' {
		quote := text[at]
		at++
		end = at
		for end < len(text) && text[end] != quote {
			if text[end] == '\\' && quote == '"' && end+1 < len(text) {
				end++
			}
			end++
		}
	} else if strings.HasPrefix(text[at:], node.Value) {
		end = at + len(node.Value)
	}
	if end > at {
		if _, ok := spans[path]; ok {
			ambiguous[path] = true
		}
		spans[path] = sourceSpan{at, end}
	}
}
