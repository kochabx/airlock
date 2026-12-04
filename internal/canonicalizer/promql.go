package canonicalizer

import (
	"slices"
	"strings"
	"time"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql/parser"
)

// QueryFacts describe a PromQL or LogQL query by what makes queries
// expensive: how many series a selector can touch, how far back it reads
// and how deeply subqueries multiply the work. JSON names are the OPA
// input.facts.query contract.
type QueryFacts struct {
	Language    string         `json:"language"` // promql | logql
	MetricNames []string       `json:"metricNames"`
	Matchers    []QueryMatcher `json:"matchers"`
	Selectors   int            `json:"selectors"`
	// HasRequiredLabels: every selector matches on one of the required
	// labels (namespace, service, ...) with a value that narrows it.
	HasRequiredLabels bool `json:"hasRequiredLabels"`
	// MaxRangeSeconds is the largest range window or subquery range.
	MaxRangeSeconds int64 `json:"maxRangeSeconds"`
	SubqueryDepth   int   `json:"subqueryDepth"`
	// UnboundedRegex: some selector can match every series, such as
	// {__name__=~".*"} or {job=~".+"} with no other narrowing matcher.
	UnboundedRegex bool `json:"unboundedRegex"`
}

// QueryMatcher is one label matcher of a selector.
type QueryMatcher struct {
	Label string `json:"label"`
	Type  string `json:"type"` // = != =~ !~
	Value string `json:"value"`
}

// DefaultRequiredLabels narrow a query to one workload.
var DefaultRequiredLabels = []string{"namespace", "service", "job", "app"}

const maxQueryBytes = 16 << 10

var promParser = parser.NewParser(parser.Options{})

// PromQL canonicalizes one PromQL expression.
func PromQL(source string, required []string) (QueryFacts, error) {
	facts := newQueryFacts("promql")
	if len(source) > maxQueryBytes {
		return facts, illegal("query is longer than %d bytes", maxQueryBytes)
	}
	expr, err := promParser.ParseExpr(source)
	if err != nil {
		return facts, illegal("PromQL does not parse: %v", firstLine(err))
	}
	var selectors [][]*labels.Matcher
	var names []string
	parser.Inspect(expr, func(node parser.Node, path []parser.Node) error {
		switch n := node.(type) {
		case *parser.VectorSelector:
			selectors = append(selectors, n.LabelMatchers)
			names = append(names, n.Name)
		case *parser.MatrixSelector:
			facts.MaxRangeSeconds = max(facts.MaxRangeSeconds, int64(n.Range/time.Second))
		case *parser.SubqueryExpr:
			facts.MaxRangeSeconds = max(facts.MaxRangeSeconds, int64(n.Range/time.Second))
			depth := 1
			for _, parent := range path {
				if _, ok := parent.(*parser.SubqueryExpr); ok {
					depth++
				}
			}
			facts.SubqueryDepth = max(facts.SubqueryDepth, depth)
		}
		return nil
	})
	facts.addSelectors(selectors, names, required)
	return facts, nil
}

// LogQL canonicalizes one LogQL query. Stream selectors use PromQL matcher
// syntax; range windows are read from [...] outside quoted strings.
func LogQL(source string, required []string) (QueryFacts, error) {
	facts := newQueryFacts("logql")
	if len(source) > maxQueryBytes {
		return facts, illegal("query is longer than %d bytes", maxQueryBytes)
	}
	selectorTexts, ranges, err := scanLogQL(source)
	if err != nil {
		return facts, err
	}
	if len(selectorTexts) == 0 {
		return facts, illegal("LogQL needs a stream selector")
	}
	var selectors [][]*labels.Matcher
	for _, text := range selectorTexts {
		matchers, err := promParser.ParseMetricSelector(text)
		if err != nil {
			return facts, illegal("LogQL stream selector does not parse: %v", firstLine(err))
		}
		selectors = append(selectors, matchers)
	}
	for _, r := range ranges {
		window, _, subquery := strings.Cut(r, ":")
		d, err := model.ParseDuration(strings.TrimSpace(window))
		if err != nil {
			return facts, illegal("LogQL range [%s] does not parse", r)
		}
		facts.MaxRangeSeconds = max(facts.MaxRangeSeconds, int64(time.Duration(d)/time.Second))
		if subquery {
			facts.SubqueryDepth = max(facts.SubqueryDepth, 1)
		}
	}
	facts.addSelectors(selectors, make([]string, len(selectors)), required)
	return facts, nil
}

// scanLogQL returns the {...} selectors and [...] ranges outside quotes.
func scanLogQL(source string) (selectors, ranges []string, err error) {
	var quote rune
	start, depth := -1, 0
	rangeStart := -1
	escaped := false
	for i, r := range source {
		if quote != 0 {
			switch {
			case escaped:
				escaped = false
			case r == '\\' && quote != '`':
				escaped = true
			case r == quote:
				quote = 0
			}
			continue
		}
		switch r {
		case '"', '\'', '`':
			quote = r
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth == 0 {
				return nil, nil, illegal("LogQL has an unbalanced }")
			}
			if depth--; depth == 0 {
				selectors = append(selectors, source[start:i+1])
			}
		case '[':
			rangeStart = i
		case ']':
			if rangeStart < 0 {
				return nil, nil, illegal("LogQL has an unbalanced ]")
			}
			ranges = append(ranges, source[rangeStart+1:i])
			rangeStart = -1
		}
	}
	if quote != 0 || depth != 0 || rangeStart >= 0 {
		return nil, nil, illegal("LogQL has an unterminated quote, selector or range")
	}
	return selectors, ranges, nil
}

func newQueryFacts(language string) QueryFacts {
	return QueryFacts{Language: language, MetricNames: []string{}, Matchers: []QueryMatcher{}, HasRequiredLabels: true}
}

func (f *QueryFacts) addSelectors(selectors [][]*labels.Matcher, names []string, required []string) {
	if len(required) == 0 {
		required = DefaultRequiredLabels
	}
	f.Selectors = len(selectors)
	for i, matchers := range selectors {
		name := names[i]
		narrowed, scoped := false, false
		for _, m := range matchers {
			f.Matchers = append(f.Matchers, QueryMatcher{Label: m.Name, Type: m.Type.String(), Value: m.Value})
			narrows := narrowing(m)
			if m.Name == model.MetricNameLabel {
				if m.Type == labels.MatchEqual && m.Value != "" {
					name = m.Value
				} else if m.Type == labels.MatchRegexp && !narrows {
					f.UnboundedRegex = true // {__name__=~".*"}
				}
			}
			narrowed = narrowed || narrows
			scoped = scoped || narrows && slices.Contains(required, m.Name)
		}
		if name != "" && !slices.Contains(f.MetricNames, name) {
			f.MetricNames = append(f.MetricNames, name)
		}
		if name == "" && !narrowed {
			f.UnboundedRegex = true
		}
		if !scoped {
			f.HasRequiredLabels = false
		}
	}
	slices.Sort(f.MetricNames)
}

// narrowing reports whether a matcher restricts the series set: an equality
// with a value, or a regex that is not a match-everything pattern.
func narrowing(m *labels.Matcher) bool {
	switch m.Type {
	case labels.MatchEqual:
		return m.Value != ""
	case labels.MatchRegexp:
		return !broadRegex(m.Value)
	}
	return false // != and !~ only exclude
}

// broadRegex recognizes patterns that match (almost) everything.
func broadRegex(pattern string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return true
	}
	p = strings.Trim(p, "^$()")
	return slices.Contains([]string{".*", ".+", ".*?", ".+?", "(?s).*", "(?s).+", ".*.*", ".*|.+"}, p)
}
