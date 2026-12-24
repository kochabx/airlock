package dlp

import (
	"cmp"
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"slices"

	"go.yaml.in/yaml/v3"
)

//go:embed rules/*.yaml
var library embed.FS

type RuleStatus struct {
	ID         string   `json:"id"`
	InfoType   string   `json:"infoType"`
	Source     string   `json:"source"`
	Enabled    bool     `json:"enabled"`
	Pattern    string   `json:"pattern"`
	Confidence float64  `json:"confidence"`
	Keywords   []string `json:"keywords,omitempty"`
	Validator  string   `json:"validator,omitempty"`
	Capture    int      `json:"capture,omitempty"`
	MinDigits  int      `json:"minDigits,omitempty"`
}

// RuleStatuses returns a copy of the rule library configured in this snapshot.
func (e *Engine) RuleStatuses() []RuleStatus {
	rules := slices.Clone(e.ruleStatuses)
	for i := range rules {
		rules[i].Keywords = slices.Clone(rules[i].Keywords)
	}
	return rules
}

func sortRuleStatuses(rules []RuleStatus) {
	slices.SortFunc(rules, func(a, b RuleStatus) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.ID, b.ID))
	})
}

type ruleDefinition struct {
	MinDigits  int      `yaml:"minDigits"`
	ID         string   `yaml:"id"`
	InfoType   string   `yaml:"infoType"`
	Regex      string   `yaml:"regex"`
	Keywords   []string `yaml:"keywords"`
	Validator  string   `yaml:"validator"`
	Capture    int      `yaml:"capture"`
	Entity     string   `yaml:"entity"`
	Confidence float64  `yaml:"confidence"`
	Hotwords   []string `yaml:"hotwords"`
	Coldwords  []string `yaml:"coldwords"`
	Examples   struct {
		Positive []string `yaml:"positive"`
		Negative []string `yaml:"negative"`
	} `yaml:"examples"`
}

type compiledRule struct {
	ruleDefinition
	re       *regexp.Regexp
	validate func(string) bool
	source   SourceKind
	allow    compiledAllowlist
}

func builtins() ([]ruleDefinition, error) {
	files, err := fs.Glob(library, "rules/*.yaml")
	if err != nil {
		return nil, err
	}
	var all []ruleDefinition
	for _, file := range files {
		data, err := library.ReadFile(file)
		if err != nil {
			return nil, err
		}
		var definitions []ruleDefinition
		if err := yaml.Unmarshal(data, &definitions); err != nil {
			return nil, fmt.Errorf("load DLP rules %s: %w", file, err)
		}
		all = append(all, definitions...)
	}
	return all, nil
}

func (r compiledRule) ID() string { return r.ruleDefinition.ID }

func (r compiledRule) Inspect(ctx *ScanContext, out []Finding) []Finding {
	for _, m := range r.re.FindAllStringSubmatchIndex(ctx.Text, -1) {
		start, end := m[r.Capture*2], m[r.Capture*2+1]
		if start < 0 || end <= start {
			continue
		}
		value := ctx.Text[start:end]
		path, key := ctx.fieldAt(start, end)
		if r.validate != nil && !r.validate(value) || r.allow.allows(path, key, value) {
			continue
		}
		confidence := enhance(*ctx, start, end, r.Confidence, r.Hotwords, r.Coldwords)
		if ctx.Key != "" && confidence == r.Confidence {
			confidence = enhance(ScanContext{Text: ctx.Key}, 0, 0, r.Confidence, r.Hotwords, r.Coldwords)
		}
		out = append(out, Finding{Start: start, End: end, Path: path, RuleID: r.ID(), InfoType: r.InfoType, Entity: r.Entity, Confidence: confidence, Source: r.source})
	}
	return out
}
