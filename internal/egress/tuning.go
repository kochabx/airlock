package egress

import (
	"fmt"
	"regexp"
)

// CustomRule is an operator-defined redaction pattern, for internal token
// formats the built-in rules do not know. Profile is the lowest redaction
// profile that applies it (standard by default).
type CustomRule struct {
	Name    string
	Pattern string
	Profile string
	Replace string
}

// Tuning adds operator rules and high-entropy exemptions to the built-in
// redaction.
type Tuning struct {
	rules []rule
	allow map[string]bool
}

// NewTuning compiles custom rules and the extra allowKeys (field names whose
// values are never treated as high-entropy secrets).
func NewTuning(custom []CustomRule, allowKeys []string) (*Tuning, error) {
	t := &Tuning{allow: map[string]bool{}}
	for _, key := range append(append([]string{}, defaultAllowKeys...), allowKeys...) {
		t.allow[normalizeKey(key)] = true
	}
	for _, c := range custom {
		pattern, err := regexp.Compile(c.Pattern)
		if err != nil {
			return nil, fmt.Errorf("egress rule %q: %w", c.Name, err)
		}
		if pattern.MatchString("") {
			return nil, fmt.Errorf("egress rule %q matches the empty string", c.Name)
		}
		level, ok := profileLevels[c.Profile]
		if !ok {
			return nil, fmt.Errorf("egress rule %q: unknown profile %q", c.Name, c.Profile)
		}
		t.rules = append(t.rules, rule{
			name:     "custom:" + c.Name,
			pattern:  pattern,
			minLevel: level,
			replace:  c.Replace,
		})
	}
	return t, nil
}

var defaultTuning, _ = NewTuning(nil, nil)

func (t *Tuning) allowed(key string) bool {
	if t == nil {
		t = defaultTuning
	}
	return t.allow[normalizeKey(key)]
}

func (t *Tuning) extra() []rule {
	if t == nil {
		return nil
	}
	return t.rules
}
