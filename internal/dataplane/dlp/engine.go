package dlp

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

type Engine struct {
	rules          []compiledRule
	ruleStatuses   []RuleStatus
	nodes          []NodeInspector
	prefilter      automaton
	profiles       map[string]Profile
	defaultProfile string
	depth          int
	entropy        EntropyConfig
	allow          compiledAllowlist
	disabled       map[string]bool
	lookahead      int
	holdDocument   bool
	scopedRules    bool
	keywordBytes   int
}

var defaultEngine = func() *Engine {
	e, err := Compile(Config{})
	if err != nil {
		panic(err)
	}
	return e
}()

// DefaultEngine returns the compiled snapshot of the embedded rules.
func DefaultEngine() *Engine { return defaultEngine }

var safeID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func Compile(c Config, nodes ...NodeInspector) (*Engine, error) {
	if len(c.CustomRules) > 256 || len(c.Profiles) > 256 {
		return nil, fmt.Errorf("too many DLP rules or profiles")
	}

	e := &Engine{
		nodes: append([]NodeInspector{kubernetes{}}, nodes...), profiles: BuiltinProfiles(),
		defaultProfile: c.DefaultProfile, depth: c.MaxDecodeDepth, entropy: c.Entropy,
		disabled: make(map[string]bool), lookahead: 1024,
	}
	if e.depth == 0 {
		e.depth = 2
	}
	if e.depth < 1 || e.depth > 2 {
		return nil, fmt.Errorf("maxDecodeDepth must be 1 or 2")
	}
	if e.defaultProfile == "" {
		e.defaultProfile = "standard"
	}
	if err := e.compileProfiles(c.Profiles); err != nil {
		return nil, err
	}
	if !e.HasProfile(e.defaultProfile) {
		return nil, fmt.Errorf("unknown default DLP profile")
	}
	if e.entropy.MinLength == 0 {
		e.entropy.MinLength = 20
	}
	if e.entropy.MinEffectiveBits == 0 {
		e.entropy.MinEffectiveBits = 64
	}
	if e.entropy.HexThreshold == 0 {
		e.entropy.HexThreshold = 3
	}
	if e.entropy.Base64Threshold == 0 {
		e.entropy.Base64Threshold = 4.5
	}
	if e.entropy.MinLength < 1 || e.entropy.MinEffectiveBits < 0 ||
		e.entropy.HexThreshold < 0 || e.entropy.HexThreshold > 4 ||
		e.entropy.Base64Threshold < 0 || e.entropy.Base64Threshold > 6 {
		return nil, fmt.Errorf("invalid DLP entropy settings")
	}
	var err error
	e.allow, err = compileAllowlist(c.Allowlist)
	if err != nil {
		return nil, err
	}
	for _, id := range c.DisabledRules {
		e.disabled[id] = true
	}
	definitions, err := builtins()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	add := func(d ruleDefinition, source SourceKind, allow Allowlist) error {
		if len(d.Regex) > 4096 || len(d.Keywords) > 32 ||
			!safeID.MatchString(d.ID) || !safeID.MatchString(d.InfoType) ||
			seen[d.ID] || !(d.Confidence > 0 && d.Confidence <= 1) {
			return fmt.Errorf("invalid or duplicate DLP rule")
		}
		seen[d.ID] = true
		re, err := regexp.Compile(d.Regex)
		if err != nil || re.MatchString("") || d.Capture > re.NumSubexp() {
			return fmt.Errorf("invalid pattern for DLP rule %s", d.ID)
		}
		validate := validators[d.Validator]
		if d.Validator != "" && validate == nil {
			return fmt.Errorf("unknown validator for DLP rule %s", d.ID)
		}
		compiled, err := compileAllowlist(allow)
		if err != nil {
			return err
		}
		d.Keywords = append([]string(nil), d.Keywords...)
		for _, word := range d.Keywords {
			if word == "" || len(word) > 128 {
				return fmt.Errorf("invalid keyword for DLP rule %s", d.ID)
			}
			e.keywordBytes += len(word)
			if e.keywordBytes > 16384 {
				return fmt.Errorf("DLP keyword budget exceeded")
			}
			e.lookahead = max(e.lookahead, len(word))
		}
		if len(compiled.keys)+len(compiled.paths) > 0 {
			e.scopedRules = true
		}
		enabled := !e.disabled[d.ID]
		origin := "builtin"
		if source == SourceCustomRule {
			origin = "custom"
		}
		e.ruleStatuses = append(e.ruleStatuses, RuleStatus{
			ID: d.ID, InfoType: d.InfoType, Source: origin, Enabled: enabled,
			Pattern: d.Regex, Confidence: d.Confidence, Keywords: d.Keywords,
			Validator: d.Validator, Capture: d.Capture, MinDigits: d.MinDigits,
		})
		if enabled {
			e.rules = append(e.rules, compiledRule{d, re, validate, source, compiled})
		}
		return nil
	}
	for _, d := range definitions {
		if err := add(d, SourceKnownFormat, Allowlist{}); err != nil {
			return nil, err
		}
	}
	for _, d := range c.CustomRules {
		definition := ruleDefinition{
			ID: d.ID, InfoType: d.InfoType, Regex: d.Pattern, Confidence: d.Confidence, Keywords: d.Keywords,
		}
		if err := add(definition, SourceCustomRule, d.Allowlist); err != nil {
			return nil, err
		}
		e.configureStreamRule(d.ID, d.Pattern)
	}
	sortRuleStatuses(e.ruleStatuses)
	e.prefilter = buildAutomaton(e.rules)
	return e, nil
}

func (e *Engine) compileProfiles(profiles map[string]Profile) error {
	for name, p := range profiles {
		if !safeID.MatchString(name) || !(p.MinConfidence >= 0 && p.MinConfidence <= 1) {
			return fmt.Errorf("invalid DLP profile")
		}
		actions := maps.Clone(e.profiles[name].Actions)
		if actions == nil {
			actions = make(map[string]Action)
		}
		maps.Copy(actions, p.Actions)
		p.Actions = actions
		p.compilePaths()
		for path := range p.PathActions {
			if !strings.HasPrefix(path, "$") || len(path) > 256 {
				return fmt.Errorf("invalid DLP action path")
			}
		}
		for _, action := range slices.Concat(slices.Collect(maps.Values(p.Actions)), slices.Collect(maps.Values(p.PathActions))) {
			switch action.Kind {
			case ActionRedact, ActionMask, ActionPseudonymize, ActionHash, ActionWithhold, ActionAudit:
			default:
				return fmt.Errorf("invalid DLP action")
			}
			if action.KeepHead < 0 || action.KeepTail < 0 ||
				action.MaskChar != 0 && !unicode.IsPrint(action.MaskChar) ||
				action.Tag != "" && !safeID.MatchString(action.Tag) {
				return fmt.Errorf("invalid DLP action parameters")
			}
		}
		e.profiles[name] = p
	}
	return nil
}

func (e *Engine) configureStreamRule(id, pattern string) {
	if e.disabled[id] {
		return
	}
	width, crossesLine := streamPattern(pattern)
	e.lookahead = max(e.lookahead, width)
	e.holdDocument = e.holdDocument || crossesLine
}

func (e *Engine) HasProfile(name string) bool {
	if name == "" {
		name = e.defaultProfile
	}
	_, ok := e.profiles[name]
	return ok
}

func (e *Engine) NeedsPseudonyms(options Options) bool {
	profile := e.profile(options)
	for _, action := range profile.PathActions {
		if action.Kind == ActionPseudonymize {
			return true
		}
	}
	for _, action := range profile.Actions {
		if action.Kind == ActionPseudonymize {
			return true
		}
	}
	return false
}

func (e *Engine) MaxLookahead() int { return e.lookahead }

func (e *Engine) profile(opts Options) Profile {
	if opts.Profile == "" {
		return e.profiles[e.defaultProfile]
	}
	return e.profiles[opts.Profile]
}

func (e *Engine) Inspect(text string) []Finding {
	return e.inspect(ScanContext{Text: text}, Options{})
}

func (e *Engine) inspect(ctx ScanContext, opts Options) []Finding {
	text := ctx.Text
	var inlineMask [4]uint64
	mask := inlineMask[:]
	if len(e.rules) > len(mask)*64 {
		mask = make([]uint64, (len(e.rules)+63)/64)
	}
	folded := folds{text: text}
	prefilterText := text
	if !isASCII(text) {
		prefilterText = folded.folded()
	}
	longest := e.prefilter.scan(prefilterText, mask)
	var findings []Finding
	if strings.ContainsAny(text, "=:") {
		scoped := e.scopedRules || len(e.allow.keys)+len(e.allow.paths)+len(e.profile(opts).paths) > 0
		var wantContainer func(string) bool
		if !scoped {
			wantContainer = func(key string) bool {
				tier, _ := classifyKey(key)
				if tier != 0 {
					return true
				}
				for _, field := range opts.Fields {
					if strings.EqualFold(field, key) {
						return true
					}
				}
				return false
			}
		}
		walkPairsFiltered(text, wantContainer, func(key string, start, end int, jsonUnquoted bool) {
			if scoped {
				ctx.fields = append(ctx.fields, fieldSpan{key, start, end})
			}
			findings = e.inspectField(findings, ctx.Path, key, text, start, end, jsonUnquoted, opts)
		})
	}
	for i, r := range e.rules {
		if r.MinDigits > longest || len(r.Keywords) > 0 && mask[i/64]&(1<<uint(i%64)) == 0 {
			continue
		}
		start := len(findings)
		findings = r.Inspect(&ctx, findings)
		if len(ctx.fields) > 0 && len(e.allow.keys) > 0 {
			keep := findings[:start]
			for _, finding := range findings[start:] {
				if _, key := ctx.fieldAt(finding.Start, finding.End); key != "" && e.allow.keys[normalized(key)] {
					continue
				}
				keep = append(keep, finding)
			}
			findings = keep
		}
	}
	if ctx.Key != "" {
		findings = e.inspectKey(findings, ctx.Path, ctx.Key, text, 0, len(text), false, opts)
	}
	return findings
}

func (e *Engine) inspectField(out []Finding, parent, key, text string, start, end int, jsonUnquoted bool, opts Options) []Finding {
	tier, info := classifyKey(key)
	if tier == 0 && len(opts.Fields) == 0 {
		return out
	}
	return e.inspectKeyClassified(out, childPath(parent, key), key, text, start, end, jsonUnquoted, opts, tier, info)
}

func (e *Engine) inspectKey(out []Finding, path, key, text string, start, end int, jsonUnquoted bool, opts Options) []Finding {
	tier, info := classifyKey(key)
	return e.inspectKeyClassified(out, path, key, text, start, end, jsonUnquoted, opts, tier, info)
}

func (e *Engine) inspectKeyClassified(out []Finding, path, key, text string, start, end int, jsonUnquoted bool, opts Options, tier int, info string) []Finding {
	value := text[start:end]
	if jsonUnquoted && (value == "null" || value == "true" || value == "false") {
		return out
	}
	for _, field := range opts.Fields {
		if strings.EqualFold(field, key) {
			tier = 1
			break
		}
	}
	if info == "" {
		info = "CREDENTIAL_SECRET"
	}
	if tier == 0 || start == end || isPlaceholder(value) || e.allow.allows(path, key, value) {
		return out
	}
	switch {
	case tier == 1 && !e.disabled["key.definite"]:
		return append(out, Finding{Start: start, End: end, Path: path, RuleID: "key.definite", InfoType: info, Confidence: .99, Source: SourceKeyDefinite, quoteJSON: jsonUnquoted})
	case tier == 2 && !e.disabled["key.entropy"] && e.entropy.high(value):
		return append(out, Finding{Start: start, End: end, Path: path, RuleID: "key.entropy", InfoType: info, Confidence: .80, Source: SourceKeyEntropy, quoteJSON: jsonUnquoted})
	default:
		return out
	}
}

func (e *Engine) Scan(text string, opts Options) (string, Report) {
	if !e.HasProfile(opts.Profile) {
		return "[redacted:withheld]", Report{Withheld: true}
	}
	return e.scanText(strings.ToValidUTF8(text, "�"), ScanContext{}, opts)
}

func (e *Engine) scanText(text string, ctx ScanContext, opts Options) (string, Report) {
	ctx.Text = text
	return e.transform(text, e.inspect(ctx, opts), opts, ctx.Key)
}
