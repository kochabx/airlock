package dlp

import (
	"cmp"
	"maps"
	"slices"
)

type ActionKind string

const (
	ActionRedact       ActionKind = "redact"
	ActionMask         ActionKind = "mask"
	ActionPseudonymize ActionKind = "pseudonymize"
	ActionHash         ActionKind = "hash"
	ActionWithhold     ActionKind = "withhold"
	ActionAudit        ActionKind = "audit"
)

type Action struct {
	Kind     ActionKind `json:"kind"`
	Tag      string     `json:"tag,omitempty"`
	KeepHead int        `json:"keepHead,omitempty"`
	KeepTail int        `json:"keepTail,omitempty"`
	MaskChar rune       `json:"maskChar,omitempty"`
}

type Profile struct {
	MinConfidence float64           `json:"minConfidence"`
	Actions       map[string]Action `json:"actions"`
	PathActions   map[string]Action `json:"pathActions,omitempty"`
	paths         []string
}

// BuiltinProfiles returns the defaults used before applying configured overrides.
func BuiltinProfiles() map[string]Profile {
	standard := map[string]Action{
		"CREDENTIAL_SECRET": {Kind: ActionRedact, Tag: "secret"}, "CREDENTIAL_TOKEN": {Kind: ActionRedact, Tag: "token"},
		"PRIVATE_KEY": {Kind: ActionRedact, Tag: "secret"}, "CN_ID_CARD": {Kind: ActionRedact, Tag: "pii"},
		"BANK_CARD": {Kind: ActionRedact, Tag: "pii"}, "CN_MOBILE": {Kind: ActionMask, KeepHead: 3, KeepTail: 4},
	}
	strict := make(map[string]Action)
	maps.Copy(strict, standard)
	for _, k := range []string{"NET_HOST", "NET_IP", "PII_EMAIL"} {
		strict[k] = Action{Kind: ActionPseudonymize}
	}
	maximum := Profile{MinConfidence: .50, Actions: maps.Clone(strict)}
	return map[string]Profile{
		"standard": {MinConfidence: .75, Actions: standard},
		"strict":   {MinConfidence: .55, Actions: strict},
		"maximum":  maximum,
	}
}

func (p Profile) action(f Finding) (Action, bool) {
	if action, ok := p.pathAction(f.Path); ok {
		return action, true
	}
	if f.Confidence < p.MinConfidence {
		return Action{}, false
	}
	if action, ok := p.Actions[f.RuleID]; ok {
		return action, true
	}
	if action, ok := p.Actions[f.InfoType]; ok {
		return action, true
	}
	action, ok := p.Actions["*"]
	return action, ok
}

func (p *Profile) compilePaths() {
	p.PathActions = maps.Clone(p.PathActions)
	p.paths = slices.Sorted(maps.Keys(p.PathActions))
	slices.SortStableFunc(p.paths, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
}

func (p Profile) pathAction(path string) (Action, bool) {
	if path != "" {
		for _, pattern := range p.paths {
			if globPath(pattern, path) {
				return p.PathActions[pattern], true
			}
		}
	}
	return Action{}, false
}
