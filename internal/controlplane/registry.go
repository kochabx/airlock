package controlplane

import (
	_ "embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/go-playground/validator/v10"
	"go.yaml.in/yaml/v3"
)

// The tool catalog is read-only: it lists MCP server templates a team can
// onboard and describes the upstreams already running. Onboarding stays
// GitOps: the console turns a template into upstreams.yaml and exports.yaml
// snippets for a pull request; nothing in the catalog changes live
// configuration.

//go:embed registry.yaml
var builtinRegistry []byte

// Registry is the merged built-in and organisation onboarding registry.
type Registry struct {
	// Builtin false drops the built-in templates (registryFile only).
	Builtin *bool `json:"builtin"`
	// Templates are onboarding starting points, by id; an organisation
	// template replaces a built-in one with the same id.
	Templates []RegistryTemplate `json:"templates" validate:"max=500,dive"`
	// Upstreams describe running upstreams for the registry view.
	Upstreams map[string]RegistryUpstream `json:"upstreams" validate:"dive"`
}

// RegistryUpstream adds ownership to a running upstream.
type RegistryUpstream struct {
	Team        string `json:"team" validate:"max=128"`
	Category    string `json:"category" validate:"max=64"`
	Description string `json:"description" validate:"max=2000"`
}

// RegistryTemplate is one onboarding template.
type RegistryTemplate struct {
	ID          string `json:"id" validate:"required,max=64"`
	Title       string `json:"title" validate:"required,max=128"`
	Category    string `json:"category" validate:"max=64"`
	Protocol    string `json:"protocol" validate:"required,oneof=http stdio openapi"`
	Risk        string `json:"risk" validate:"required,oneof=low medium high critical"`
	Team        string `json:"team" validate:"max=128"`
	Description string `json:"description" validate:"max=4000"`
	Docs        string `json:"docs" validate:"max=512"`
	// Credentials name the variables the upstream's ${VAR} references need.
	Credentials []string `json:"credentials" validate:"max=32,dive,required,max=128"`
	// Roles that see the template; empty shows it to every signed-in user.
	Roles []string `json:"roles" validate:"dive,required"`
	// Upstream is one upstreams.yaml entry; Rules are exports.yaml rules
	// without their upstream, which the snippet fills in.
	Upstream map[string]any   `json:"upstream" validate:"required"`
	Rules    []map[string]any `json:"rules" validate:"max=32"`
	// Policy is an optional Rego snippet shown with the template.
	Policy string `json:"policy" validate:"max=16000"`
}

var registryID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// LoadRegistry merges the built-in templates with path (empty: built-ins
// only) and checks that every template's snippets are valid configuration.
func LoadRegistry(path string) (*Registry, error) {
	builtin, err := parseRegistry(builtinRegistry)
	if err != nil {
		return nil, fmt.Errorf("built-in registry: %w", err)
	}
	if path == "" {
		return builtin, nil
	}
	raw, err := readRooted(path)
	if err != nil {
		return nil, err
	}
	own, err := parseRegistry(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if own.Builtin != nil && !*own.Builtin {
		return own, nil
	}
	merged := &Registry{Upstreams: own.Upstreams, Templates: own.Templates}
	for _, t := range builtin.Templates {
		if !slices.ContainsFunc(own.Templates, func(o RegistryTemplate) bool { return o.ID == t.ID }) {
			merged.Templates = append(merged.Templates, t)
		}
	}
	slices.SortStableFunc(merged.Templates, func(a, b RegistryTemplate) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})
	return merged, nil
}

func parseRegistry(raw []byte) (*Registry, error) {
	var doc map[string]any
	if err := Decode(raw, &doc); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var c Registry
	if err := json.Unmarshal(encoded, &c, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	if err := validator.New(validator.WithRequiredStructEnabled()).Struct(c); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, t := range c.Templates {
		if !registryID.MatchString(t.ID) || seen[t.ID] {
			return nil, fmt.Errorf("template id %q is invalid or used twice", t.ID)
		}
		seen[t.ID] = true
		if err := t.check(); err != nil {
			return nil, fmt.Errorf("template %s: %w", t.ID, err)
		}
	}
	return &c, nil
}

// check decodes the snippets exactly as upstreams.yaml and exports.yaml
// would be decoded.
func (t RegistryTemplate) check() error {
	upstreams, rules, err := t.Snippets()
	if err != nil {
		return err
	}
	validate := validator.New(validator.WithRequiredStructEnabled())
	var u struct {
		Upstreams map[string]Upstream `json:"upstreams" validate:"required,dive"`
	}
	if err := Decode([]byte(upstreams), &u); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if err := validate.Struct(u); err != nil {
		return fmt.Errorf("upstream: %w", err)
	}
	if rules == "" {
		return nil
	}
	var r struct {
		Rules []Rule `json:"rules" validate:"dive"`
	}
	if err := Decode([]byte(rules), &r); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	if err := validate.Struct(r); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	return nil
}

// Snippets renders the template as an upstreams.yaml entry named after the
// template and as exports.yaml rules for that upstream.
func (t RegistryTemplate) Snippets() (upstreams, rules string, err error) {
	if t.Upstream == nil {
		return "", "", errors.New("no upstream")
	}
	u, err := yaml.Marshal(map[string]any{"upstreams": map[string]any{t.ID: t.Upstream}})
	if err != nil {
		return "", "", err
	}
	if len(t.Rules) == 0 {
		return string(u), "", nil
	}
	list := make([]map[string]any, len(t.Rules))
	for i, rule := range t.Rules {
		r := map[string]any{"upstream": t.ID}
		for k, v := range rule {
			if k != "upstream" {
				r[k] = v
			}
		}
		list[i] = r
	}
	r, err := yaml.Marshal(map[string]any{"rules": list})
	if err != nil {
		return "", "", err
	}
	return string(u), string(r), nil
}
