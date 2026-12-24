package protocol

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
)

type Composite struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Steps       []CompositeStep `json:"steps"`
	Output      any             `json:"output"`
}

type CompositeStep struct {
	ID        string         `json:"id"`
	Tool      string         `json:"tool"`
	DependsOn []string       `json:"dependsOn"`
	Arguments map[string]any `json:"arguments"`
}

// ValidateComposites rejects unsafe graphs before runtime publication.
var compositeName = regexp.MustCompile(`^gateway\.composite\.[A-Za-z0-9_.-]+$`)
var compositeStepName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

func ValidateComposites(plans []Composite, tools map[string]broker.AccessLevel) error {
	names := map[string]bool{}
	for _, plan := range plans {
		if err := validateCompositePlan(plan, tools, names); err != nil {
			return err
		}
	}
	return nil
}

func validateCompositePlan(plan Composite, tools map[string]broker.AccessLevel, names map[string]bool) error {
	if !compositeName.MatchString(plan.Name) || len(plan.Name) > 64 || names[plan.Name] ||
		len(plan.Steps) == 0 || len(plan.Steps) > 32 || plan.InputSchema["type"] != "object" {
		return fmt.Errorf("invalid composite %q", plan.Name)
	}
	names[plan.Name] = true
	steps := map[string]CompositeStep{}
	for _, step := range plan.Steps {
		if !compositeStepName.MatchString(step.ID) || steps[step.ID].ID != "" || tools[step.Tool] != broker.AccessRead {
			return fmt.Errorf("composite %q: invalid or non-read step %q", plan.Name, step.ID)
		}
		steps[step.ID] = step
	}
	if err := checkCompositeCycles(plan.Name, steps); err != nil {
		return err
	}
	for _, step := range plan.Steps {
		allowed := stepAncestors(step, steps)
		if err := validateCompositeRefs(step.Arguments, allowed); err != nil {
			return fmt.Errorf("composite %q step %q: %w", plan.Name, step.ID, err)
		}
	}
	allSteps := make(map[string]bool, len(steps))
	for id := range steps {
		allSteps[id] = true
	}
	return validateCompositeRefs(plan.Output, allSteps)
}

func checkCompositeCycles(planName string, steps map[string]CompositeStep) error {
	visiting, done := map[string]bool{}, map[string]bool{}
	var visit func(string) error
	visit = func(id string) error {
		step, ok := steps[id]
		if !ok {
			return fmt.Errorf("unknown dependency %q", id)
		}
		if visiting[id] {
			return fmt.Errorf("composite dependency cycle")
		}
		if done[id] {
			return nil
		}
		visiting[id] = true
		for _, dep := range step.DependsOn {
			if err := visit(dep); err != nil {
				return err
			}
		}
		visiting[id] = false
		done[id] = true
		return nil
	}
	for id := range steps {
		if err := visit(id); err != nil {
			return fmt.Errorf("composite %q: %w", planName, err)
		}
	}
	return nil
}

func stepAncestors(step CompositeStep, steps map[string]CompositeStep) map[string]bool {
	allowed := map[string]bool{}
	var add func(string)
	add = func(id string) {
		if allowed[id] {
			return
		}
		allowed[id] = true
		for _, dep := range steps[id].DependsOn {
			add(dep)
		}
	}
	for _, dep := range step.DependsOn {
		add(dep)
	}
	return allowed
}

func validateCompositeRefs(value any, allowed map[string]bool) error {
	switch value := value.(type) {
	case map[string]any:
		if ref, ok := value["$ref"].(string); ok && len(value) == 1 {
			if ref == "/input" || strings.HasPrefix(ref, "/input/") {
				return nil
			}
			parts := strings.Split(ref, "/")
			if !strings.HasPrefix(ref, "/steps/") || len(parts) < 3 || !allowed[parts[2]] {
				return fmt.Errorf("invalid or undeclared dependency reference %q", ref)
			}
			return nil
		}
		for _, item := range value {
			if err := validateCompositeRefs(item, allowed); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range value {
			if err := validateCompositeRefs(item, allowed); err != nil {
				return err
			}
		}
	}
	return nil
}
