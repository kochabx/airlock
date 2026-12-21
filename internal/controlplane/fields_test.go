package controlplane

import (
	"flag"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var updateConfigFields = flag.Bool("update", false, "update the configuration field registry golden file")

func TestConfigFieldsGolden(t *testing.T) {
	fields := ConfigFields()
	slices.SortFunc(fields, func(a, b FieldMeta) int { return strings.Compare(a.Path, b.Path) })
	var out strings.Builder
	for i, field := range fields {
		if i > 0 && field.Path == fields[i-1].Path {
			t.Fatalf("duplicate field %s", field.Path)
		}
		source := "file"
		if field.DB {
			source += ",db"
		}
		security := ""
		if field.Security {
			security = " security"
		}
		mode := "restart"
		if field.Hot {
			mode = "hot"
		}
		fmt.Fprintf(&out, "%s %s %s%s\n", field.Path, mode, source, security)
	}
	const path = "testdata/config_fields.golden"
	if *updateConfigFields {
		if err := os.WriteFile(path, []byte(out.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != out.String() {
		t.Fatal("configuration registry changed. Review tag changes and run go test ./internal/controlplane -run TestConfigFieldsGolden -update")
	}
}

func TestConfigFieldTags(t *testing.T) {
	type outer struct {
		Block struct {
			Hot  string `json:"hot"`
			Cold string `json:"cold"`
		} `json:"block" reload:"hot" source:"db" audit:"security"`
		New string `json:"new"`
	}
	n := describeType(reflect.TypeFor[outer](), FieldMeta{}, "")
	block := n.children[0]
	hot, cold := block.children[0], block.children[1]
	if !hot.Hot || !hot.DB || hot.Security || hot.auditPath != "block" ||
		!cold.Hot || !cold.DB || n.children[1].Hot || n.children[1].DB {
		t.Fatalf("incorrect field inheritance: hot=%+v cold=%+v default=%+v", hot, cold, n.children[1])
	}
	for _, tag := range []string{
		`json:"field" reload:"restart"`, `json:"field" reload:"presence"`, `json:"field" reload:""`, `json:"field" source:"yaml"`,
		`json:"field" audit:"private"`, `json:"-" audit:"security"`,
	} {
		t.Run(tag, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid tag accepted")
				}
			}()
			schema := reflect.StructOf([]reflect.StructField{{Name: "Field", Type: reflect.TypeFor[string](), Tag: reflect.StructTag(tag)}})
			describeType(schema, FieldMeta{}, "")
		})
	}
}

func TestConfigFieldPathsAndRunnerEnvironment(t *testing.T) {
	for _, field := range ConfigFields() {
		if strings.Contains(field.Path, ".ToolSpec") || strings.HasPrefix(field.Path, "egress.Config") {
			t.Fatalf("embedded Go field leaked into JSON path: %s", field.Path)
		}
	}
	t.Setenv("AIRLOCK_RUNNER_ENDPOINT", "https://runner.example")
	t.Setenv("AIRLOCK_RUNNER_TOKEN", "fixture")
	t.Setenv("AIRLOCK_EGRESS_DEFAULT_PROFILE", "strict")
	for _, cfg := range []Config{{}, {Runtime: &Runtime{Endpoint: "https://old.example"}}} {
		if err := applyEnvOverrides(&cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.Runtime == nil || cfg.Runtime.Endpoint != "https://runner.example" ||
			cfg.Runtime.Token.Env() != "AIRLOCK_RUNNER_TOKEN" || cfg.Egress.DefaultProfile != "strict" {
			t.Fatalf("unexpected config: runtime=%+v default profile=%q", cfg.Runtime, cfg.Egress.DefaultProfile)
		}
	}
}
