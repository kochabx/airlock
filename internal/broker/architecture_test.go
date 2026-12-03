package broker

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestDependencyRule enforces docs/architecture-plan.md §2.2 and V2-3:
// internal/ holds exactly the planned packages, broker imports only the
// standard library, app is the composition root that may import any
// package, and every other package imports no internal package except broker.
func TestDependencyRule(t *testing.T) {
	planned := []string{"app", "approval", "audit", "broker", "canonicalizer", "capability", "connector", "controlplane", "egress", "ingress", "plugin", "policy", "secrets"}
	entries, err := os.ReadDir("..")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, e := range entries {
		if e.IsDir() {
			found = append(found, e.Name())
		}
	}
	if !slices.Equal(found, planned) {
		t.Fatalf("internal/ packages %v, plan says %v", found, planned)
	}
	for _, pkg := range planned {
		if pkg == "app" {
			continue
		}
		files, _ := filepath.Glob(filepath.Join("..", pkg, "*.go"))
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, spec := range parsed.Imports {
				path, _ := strconv.Unquote(spec.Path.Value)
				internal, ok := strings.CutPrefix(path, "airlock/internal/")
				switch {
				case pkg == "broker" && strings.Contains(strings.Split(path, "/")[0], "."):
					t.Errorf("%s imports non-standard %s", file, path)
				case pkg == "broker" && ok:
					t.Errorf("%s imports %s", file, path)
				case ok && internal != "broker":
					t.Errorf("%s imports %s; adapters may depend only on broker", file, path)
				}
			}
		}
	}
}
