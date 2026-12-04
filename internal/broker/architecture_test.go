package broker

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestDependencyRule enforces docs/architecture.md (包与依赖):
// broker imports only the standard library, app is the composition root
// that may import any
// package, and every other package imports no internal package except broker.
func TestDependencyRule(t *testing.T) {
	entries, err := os.ReadDir("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pkg := entry.Name()
		if pkg == "app" {
			continue
		}
		files, err := filepath.Glob(filepath.Join("..", pkg, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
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
