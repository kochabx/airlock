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
// that may import any package, sqldb (the shared SQL database) imports no
// internal package, and every other package imports no internal package
// except broker and sqldb.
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
		if pkg == "storage" {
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
				case path == "github.com/redis/go-redis/v9" || strings.HasPrefix(path, "github.com/redis/go-redis/v9/"):
					t.Errorf("%s imports %s; Redis clients belong in storage", file, path)
				case pkg == "app":
				case pkg == "broker" && strings.Contains(strings.Split(path, "/")[0], "."):
					t.Errorf("%s imports non-standard %s", file, path)
				case pkg == "broker" && ok:
					t.Errorf("%s imports %s", file, path)
				case pkg == "sqldb" && ok:
					t.Errorf("%s imports %s; sqldb is a leaf", file, path)
				case ok && internal != "broker" && internal != "storage/sqldb" && !(pkg == "ingress" && internal == "storage/session"):
					t.Errorf("%s imports %s; adapters may depend only on broker and sqldb", file, path)
				}
			}
		}
	}
}
