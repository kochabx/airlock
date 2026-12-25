package broker

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestDependencyRule enforces docs/architecture.md (包与依赖) over every
// package under internal/ and cmd/:
//
//   - broker imports only the standard library; broker/* (domain models)
//     import only the standard library and broker.
//   - storage/sqldb is a leaf; storage/* adapters import only broker,
//     broker/* and other storage packages.
//   - app is the composition root and may import anything; cmd/ reaches
//     storage only through app.
//   - every other package imports only broker and broker/*; Redis clients
//     live only in storage.
//
// Tests may assemble real adapters, so _test.go files are exempt.
func TestDependencyRule(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{filepath.Join(repo, "internal"), filepath.Join(repo, "cmd")} {
		err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(repo, filepath.Dir(file))
			if err != nil {
				return err
			}
			pkg := filepath.ToSlash(rel)
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, spec := range parsed.Imports {
				path, _ := strconv.Unquote(spec.Path.Value)
				if reason := violation(pkg, path); reason != "" {
					t.Errorf("%s imports %s: %s", file, path, reason)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// violation explains why pkg (a path such as internal/approval or cmd)
// may not import path, or returns "".
func violation(pkg, path string) string {
	under := func(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
	target, internal := strings.CutPrefix(path, "github.com/kochabx/airlock/internal/")
	if !internal && strings.HasPrefix(path, "github.com/kochabx/airlock/") {
		target, internal = path, true // airlock/cmd and friends
	}
	external := !internal && strings.Contains(strings.Split(path, "/")[0], ".")
	switch {
	case pkg == "internal/dataplane/safeparse":
		if internal || (external && path != "go.yaml.in/yaml/v3") {
			return "safeparse is a leaf and may only import stdlib and go.yaml.in/yaml/v3"
		}
	case pkg == "internal/dataplane/dlp" && internal:
		if target == "dataplane/safeparse" {
			return ""
		}
		return "dlp is a leaf and cannot depend on gateway packages"
	case target == "dataplane/safeparse" && !under(pkg, "internal/broker") && pkg != "internal/storage/sqldb":
		return ""
	case target == "dataplane/dlp" && (pkg == "internal/controlplane" || pkg == "internal/broker/controlplane" || pkg == "internal/dataplane/egress"):
		return ""
	case under(path, "github.com/redis/go-redis/v9") && !under(pkg, "internal/storage"):
		return "Redis clients belong in internal/storage"
	case pkg == "internal/broker":
		if internal || external {
			return "broker imports only the standard library"
		}
	case under(pkg, "internal/broker"):
		if external || internal && !under(target, "broker") {
			return "domain packages import only the standard library and broker"
		}
	case pkg == "internal/storage/sqldb":
		if internal {
			return "sqldb is a leaf"
		}
	case under(pkg, "internal/storage"):
		if internal && !under(target, "broker") && !under(target, "storage") {
			return "storage adapters depend only on broker and storage"
		}
	case pkg == "internal/controlplane/manage":
		if internal && (under(target, "storage") || under(target, "ingress") || target == "app" || strings.HasPrefix(target, "airlock/cmd")) {
			return "controlplane/manage must not import storage, ingress, app, or cmd"
		}
	case under(pkg, "internal/ingress"):
		if internal && !under(target, "broker") && !under(target, "ingress") {
			return "ingress packages depend only on broker and ingress"
		}
	case under(pkg, "internal/app"):
	case under(pkg, "cmd"):
		if internal && under(target, "storage") {
			return "cmd reaches storage only through app"
		}
	default:
		if internal && !under(target, "broker") {
			return "packages depend only on broker; app wires adapters together"
		}
	}
	return ""
}

func TestDependencyRuleCases(t *testing.T) {
	for _, c := range []struct {
		pkg, path string
		bad       bool
	}{
		{"internal/broker", "github.com/kochabx/airlock/internal/broker/plans", true},
		{"internal/broker", "github.com/kochabx/airlock/internal/broker/iam", true},
		{"internal/broker", "github.com/x/y", true},
		{"internal/broker", "context", false},
		{"internal/broker/plans", "github.com/kochabx/airlock/internal/broker", false},
		{"internal/broker/plans", "github.com/kochabx/airlock/internal/broker/iam", false},
		{"internal/broker/plans", "github.com/kochabx/airlock/internal/dataplane/approval", true},
		{"internal/broker/iam", "github.com/kochabx/airlock/internal/broker", false},
		{"internal/broker/iam", "github.com/kochabx/airlock/internal/storage/sqlstore", true},
		{"internal/broker/controlplane", "github.com/kochabx/airlock/internal/broker", false},
		{"internal/broker/controlplane", "github.com/kochabx/airlock/internal/controlplane", true},
		{"internal/broker/protocol", "github.com/kochabx/airlock/internal/broker", false},
		{"internal/broker/protocol", "github.com/kochabx/airlock/internal/ingress/a2a", true},
		{"internal/storage/sqldb", "github.com/kochabx/airlock/internal/broker", true},
		{"internal/storage/sqlstore", "github.com/kochabx/airlock/internal/dataplane/approval", true},
		{"internal/storage/sqlstore", "github.com/kochabx/airlock/internal/storage/sqldb", false},
		{"internal/storage/redisstore", "github.com/redis/go-redis/v9", false},
		{"internal/controlplane/manage", "github.com/kochabx/airlock/internal/broker/controlplane", false},
		{"internal/controlplane/manage", "github.com/kochabx/airlock/internal/controlplane", false},
		{"internal/controlplane/manage", "github.com/kochabx/airlock/internal/storage/sqlstore", true},
		{"internal/controlplane/manage", "github.com/kochabx/airlock/internal/ingress", true},
		{"internal/controlplane/manage", "github.com/kochabx/airlock/internal/app", true},
		{"internal/ingress", "github.com/redis/go-redis/v9", true},
		{"internal/ingress", "github.com/kochabx/airlock/internal/storage/memstore", true},
		{"internal/ingress", "github.com/kochabx/airlock/internal/dataplane/approval", true},
		{"internal/ingress", "github.com/kochabx/airlock/internal/broker/plans", false},
		{"internal/ingress/admin", "github.com/kochabx/airlock/internal/ingress/httpserver", false},
		{"internal/ingress/admin", "github.com/kochabx/airlock/internal/storage/sqlstore", true},
		{"internal/app", "github.com/kochabx/airlock/internal/storage/sqlstore", false},
		{"internal/app/initwizard", "github.com/kochabx/airlock/internal/dataplane/connector", false},
		{"internal/app/policyops", "github.com/kochabx/airlock/internal/dataplane/policy", false},
		{"internal/app/preflight", "github.com/kochabx/airlock/internal/app", false},
		{"internal/app/cliops", "github.com/kochabx/airlock/internal/app", false},
		{"internal/dataplane/connector", "github.com/kochabx/airlock/internal/app/initwizard", true},
		{"internal/ingress/admin", "github.com/kochabx/airlock/internal/app/preflight", true},
		{"cmd", "github.com/kochabx/airlock/internal/storage/sqlstore", true},
		{"cmd", "github.com/kochabx/airlock/internal/app", false},
		{"internal/ingress/a2a", "github.com/kochabx/airlock/internal/broker", false},
		{"internal/ingress/a2a", "github.com/kochabx/airlock/internal/broker/protocol", false},
		{"internal/ingress/a2a", "github.com/kochabx/airlock/internal/dataplane/connector", true},
		{"internal/ingress/a2a", "github.com/kochabx/airlock/internal/storage/redisstore", true},
		{"internal/ingress/a2a", "github.com/redis/go-redis/v9", true},
		{"internal/dataplane/safeparse", "go.yaml.in/yaml/v3", false},
		{"internal/dataplane/safeparse", "github.com/kochabx/airlock/internal/broker", true},
		{"internal/dataplane/dlp", "github.com/kochabx/airlock/internal/dataplane/safeparse", false},
		{"internal/broker", "github.com/kochabx/airlock/internal/dataplane/safeparse", true},
		{"internal/ingress/llm", "github.com/kochabx/airlock/internal/broker", false},
		{"internal/ingress/llm", "github.com/kochabx/airlock/internal/broker/protocol", false},
		{"internal/ingress/llm", "github.com/kochabx/airlock/internal/dataplane/connector", true},
		{"internal/ingress/llm", "github.com/kochabx/airlock/internal/storage/redisstore", true},
		{"internal/ingress/llm", "github.com/redis/go-redis/v9", true},
		{"internal/controlplane/oauth", "github.com/kochabx/airlock/internal/broker/iam", false},
		{"internal/controlplane/plugin", "github.com/kochabx/airlock/internal/broker", false},
	} {
		if got := violation(c.pkg, c.path) != ""; got != c.bad {
			t.Errorf("%s -> %s: violation=%v, want %v", c.pkg, c.path, got, c.bad)
		}
	}
}
