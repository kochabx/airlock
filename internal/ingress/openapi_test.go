package ingress

import (
	"context"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/oauth"
	"github.com/kochabx/airlock/internal/storage/planstore"

	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

// The OpenAPI document is the published contract: these tests keep it
// parseable, internally consistent and in step with the routes the gateway
// actually serves.

const openAPIPath = "../../api/openapi.yaml"

var methods = []string{"get", "put", "post", "delete", "patch", "head", "options"}

func loadOpenAPI(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(openAPIPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("openapi.yaml: %v", err)
	}
	return doc
}

// documented returns "METHOD /path" for every operation.
func documented(t *testing.T, doc map[string]any) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	paths, _ := doc["paths"].(map[string]any)
	for path, item := range paths {
		ops, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("path %s is not an object", path)
		}
		for key := range ops {
			if slices.Contains(methods, key) {
				out[strings.ToUpper(key)+" "+path] = true
			} else if key != "parameters" && key != "summary" && key != "description" {
				t.Errorf("path %s has unexpected key %q", path, key)
			}
		}
	}
	return out
}

func TestOpenAPIDocumentIsConsistent(t *testing.T) {
	doc := loadOpenAPI(t)
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.1.") {
		t.Fatalf("openapi version %q", v)
	}
	components, _ := doc["components"].(map[string]any)
	ids := map[string]string{}
	var walk func(where string, v any)
	walk = func(where string, v any) {
		switch v := v.(type) {
		case map[string]any:
			if ref, ok := v["$ref"].(string); ok {
				parts := strings.Split(strings.TrimPrefix(ref, "#/components/"), "/")
				section, _ := components[parts[0]].(map[string]any)
				if !strings.HasPrefix(ref, "#/components/") || len(parts) != 2 || section[parts[1]] == nil {
					t.Errorf("%s: unresolved $ref %s", where, ref)
				}
			}
			for k, child := range v {
				walk(where+"/"+k, child)
			}
		case []any:
			for _, child := range v {
				walk(where, child)
			}
		}
	}
	walk("#", doc)
	paths, _ := doc["paths"].(map[string]any)
	for path, item := range paths {
		for method, op := range item.(map[string]any) {
			if !slices.Contains(methods, method) {
				continue
			}
			op, _ := op.(map[string]any)
			id, _ := op["operationId"].(string)
			if id == "" {
				t.Errorf("%s %s: no operationId", method, path)
			} else if prev, dup := ids[id]; dup {
				t.Errorf("operationId %s used by %s and %s %s", id, prev, method, path)
			}
			ids[id] = method + " " + path
			if responses, _ := op["responses"].(map[string]any); len(responses) == 0 {
				t.Errorf("%s %s: no responses", method, path)
			}
			for _, param := range regexp.MustCompile(`\{([a-z]+)\}`).FindAllStringSubmatch(path, -1) {
				if !declaresPathParam(components, item.(map[string]any), op, param[1]) {
					t.Errorf("%s %s: path parameter %s not declared", method, path, param[1])
				}
			}
		}
	}
}

func declaresPathParam(components, item, op map[string]any, name string) bool {
	var params []any
	for _, holder := range []map[string]any{item, op} {
		list, _ := holder["parameters"].([]any)
		params = append(params, list...)
	}
	shared, _ := components["parameters"].(map[string]any)
	for _, p := range params {
		m, _ := p.(map[string]any)
		if ref, ok := m["$ref"].(string); ok {
			m, _ = shared[strings.TrimPrefix(ref, "#/components/parameters/")].(map[string]any)
		}
		if m["in"] == "path" && m["name"] == name {
			return true
		}
	}
	return false
}

// TestOpenAPICoversRoutes compares the documented operations with the
// routes of a gateway with every optional plane mounted.
func TestOpenAPICoversRoutes(t *testing.T) {
	accounts := newAccounts(t)
	handler := HTTP{
		Directory: accounts, APITokens: accounts, Security: accounts,
		Requester: Tokens{"alice": {Subject: "alice"}},
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{broker.RoleApprover}}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", Roles: []string{broker.RoleAdmin}}},
		Admin:     fakeAdmin{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: planstore.NewMemory(), TOTP: approval.InsecureAcceptAnyTOTP()}, Grants: fakeGrants{}, Exports: fakeExports{}, Pending: &broker.PendingHub{},
		Audit: &audit.JSONL{Writer: io.Discard}, UI: true,
		AuditSearch: func(context.Context, AuditQuery) ([]broker.AuditEvent, error) { return nil, nil },
		Registry:    func(context.Context, broker.Principal) (RegistryView, error) { return RegistryView{}, nil },
		OAuth:       &oauth.Server{},
		Resource:    &ProtectedResource{Resource: "https://airlock.example/mcp", AuthorizationServers: []string{"https://idp.example"}},
		A2A:         http.NotFoundHandler(),
		LLM:         http.NotFoundHandler(),
	}
	engine, ok := handler.Handler().(*gin.Engine)
	if !ok {
		t.Fatal("Handler is not a gin engine")
	}
	param := regexp.MustCompile(`:([a-z]+)|\*([a-z]+)`)
	served := map[string]bool{}
	for _, r := range engine.Routes() {
		switch r.Path {
		case "/ui", "/ui/*file":
			continue // the console bundle; its API is /ui/auth below
		case "/mcp", "/a2a", "/a2a/*path":
			if r.Method != http.MethodPost {
				continue // Streamable HTTP / A2A answer every method; POST is the contract
			}
		}
		path := param.ReplaceAllString(r.Path, `{$1$2}`)
		served[r.Method+" "+path] = true
	}
	for _, r := range uiAuthRoutes {
		served[r.method+" /ui/auth/"+r.action] = true
	}
	doc := documented(t, loadOpenAPI(t))
	for _, op := range slices.Sorted(maps.Keys(served)) {
		if !doc[op] {
			t.Errorf("served but not documented: %s", op)
		}
	}
	for _, op := range slices.Sorted(maps.Keys(doc)) {
		if !served[op] {
			t.Errorf("documented but not served: %s", op)
		}
	}
}

// TestOpenAPIProblemCodes keeps the Problem enum in step with the codes the
// handlers answer with.
func TestOpenAPIProblemCodes(t *testing.T) {
	doc := loadOpenAPI(t)
	schema := doc["components"].(map[string]any)["schemas"].(map[string]any)["Problem"].(map[string]any)
	enum := schema["properties"].(map[string]any)["error"].(map[string]any)["enum"].([]any)
	listed := map[string]bool{}
	for _, v := range enum {
		listed[v.(string)] = true
	}
	call := regexp.MustCompile(`problem\(\s*c,\s*http\.Status[A-Za-z]+,\s*"([a-z_]+)"`)
	used := map[string]bool{}
	files, _ := filepath.Glob("*.go")
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range call.FindAllStringSubmatch(string(src), -1) {
			used[m[1]] = true
		}
		if strings.Contains(string(src), "func problemTOTPInvalid") {
			used["totp_invalid"] = true
		}
	}
	if len(used) < 15 {
		t.Fatalf("found only %d problem codes; the scan is broken", len(used))
	}
	for code := range used {
		if !listed[code] {
			t.Errorf("Problem enum lacks %q", code)
		}
	}
	for code := range listed {
		if !used[code] {
			t.Errorf("Problem enum lists %q, which no handler returns", code)
		}
	}
}
