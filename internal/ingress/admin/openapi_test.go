package admin_test

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/console"
	"github.com/kochabx/airlock/internal/controlplane/oauth"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

// The OpenAPI document is the published contract: these tests keep it
// parseable, internally consistent and in step with the routes the gateway
// actually serves.

const openAPIPath = "../../../api/openapi.yaml"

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
		EffectiveConfig: func() (any, error) { return nil, nil },
		Directory:       accounts, APITokens: accounts, Security: accounts,
		Requester: Tokens{"alice": {Subject: "alice"}},
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Tokens{"alice": {Subject: "alice", SystemRoles: []string{iam.RoleApprover}}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
		Admin:     fakeAdmin{}, Upstreams: fakeUpstreams{}, Roles: struct{ RoleManager }{}, Governance: fakeGovernance{}, Catalog: fakeCatalog{}, CatalogOps: fakeCatalogOps{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: memstore.NewPlanStore(), TOTP: approval.InsecureAcceptAnyTOTP()}, Grants: fakeGrants{}, Pending: &controlplane.PendingHub{},
		Audit: &audit.JSONL{Writer: io.Discard}, UI: true,
		AuditSearch:  func(context.Context, AuditQuery) (broker.AuditPage, error) { return broker.AuditPage{}, nil },
		AuditSummary: func(context.Context, time.Time, time.Time, int) (broker.AuditSummary, error) { return broker.AuditSummary{}, nil },
		Tools:    func(context.Context, broker.Principal) (ToolsView, error) { return ToolsView{}, nil },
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
	for _, r := range console.UIAuthRoutes() {
		served[r.Method+" /ui/auth/"+r.Action] = true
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
	call := regexp.MustCompile(`(?:httpserver\.)?[Pp]roblem\(\s*c,\s*[^,]+,\s*(?:"([a-z_]+)"|(?:httpserver\.)?([Cc]ode[A-Za-z]+))\s*,`)
	declaration := regexp.MustCompile(`(?m)^\s*([Cc]ode[A-Za-z]+)\s*=\s*"([a-z_]+)"`)
	bodyCode := regexp.MustCompile(`"error":\s*"(signature_required|role_referenced)"`)
	codes := map[string]string{}
	referenced := map[string]bool{}
	used := map[string]bool{}
	files, _ := filepath.Glob("../*/*.go")
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range declaration.FindAllSubmatch(src, -1) {
			codes[string(m[1])] = string(m[2])
		}
		for _, match := range bodyCode.FindAllSubmatch(src, -1) {
			used[string(match[1])] = true
		}
		for _, m := range call.FindAllSubmatch(src, -1) {
			if len(m[1]) > 0 {
				used[string(m[1])] = true
			} else {
				referenced[string(m[2])] = true
			}
		}
	}
	for name := range referenced {
		code, ok := codes[name]
		if !ok {
			t.Errorf("could not resolve problem code %s", name)
			continue
		}
		used[code] = true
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

type fakeUpstreams struct{}

func (fakeUpstreams) Capabilities(context.Context) controlplane.UpstreamCapabilities {
	return controlplane.UpstreamCapabilities{}
}
func (fakeUpstreams) List(context.Context) ([]controlplane.UpstreamRecord, error) { return nil, nil }
func (fakeUpstreams) Get(context.Context, string) (controlplane.UpstreamRecord, error) {
	return controlplane.UpstreamRecord{}, nil
}
func (fakeUpstreams) Create(context.Context, UpstreamCreateRequest, string) (controlplane.UpstreamRecord, error) {
	return controlplane.UpstreamRecord{}, nil
}
func (fakeUpstreams) Update(context.Context, string, UpstreamUpdateRequest, string) (controlplane.UpstreamRecord, error) {
	return controlplane.UpstreamRecord{}, nil
}
func (fakeUpstreams) Delete(context.Context, string, string) error { return nil }
func (fakeUpstreams) Probe(context.Context, string) (controlplane.UpstreamProbeResult, error) {
	return controlplane.UpstreamProbeResult{}, nil
}
func (fakeUpstreams) Upgrade(context.Context, string, UpstreamUpgradeRequest, string) (controlplane.UpstreamRecord, error) {
	return controlplane.UpstreamRecord{}, nil
}
func (fakeUpstreams) History(context.Context, string) ([]controlplane.UpstreamHistoryEntry, error) {
	return nil, nil
}
func (fakeUpstreams) Rollback(context.Context, string, UpstreamRollbackRequest, string) (controlplane.UpstreamRecord, error) {
	return controlplane.UpstreamRecord{}, nil
}

type fakeGovernance struct{}

func (fakeGovernance) ListEgressRules(context.Context) (controlplane.EgressRuleList, error) {
	return controlplane.EgressRuleList{}, nil
}

func (fakeGovernance) GetEgress(context.Context) (controlplane.EgressSettings, error) {
	return controlplane.EgressSettings{}, nil
}
func (fakeGovernance) UpdateEgress(context.Context, controlplane.EgressSettings, string) (controlplane.EgressSettings, error) {
	return controlplane.EgressSettings{}, nil
}
func (fakeGovernance) PreviewEgress(context.Context, controlplane.EgressPreviewRequest) (controlplane.EgressPreviewResult, error) {
	return controlplane.EgressPreviewResult{}, nil
}
func (fakeGovernance) ListAssets(context.Context) ([]controlplane.AssetRecord, error) {
	return nil, nil
}
func (fakeGovernance) PutAsset(context.Context, controlplane.AssetRecord, string) error { return nil }
func (fakeGovernance) DeleteAsset(context.Context, string, string) error                { return nil }
func (fakeGovernance) GetLimits(context.Context) (controlplane.Limits, error) {
	return controlplane.Limits{}, nil
}
func (fakeGovernance) UpdateLimits(context.Context, controlplane.Limits, string) (controlplane.Limits, error) {
	return controlplane.Limits{}, nil
}

func (fakeGovernance) ListLLMRoutes(context.Context) ([]controlplane.NamedJSONRecord, error) {
	return nil, nil
}
func (fakeGovernance) PutLLMRoute(context.Context, string, json.RawMessage, string) error { return nil }
func (fakeGovernance) DeleteLLMRoute(context.Context, string, string) error               { return nil }
func (fakeGovernance) ListA2AAgents(context.Context) ([]controlplane.NamedJSONRecord, error) {
	return nil, nil
}
func (fakeGovernance) PutA2AAgent(context.Context, string, json.RawMessage, string) error { return nil }
func (fakeGovernance) DeleteA2AAgent(context.Context, string, string) error               { return nil }
func (fakeGovernance) ListComposites(context.Context) ([]controlplane.NamedJSONRecord, error) {
	return nil, nil
}
func (fakeGovernance) PutComposite(context.Context, string, json.RawMessage, string) error {
	return nil
}
func (fakeGovernance) DeleteComposite(context.Context, string, string) error { return nil }
func (fakeGovernance) GetNotify(context.Context) ([]controlplane.NotifyDTO, error) {
	return nil, nil
}
func (fakeGovernance) UpdateNotify(context.Context, []controlplane.NotifyDTO, string) ([]controlplane.NotifyDTO, error) {
	return nil, nil
}

func (fakeGovernance) TestNotify(context.Context, string) controlplane.NotifyTestResult {
	return controlplane.NotifyTestResult{}
}
func (fakeGovernance) ListPolicies(context.Context) ([]controlplane.CustomPolicyRecord, error) {
	return nil, nil
}
func (fakeGovernance) PutPolicy(context.Context, controlplane.CustomPolicyRecord, string) (controlplane.CustomPolicyRecord, error) {
	return controlplane.CustomPolicyRecord{}, nil
}
func (fakeGovernance) DeletePolicy(context.Context, string, string) error { return nil }

type fakeCatalog struct{}

func (fakeCatalog) ListTools(context.Context, string, controlplane.ToolState) ([]controlplane.ToolRecord, error) {
	return nil, nil
}
func (fakeCatalog) GetTool(context.Context, string, string) (controlplane.ToolRecord, error) {
	return controlplane.ToolRecord{}, nil
}
func (fakeCatalog) ListVariants(context.Context, string, string) ([]controlplane.ToolVariant, error) {
	return nil, nil
}
func (fakeCatalog) UpsertToolSpec(context.Context, string, string, controlplane.ToolSpec, string, int64) (controlplane.ToolRecord, error) {
	return controlplane.ToolRecord{}, nil
}
func (fakeCatalog) ApproveTool(context.Context, string, string, string, *controlplane.ToolSpec, string, int64) (controlplane.ToolRecord, error) {
	return controlplane.ToolRecord{}, nil
}
func (fakeCatalog) BatchApproveTools(context.Context, []controlplane.BatchToolItem, string) ([]controlplane.ToolRecord, []controlplane.BatchToolFailure, error) {
	return nil, nil, nil
}
func (fakeCatalog) DisableTool(context.Context, string, string, string, int64) (controlplane.ToolRecord, error) {
	return controlplane.ToolRecord{}, nil
}
func (fakeCatalog) RejectTool(context.Context, string, string, string, int64) (controlplane.ToolRecord, error) {
	return controlplane.ToolRecord{}, nil
}
func (fakeCatalog) BatchRejectTools(context.Context, []controlplane.BatchToolItem, string) ([]controlplane.ToolRecord, []controlplane.BatchToolFailure, error) {
	return nil, nil, nil
}
func (fakeCatalog) PutVariant(context.Context, controlplane.ToolVariant, string, int64) (controlplane.ToolVariant, error) {
	return controlplane.ToolVariant{}, nil
}
func (fakeCatalog) DeleteVariant(context.Context, string, string, int64) error { return nil }
func (fakeCatalog) ListResources(context.Context) ([]controlplane.ResourceRecord, error) {
	return nil, nil
}
func (fakeCatalog) PutResource(context.Context, controlplane.ResourceRecord, string, int64) (controlplane.ResourceRecord, error) {
	return controlplane.ResourceRecord{}, nil
}
func (fakeCatalog) DeleteResource(context.Context, string, int64) error { return nil }
func (fakeCatalog) ListPrompts(context.Context) ([]controlplane.PromptRecord, error) {
	return nil, nil
}
func (fakeCatalog) PutPrompt(context.Context, controlplane.PromptRecord, string, int64) (controlplane.PromptRecord, error) {
	return controlplane.PromptRecord{}, nil
}
func (fakeCatalog) DeletePrompt(context.Context, string, int64) error { return nil }

type fakeCatalogOps struct{}

func (fakeCatalogOps) Sync(context.Context) (int, int, int, error) { return 0, 0, 0, nil }
