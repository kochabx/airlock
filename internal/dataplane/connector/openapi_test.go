package connector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

const petSpec = `openapi: 3.0.3
info: {title: pets, version: "1"}
paths:
  /pets:
    get:
      operationId: listPets
      summary: List pets
      parameters:
        - {name: limit, in: query, schema: {type: integer}}
        - {name: tag, in: query, schema: {type: array, items: {type: string}}}
    post:
      operationId: createPet
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: '#/components/schemas/Pet'}
  /pets/{id}:
    parameters:
      - $ref: '#/components/parameters/Id'
    get:
      operationId: getPet
    delete:
      operationId: deletePet
  /files:
    post:
      operationId: upload
      requestBody:
        content:
          application/octet-stream: {schema: {type: string}}
components:
  parameters:
    Id: {name: id, in: path, required: true, schema: {type: string}}
  schemas:
    Pet:
      type: object
      required: [name]
      properties:
        name: {type: string, nullable: true, example: rex}
        owner:
          type: object
          properties: {id: {type: string}}
`

// petAPI records what reached it and answers like a small REST API.
type petAPI struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
}

func (p *petAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	p.requests = append(p.requests, r)
	p.bodies = append(p.bodies, string(body))
	p.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/pets" && r.Method == http.MethodGet:
		_, _ = io.WriteString(w, `{"pets":[{"name":"rex"}]}`)
	case r.URL.Path == "/v1/pets" && r.Method == http.MethodPost:
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"7"}`)
	case r.URL.Path == "/v1/redirect":
		http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
	case r.URL.Path == "/v1/big":
		_, _ = io.WriteString(w, strings.Repeat("x", 4096))
	case r.URL.Path == "/v1/boom":
		w.WriteHeader(http.StatusBadGateway)
	default:
		http.Error(w, `{"error":"no such pet"}`, http.StatusNotFound)
	}
}

func (p *petAPI) last() (*http.Request, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.requests) == 0 {
		return nil, ""
	}
	return p.requests[len(p.requests)-1], p.bodies[len(p.bodies)-1]
}

func writeSpec(t *testing.T, spec string) (path, sum string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(spec))
	return path, hex.EncodeToString(digest[:])
}

func openAPIBackend(t *testing.T, api http.Handler, cfg OpenAPI) *MCP {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	if cfg.SpecFile == "" {
		cfg.SpecFile, cfg.SHA256 = writeSpec(t, petSpec)
	}
	backend := NewMCP(Upstream{
		Transport: broker.TransportOpenAPI, Endpoint: srv.URL + "/v1/", Timeout: 5, OpenAPI: &cfg,
		MaxDownstreamBytes: 1024, CircuitBreaker: &broker.BreakerSettings{FailureThreshold: -1},
	})
	t.Cleanup(func() { _ = backend.Stop() })
	return backend
}

var petOps = []OpenAPIOperation{
	{ID: "listPets", ReadOnly: true},
	{ID: "createPet"},
	{ID: "GET /pets/{id}", Name: "get_pet", ReadOnly: true},
	{ID: "deletePet"},
}

func TestOpenAPIDescriptors(t *testing.T) {
	backend := openAPIBackend(t, &petAPI{}, OpenAPI{Operations: petOps})
	ctx := context.Background()
	descriptors, err := backend.Descriptors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]broker.Descriptor{}
	for _, d := range descriptors {
		byName[d.Name] = d
	}
	if len(byName) != 4 || byName["upload"].Name != "" {
		t.Fatalf("only the listed operations are tools: %v", byName)
	}
	if ro, _ := byName["listPets"].Annotations["readOnlyHint"].(bool); !ro {
		t.Errorf("listPets annotations = %v", byName["listPets"].Annotations)
	}
	if ro, _ := byName["deletePet"].Annotations["readOnlyHint"].(bool); ro {
		t.Error("deletePet must not be read-only")
	}
	if d, _ := byName["deletePet"].Annotations["destructiveHint"].(bool); !d {
		t.Errorf("deletePet annotations = %v", byName["deletePet"].Annotations)
	}
	create := byName["createPet"].InputSchema
	if create["additionalProperties"] != false {
		t.Errorf("input schema is open: %v", create)
	}
	body := create["properties"].(map[string]any)["body"].(map[string]any)
	if body["additionalProperties"] != false {
		t.Errorf("body schema is open: %v", body)
	}
	name := body["properties"].(map[string]any)["name"].(map[string]any)
	if _, ok := name["example"]; ok || name["type"] == "string" {
		t.Errorf("OpenAPI keywords not translated: %v", name)
	}
	if req, _ := byName["get_pet"].InputSchema["required"].([]any); len(req) != 1 || req[0] != "id" {
		t.Errorf("path parameter from the path item not required: %v", byName["get_pet"].InputSchema)
	}
}

func TestOpenAPICalls(t *testing.T) {
	api := &petAPI{}
	backend := openAPIBackend(t, api, OpenAPI{Operations: petOps})
	ctx := context.Background()

	res, err := backend.Call(ctx, "listPets", map[string]any{"limit": 2, "tag": []any{"a", "b c"}})
	if err != nil || res.IsError {
		t.Fatalf("listPets: %v %+v", err, res)
	}
	if data, _ := res.StructuredContent.(map[string]any); data["pets"] == nil {
		t.Errorf("structured content = %v", res.StructuredContent)
	}
	req, _ := api.last()
	if req.URL.RawQuery != "limit=2&tag=a&tag=b+c" {
		t.Errorf("query = %q", req.URL.RawQuery)
	}

	res, err = backend.Call(ctx, "createPet", map[string]any{"body": map[string]any{"name": "rex"}})
	if err != nil || res.IsError {
		t.Fatalf("createPet: %v %+v", err, res)
	}
	req, body := api.last()
	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" || body != `{"name":"rex"}` {
		t.Errorf("createPet sent %s %q %q", req.Method, req.Header.Get("Content-Type"), body)
	}

	// Path parameters are escaped and cannot climb out of the base path.
	if _, err := backend.Call(ctx, "get_pet", map[string]any{"id": "../admin?x=1"}); err != nil {
		t.Fatal(err)
	}
	req, _ = api.last()
	if req.URL.EscapedPath() != "/v1/pets/..%2Fadmin%3Fx=1" || req.URL.RawQuery != "" {
		t.Errorf("path = %q query %q", req.URL.EscapedPath(), req.URL.RawQuery)
	}
	for _, args := range []map[string]any{
		{"id": ".."}, {"id": map[string]any{"a": 1}}, {}, {"id": "1", "extra": true},
	} {
		res, err := backend.Call(ctx, "get_pet", args)
		if err != nil || !res.IsError {
			t.Errorf("get_pet %v: %v %+v", args, err, res)
		}
	}
	if res, _ := backend.Call(ctx, "deletePet", map[string]any{"id": "9"}); !res.IsError {
		t.Error("a 404 is a tool error")
	}
}

func TestOpenAPIResponseGuards(t *testing.T) {
	spec := strings.Replace(petSpec, "paths:\n", `paths:
  /redirect: {get: {operationId: redirect}}
  /big: {get: {operationId: big}}
  /boom: {get: {operationId: boom}}
`, 1)
	path, _ := writeSpec(t, spec)
	backend := openAPIBackend(t, &petAPI{}, OpenAPI{SpecFile: path, Operations: []OpenAPIOperation{
		{ID: "redirect", ReadOnly: true}, {ID: "big", ReadOnly: true}, {ID: "boom", ReadOnly: true},
	}})
	ctx := context.Background()
	if res, err := backend.Call(ctx, "redirect", nil); err != nil || !res.IsError || !strings.Contains(resultText(res), "redirects are not followed") {
		t.Errorf("redirect: %v %+v", err, res)
	}
	if res, err := backend.Call(ctx, "big", nil); err != nil || !res.IsError || !strings.Contains(resultText(res), "maxResponseBytes") {
		t.Errorf("big: %v %+v", err, res)
	}
	if _, err := backend.Call(ctx, "boom", nil); err == nil || !transportRejected(errors.Unwrap(err)) {
		t.Errorf("a 5xx must count against the breaker: %v", err)
	}
}

func TestOpenAPIReadGuardAndLease(t *testing.T) {
	api := &petAPI{}
	backend := openAPIBackend(t, api, OpenAPI{Operations: petOps})
	ctx := context.Background()
	read := func(name string, args map[string]any, lease broker.SecretLease) error {
		_, err := backend.Invoke(ctx, &broker.Call{Kind: broker.KindTool, Args: args,
			Binding: broker.BindingMeta{Name: name, Downstream: name}}, lease)
		return err
	}
	var rejection *broker.Rejection
	if err := read("createPet", map[string]any{"body": map[string]any{"name": "x"}}, broker.SecretLease{}); !errors.As(err, &rejection) ||
		rejection.Reason != "openapi_not_read_only" {
		t.Fatalf("a POST served as a read: %v", err)
	}
	if req, _ := api.last(); req != nil {
		t.Fatal("the refused read reached the API")
	}
	if err := read("listPets", nil, broker.SecretLease{Values: map[string]string{"value": "lease-token"}}); err != nil {
		t.Fatal(err)
	}
	req, _ := api.last()
	if got := req.Header.Get("Authorization"); got != "Bearer lease-token" {
		t.Errorf("lease credential not sent: %q", got)
	}
	if err := read("listPets", nil, broker.SecretLease{}); err != nil {
		t.Fatal(err)
	}
	if req, _ := api.last(); req.Header.Get("Authorization") != "" {
		t.Error("a lease leaked into a later call")
	}
}

func TestOpenAPIAllowsLoopbackAndBlocksMetadata(t *testing.T) {
	api := &petAPI{}
	backend := openAPIBackend(t, api, OpenAPI{Operations: petOps})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := backend.Call(ctx, "listPets", nil)
	if err != nil {
		t.Fatalf("configured loopback API did not respond: %v", err)
	}
	if req, _ := api.last(); req == nil {
		t.Fatal("request did not reach the API")
	}
	for ip, private := range map[string]bool{"169.254.169.254": false, "100.100.100.200": false, "::": false, "10.0.0.1": true, "127.0.0.1": true,
		"100.64.1.1": true, "8.8.8.8": false} {
		if got := BlockedAddress(net.ParseIP(ip), true); got != (!private && ip != "8.8.8.8") {
			t.Errorf("BlockedAddress(%s, allowPrivate) = %v", ip, got)
		}
		if got := BlockedAddress(net.ParseIP(ip), false); got != (ip != "8.8.8.8") {
			t.Errorf("BlockedAddress(%s) = %v", ip, got)
		}
	}
}

func TestOpenAPIDocumentErrors(t *testing.T) {
	path, sum := writeSpec(t, petSpec)
	for name, c := range map[string]struct {
		cfg  OpenAPI
		want string
	}{
		"pin mismatch":     {OpenAPI{SpecFile: path, SHA256: strings.Repeat("0", 64), Operations: petOps}, "does not match"},
		"unknown op":       {OpenAPI{SpecFile: path, SHA256: sum, Operations: []OpenAPIOperation{{ID: "nope"}}}, "not in the document"},
		"post read-only":   {OpenAPI{SpecFile: path, Operations: []OpenAPIOperation{{ID: "createPet", ReadOnly: true}}}, "cannot be read-only"},
		"non-json body":    {OpenAPI{SpecFile: path, Operations: []OpenAPIOperation{{ID: "upload"}}}, "JSON request bodies"},
		"no name":          {OpenAPI{SpecFile: path, Operations: []OpenAPIOperation{{ID: "GET /pets"}, {ID: "listPets"}}}, "used twice"},
		"bad derived name": {OpenAPI{SpecFile: path, Operations: []OpenAPIOperation{{ID: "DELETE /pets/{id}", Name: "a b"}}}, "invalid"},
	} {
		_, err := OpenAPITools(&c.cfg)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	cyclic, _ := writeSpec(t, `openapi: 3.1.0
paths:
  /a:
    post:
      operationId: a
      requestBody: {content: {application/json: {schema: {$ref: '#/components/schemas/N'}}}}
components:
  schemas:
    N: {type: object, properties: {next: {$ref: '#/components/schemas/N'}}}
`)
	if _, err := OpenAPITools(&OpenAPI{SpecFile: cyclic, Operations: []OpenAPIOperation{{ID: "a"}}}); err == nil {
		t.Error("cyclic schema accepted")
	}
	tools, err := OpenAPITools(&OpenAPI{SpecFile: path, SHA256: sum, Operations: petOps})
	if err != nil || len(tools) != 4 {
		t.Fatalf("tools = %d, %v", len(tools), err)
	}
	if _, err := json.Marshal(tools[0].InputSchema); err != nil {
		t.Fatal(err)
	}
}

func TestOpenAPIRetriesAfterCanceledCredentialLookup(t *testing.T) {
	backend := openAPIBackend(t, &petAPI{}, OpenAPI{Operations: petOps})
	backend.Settings.SecretRef = "env:TEST_UPSTREAM_TOKEN"
	backend.ResolveCredential = func(ctx context.Context, _ string) (string, error) {
		return "token", ctx.Err()
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := backend.openAPI(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled initialization returned %v", err)
	}
	if _, err := backend.openAPI(t.Context()); err != nil {
		t.Fatalf("retry after canceled initialization failed: %v", err)
	}
}
