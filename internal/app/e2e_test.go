package app

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// writeConfig writes a gateway whose only backend is this test binary acting
// as an MCP server (TestMCPChild).
func writeConfig(t *testing.T, tools string) (string, string) {
	dir := t.TempDir()
	t.Setenv("AIRLOCK_TEST_CHILD_MARKER", filepath.Join(dir, "closed"))
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv("XDG_STATE_HOME", dir) // default sqlite store, one per test
	files := map[string]string{
		"airlock.yaml":   "stdio: {principal: sre-bot, agent: test, roles: [fixture]}\nroles:\n  fixture:\n    enabled: true\n    permissions: [{kind: tool, match: ['*']}, {kind: resource, match: ['*']}, {kind: prompt, match: ['*']}]\n  sre:\n    enabled: true\n    permissions: [{kind: tool, match: [ops.restart]}]\n  readonly:\n    enabled: true\n    permissions: [{kind: tool, access: [read], match: [ops.run]}]\nupstreamsFile: upstreams.yaml\nassetsFile: assets.yaml\naudit:\n  file: audit.jsonl\n  hashChain: true\n",
		"upstreams.yaml": "upstreams:\n  ops:\n    transport: stdio\n    container:\n      image: mock/ops:latest\n      args: [\"-test.run=^TestMCPChild$\"]\n",
		"assets.yaml":    "assets:\n  web-prod: {ownerTeam: sre, criticality: P1}\n  web-stg: {ownerTeam: sre, criticality: P3}\n",
		"binding.yaml":   tools,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, filepath.Join(dir, "airlock.yaml")
}

const opsTools = `tools:
  - name: ops.run
    description: Run a diagnostic command on a host.
    upstream: ops
    tool: run_command
    access: read
    scope: upstream
    canonical: {kind: shell, arg: command, assetArg: host}
    inputSchema:
      type: object
      properties:
        command: {type: string}
        host: {type: string}
      required: [command, host]
      additionalProperties: false
resources:
  - name: ops.pod
    description: Pod details.
    upstream: ops
    uriTemplate: "k8s://pods/{name}"
    allow: ["k8s://pods/[a-z0-9-]+"]
prompts:
  - name: ops.triage
    description: Triage prompt.
    upstream: ops
    prompt: triage
`

func start(t *testing.T, path string) (*Gateway, *mcp.ClientSession, func() string) {
	return startWith(t, path, nil)
}

// startWith is start with client options, for tests that observe
// notifications.
func startWith(t *testing.T, path string, options *mcp.ClientOptions) (*Gateway, *mcp.ClientSession, func() string) {
	ctx := controlplane.WithFileReads(t.Context())
	cfg, err := controlplane.LoadContext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	sink, closeAudit, err := OpenAudit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(ctx, cfg, sink, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if catRaw, err := os.ReadFile(filepath.Join(filepath.Dir(path), "binding.yaml")); err == nil && len(strings.TrimSpace(string(catRaw))) > 0 {
		seedLegacyCatalogFile(t, gw, catRaw)
	}
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	server := gw.Server(nil)
	go func() { _ = server.Run(t.Context(), serverTransport) }()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "1"}, options).Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		session.Close()
		gw.Close()
		closeAudit()
	})
	return gw, session, func() string {
		raw, _ := os.ReadFile(cfg.Audit.File)
		return string(raw)
	}
}

func seedLegacyCatalogFile(t *testing.T, gw *Gateway, raw []byte) {
	t.Helper()
	var doc struct {
		Tools     []controlplane.Tool           `json:"tools"`
		Resources []brokercp.ResourceSpec       `json:"resources"`
		Prompts   []brokercp.PromptSpec         `json:"prompts"`
	}
	if err := controlplane.Decode(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var seeds []testToolSeed
	for _, item := range doc.Tools {
		seeds = append(seeds, testToolSeed{
			Upstream:    item.Upstream,
			Downstream:  item.Tool,
			Description: item.Description,
			InputSchema: item.InputSchema,
			Spec: brokercp.ToolSpec{
				ExposedName:  item.Name,
				Access:       item.Access,
				Scope:        item.Scope,
				ScopeArg:     item.ScopeArg,
				Impact:       item.Impact,
				Approval:     item.Approval,
				DryRunTool:   item.DryRunTool,
				DryRunArgs:   item.DryRunArgs,
				StatusTool:   item.StatusTool,
				Canonical:    item.Canonical,
				ParamLocks:   item.ParamLocks,
				ContextArgs:  item.ContextArgs,
				SecretRef:    item.SecretRef,
				Aliases:      item.Aliases,
				Keywords:     item.Keywords,
				Timeout:      item.Timeout,
				Retries:      item.Retries,
				Concurrency:  item.Concurrency,
				Rate:         item.Rate,
				MaxBytes:     item.MaxBytes,
				MaxLines:     item.MaxLines,
				CacheSeconds: item.CacheSeconds,
				MaxTokens:    item.MaxTokens,
				RedactFields: item.RedactFields,
			},
		})
	}
	for _, r := range doc.Resources {
		if _, err := gw.Capabilities.PutResource(t.Context(), brokercp.ResourceRecord{
			Name: r.Name, Upstream: r.Upstream, Enabled: true, Spec: r,
		}, "test", 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range doc.Prompts {
		if _, err := gw.Capabilities.PutPrompt(t.Context(), brokercp.PromptRecord{
			Name: p.Name, Upstream: p.Upstream, Enabled: true, Spec: p,
		}, "test", 0); err != nil {
			t.Fatal(err)
		}
	}
	if len(seeds) > 0 {
		seedTestTools(t, gw, seeds...)
	} else if len(doc.Resources) > 0 || len(doc.Prompts) > 0 {
		if _, err := gw.Plane.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func text(result *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range result.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			b.WriteString(t.Text)
		}
	}
	return b.String()
}

func TestShellGuardrailsEndToEnd(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	_, session, auditLog := start(t, path)
	call := func(command, host string) *mcp.CallToolResult {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: map[string]any{"command": command, "host": host}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, tc := range []struct {
		command, host string
		allowed       bool
		reason        string
	}{
		{"uptime", "web-prod", true, ""},
		{"rm -rf /var/log/app", "web-stg", false, "destructive_command"},
		{"rm -rf /var/log/app", "web-prod", false, "destructive_command"},
		{"r''m -fr /", "web-prod", false, "destructive_command"},
		{"echo cm0gLXJmIC8= | base64 -d | sh", "web-stg", false, "pipe_to_interpreter"},
		{"echo $(id)", "web-stg", false, "canonicalize_rejected"},
		{"uptime", "unknown-host", false, "canonicalize_rejected"},
	} {
		result := call(tc.command, tc.host)
		if result.IsError == tc.allowed {
			t.Errorf("%q on %s: allowed=%v want %v (%s)", tc.command, tc.host, !result.IsError, tc.allowed, text(result))
		}
		if tc.reason != "" && !strings.Contains(auditLog(), `"reason":"`+tc.reason+`"`) {
			t.Errorf("%q: audit lacks reason %s", tc.command, tc.reason)
		}
	}
	ok := call("uptime", "web-prod")
	if out := text(ok); strings.Contains(out, "hunter2") {
		t.Fatalf("egress leaked secret: %s", out)
	}
	if meta, _ := ok.Meta["airlock"].(map[string]any); meta["kind"] != "untrusted_tool_output" {
		t.Fatalf("egress metadata missing: %+v", ok.Meta)
	}
	if strings.Contains(auditLog(), "rm -rf") {
		t.Fatal("audit log contains raw arguments")
	}
	if report, err := audit.Verify(strings.NewReader(auditLog())); err != nil || report.Records < 8 {
		t.Fatalf("audit chain invalid: %v %+v", err, report)
	}
}

func TestResourcesPromptsAndReload(t *testing.T) {
	dir, path := writeConfig(t, opsTools)
	gw, session, _ := start(t, path)
	read, err := session.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "k8s://pods/api-1"})
	if err != nil || len(read.Contents) != 1 || strings.Contains(read.Contents[0].Text, "abc123secret") || !strings.Contains(read.Contents[0].Text, "pod k8s://pods/api-1") {
		t.Fatalf("resource read: %+v %v", read, err)
	}
	if _, err := session.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "k8s://pods/../secrets/x"}); err == nil {
		t.Fatal("resource outside the allow-list was read")
	}
	prompt, err := session.GetPrompt(t.Context(), &mcp.GetPromptParams{Name: "ops.triage", Arguments: map[string]string{"service": "orders"}})
	if err != nil || len(prompt.Messages) != 1 {
		t.Fatalf("prompt: %v", err)
	}
	body := prompt.Messages[0].Content.(*mcp.TextContent).Text
	if !strings.Contains(body, "Triage orders") || strings.Contains(body, "\u200b") || strings.Contains(body, "\x1b") {
		t.Fatalf("prompt not sanitized: %q", body)
	}
	prompts, _ := session.ListPrompts(t.Context(), nil)
	if len(prompts.Prompts) != 1 || len(prompts.Prompts[0].Arguments) != 1 {
		t.Fatalf("prompt arguments not copied from downstream: %+v", prompts)
	}

	before := gw.Plane.Current().Version
	extra := opsTools + "" // add a second tool by appending to the tools list
	extra = strings.Replace(extra, "resources:", `  - name: ops.run_quick
    description: Same tool, second name.
    upstream: ops
    tool: run_command
    access: read
    scope: upstream
    canonical: {kind: shell, arg: command, assetArg: host}
    inputSchema:
      type: object
      properties:
        command: {type: string}
        host: {type: string}
      required: [command, host]
      additionalProperties: false
resources:`, 1)
	if err := os.WriteFile(filepath.Join(dir, "binding.yaml"), []byte(extra), 0600); err != nil {
		t.Fatal(err)
	}
	seedLegacyCatalogFile(t, gw, []byte(extra))
	if _, err := gw.Plane.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if gw.Plane.Current().Version == before {
		t.Fatal("snapshot version did not change")
	}
	list, _ := session.ListTools(t.Context(), nil)
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Contains(names, "ops.run_quick") {
		t.Fatalf("reloaded tool not exposed: %v", names)
	}
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run_quick", Arguments: map[string]any{"command": "uptime", "host": "web-stg"}})
	if err != nil || result.IsError {
		t.Fatalf("reloaded tool failed: %v %v", text(result), err)
	}
	// A reload that changes backends is refused and keeps the running snapshot.
	backends := filepath.Join(dir, "upstreams.yaml")
	raw, _ := os.ReadFile(backends)
	_ = os.WriteFile(backends, bytes.Replace(raw, []byte("args:"), []byte("argsExtra: [x]\n      args:"), 1), 0600)
	current := gw.Plane.Current().Version
	if _, err := gw.Plane.Sync(t.Context()); err == nil || gw.Plane.Current().Version != current {
		t.Fatal("invalid reload replaced the snapshot")
	}
}

func TestAgentGetsStructuredDenial(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	_, session, _ := start(t, path)
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: map[string]any{"command": "rm -rf /var/lib/app", "host": "web-prod"}})
	if err != nil || !result.IsError {
		t.Fatalf("expected a denial: %v", err)
	}
	denial, _ := result.StructuredContent.(map[string]any)
	if denial["error"] != "platform_guardrail" || denial["retryable"] != false || denial["hint"] == "" {
		t.Fatalf("unexpected denial %v", denial)
	}
	if strings.Contains(text(result), "destructive_command") {
		t.Fatal("denial leaks the policy rule name")
	}
	result, _ = session.CallTool(t.Context(), &mcp.CallToolParams{Name: "ops.run", Arguments: map[string]any{"command": "uptime", "host": "web-stg", "extra": 1}})
	if d, _ := result.StructuredContent.(map[string]any); d["error"] != "schema_validation_failed" {
		t.Fatalf("schema failure not explained: %v", d)
	}
}
