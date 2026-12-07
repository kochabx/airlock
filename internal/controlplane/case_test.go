package controlplane

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCaseSensitiveKeys: operator-chosen keys keep their spelling through
// Viper, which lowercases everything else.
func TestCaseSensitiveKeys(t *testing.T) {
	var exposure struct {
		Tools []Tool `json:"tools"`
	}
	if err := DecodeFile("../../examples/snippets/k8s-write.yaml", &exposure); err != nil {
		t.Fatal(err)
	}
	if len(exposure.Tools) != 1 {
		t.Fatalf("tools: %+v", exposure.Tools)
	}
	locks := exposure.Tools[0].ParamLocks
	if locks["apiVersion"] != "apps/v1" || locks["kind"] != "Deployment" {
		t.Fatalf("paramLocks lost their key case: %v", locks)
	}
	if exposure.Tools[0].Approval != true || exposure.Tools[0].Concurrency != 1 || exposure.Tools[0].Canonical == nil {
		t.Fatalf("ToolSpec fields not decoded: %+v", exposure.Tools[0].ToolSpec)
	}

	doc := []byte(`
oidc:
  issuer: https://idp.example
  audience: airlock
  groups:
    SRE-Team:
      roles: [sre]
agent:
  calls:
    contextArgs: {}
secrets:
  oauth:
    GitLab:
      tokenUrl: https://gitlab.example/oauth/token
      clientId: airlock
tools:
  - name: x.y
    description: d
    upstream: x
    tool: y
    inputSchema: {type: object}
    contextArgs:
      tenantId: tenant
`)
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		OIDC    *OIDC   `json:"oidc"`
		Secrets Secrets `json:"secrets"`
		Tools   []Tool  `json:"tools"`
		Agent   any     `json:"agent"`
	}
	if err := DecodeFile(path, &cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.OIDC.Groups["SRE-Team"]; !ok {
		t.Fatalf("oidc group name lowercased: %v", cfg.OIDC.Groups)
	}
	if _, ok := cfg.Secrets.OAuth["GitLab"]; !ok {
		t.Fatalf("oauth name lowercased: %v", cfg.Secrets.OAuth)
	}
	if cfg.Tools[0].ContextArgs["tenantId"] != "tenant" {
		t.Fatalf("contextArgs lowercased: %v", cfg.Tools[0].ContextArgs)
	}
}
