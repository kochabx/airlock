package controlplane

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretReferencesParse(t *testing.T) {
	t.Setenv("AIRLOCK_TEST_AGENT", "agent-secret-value")
	main := mainFile + "secretKey: '${AIRLOCK_TEST_AGENT}'\n" +
		"metrics: {listen: '127.0.0.1:9464', token: '${_ID_TOKEN2}'}\n" +
		"approval:\n  notify:\n    - type: webhook\n      url: \"${HOOK_URL}\"\n      secret: ${HOOK_SECRET}\n"
	dir := writeFiles(t, map[string]string{"airlock.yaml": main, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SecretKey.Env() != "AIRLOCK_TEST_AGENT" || cfg.Metrics.Token.Env() != "_ID_TOKEN2" || cfg.Approval.Notify[0].URL.Env() != "HOOK_URL" || cfg.Approval.Notify[0].Secret.Env() != "HOOK_SECRET" {
		t.Fatalf("references: %q %q %q %q", cfg.SecretKey.Env(), cfg.Metrics.Token.Env(), cfg.Approval.Notify[0].URL.Env(), cfg.Approval.Notify[0].Secret.Env())
	}
	if value, err := cfg.SecretKey.Reveal(); err != nil || value != "agent-secret-value" {
		t.Fatalf("reveal: %q %v", value, err)
	}
	if _, err := cfg.Metrics.Token.Reveal(); err == nil {
		t.Fatal("unset variable revealed")
	}
	if _, err := (SecretString{}).Reveal(); err == nil {
		t.Fatal("zero secret revealed")
	}
}

func TestPlaintextSecretsRejected(t *testing.T) {
	for name, c := range map[string]struct{ main, upstreams string }{
		"plain agent token":     {mainFile + "secretKey: hunter2\n", upstreamsFile},
		"bare variable name":    {mainFile + "secretKey: AIRLOCK_ADMIN_TOKEN\n", upstreamsFile},
		"embedded reference":    {mainFile + "secretKey: Bearer ${TOKEN}\n", upstreamsFile},
		"dollar without braces": {mainFile + "secretKey: $TOKEN\n", upstreamsFile},
		"bad variable name":     {mainFile + "secretKey: ${1TOKEN}\n", upstreamsFile},
		"default syntax":        {mainFile + "secretKey: ${TOKEN:-x}\n", upstreamsFile},
		"number":                {mainFile + "storage: {postgres: {dsn: '${D}'}, redis: {address: 'r:6379', password: 1234}}\n", upstreamsFile},
		"plain metrics token":   {mainFile + "metrics: {listen: '127.0.0.1:9464', token: s3cret}\n", upstreamsFile},
		"plain dsn":             {mainFile + "storage: {postgres: {dsn: 'postgres://u:p@db/plans'}, redis: {address: 'r:6379'}}\n", upstreamsFile},
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": c.main, "upstreams.yaml": c.upstreams, "exports.yaml": exportsFile})
		_, err := Load(filepath.Join(dir, "airlock.yaml"))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "${VAR}") && !strings.Contains(err.Error(), "must be string type") {
			t.Errorf("%s: unhelpful error: %v", name, err)
		}
	}
}

func TestOldEnvKeysRejected(t *testing.T) {
	for _, extra := range []string{
		"authTokenEnv: T\n", "approverTokenEnv: T\n", "adminTokenEnv: T\n",
		"identities:\n  - {tokenEnv: T, subject: bot}\n",
		"reviewers:\n  - {subject: alice, totpSecretEnv: T}\n",
		"metrics: {listen: '127.0.0.1:9464', tokenEnv: T}\n",
		"oidc: {issuer: 'https://i.example', audience: a, jwksUrl: 'https://i.example/k', uiClientSecretEnv: T}\n",
		"oidc: {issuer: 'https://i.example', audience: a, jwksUrl: 'https://i.example/k', uiSessionKeyEnv: T}\n",
		"storage: {postgres: {dsnEnv: T}}\n", "approval: {encryptionKeyEnv: T}\n",
		"approval:\n  lark: {appIdEnv: A, appSecretEnv: B, receiveIdType: chat_id, receiveId: oc}\n",
		"approval:\n  notify: [{type: webhook, urlEnv: U}]\n",
		"approval:\n  notify: [{type: webhook, url: '${U}', secretEnv: S}]\n",
		"storage: {redis: {address: 'r:6379', passwordEnv: T}}\n",
		"secrets: {vault: {address: 'https://v.example', tokenEnv: T}}\n",
		"audit: {clickhouse: {url: 'https://c.example', table: t, passwordEnv: T}}\n",
	} {
		dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile + extra, "upstreams.yaml": upstreamsFile, "exports.yaml": exportsFile})
		if _, err := Load(filepath.Join(dir, "airlock.yaml")); err == nil {
			t.Errorf("old key accepted: %q", extra)
		}
	}
	stdio := "upstreams:\n  local: {transport: stdio, container: {image: 'mcp/local:1', env: {HOME: /tmp}}}\n"
	dir := writeFiles(t, map[string]string{"airlock.yaml": mainFile, "upstreams.yaml": stdio, "exports.yaml": strings.Replace(exportsFile, "Grafana-Prod", "local", 1)})
	if cfg, err := Load(filepath.Join(dir, "airlock.yaml")); err != nil || cfg.Upstreams["local"].Container == nil || len(cfg.Upstreams["local"].Container.Env) != 1 {
		t.Fatalf("stdio container env: %v", err)
	}
}

func TestOtherStringsNotExpanded(t *testing.T) {
	t.Setenv("foo", "EXPANDED")
	t.Setenv("HOME", "EXPANDED")
	tools := strings.Replace(exportsFile, "description: Query.", "description: 'Costs ${foo} or $HOME, see $1'", 1)
	tools = strings.Replace(tools, "datasourceUid: {type: string, minLength: 1}", "datasourceUid: {type: string, pattern: '^${foo}$'}", 1)
	main := mainFile + "egress:\n  customRules: [{id: x, infoType: CREDENTIAL_TOKEN, confidence: 0.95, pattern: '(tok)_${foo}_$1'}]\n"
	dir := writeFiles(t, map[string]string{"airlock.yaml": main, "upstreams.yaml": upstreamsFile, "exports.yaml": tools})
	cfg, err := Load(filepath.Join(dir, "airlock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Tools[0].Description; got != "Costs ${foo} or $HOME, see $1" {
		t.Errorf("description expanded: %q", got)
	}
	if got := cfg.Egress.CustomRules[0].Pattern; got != "(tok)_${foo}_$1" {
		t.Errorf("pattern expanded: %q", got)
	}
	props := cfg.Tools[0].InputSchema["properties"].(map[string]any)
	if got := props["datasourceUid"].(map[string]any)["pattern"]; got != "^${foo}$" {
		t.Errorf("schema expanded: %q", got)
	}
}

func TestSecretStringNeverPrints(t *testing.T) {
	t.Setenv("LEAK_ME", "super-secret-value")
	s := SecretFromEnv("LEAK_ME")
	cfg := Config{SecretKey: s, Storage: Storage{Redis: &Redis{Address: "r:1", Password: s}}}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("cfg", "token", s, "config", cfg)
	slog.New(slog.NewTextHandler(&logs, nil)).Info("cfg", "token", s)
	jsonOut, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := s.MarshalText()
	for name, out := range map[string]string{
		"%v": fmt.Sprintf("%v", s), "%s": fmt.Sprintf("%s", s), "%+v": fmt.Sprintf("%+v", cfg), "%#v": fmt.Sprintf("%#v", s),
		"%q": fmt.Sprintf("%q", s), "%x": fmt.Sprintf("%x", s), "String": s.String(), "GoString": s.GoString(),
		"json": string(jsonOut), "text": string(text), "slog": logs.String(),
	} {
		if strings.Contains(out, "super-secret-value") || strings.Contains(out, "LEAK_ME") {
			t.Errorf("%s leaks: %s", name, out)
		}
		if !strings.Contains(out, Redacted) {
			t.Errorf("%s not redacted: %s", name, out)
		}
	}
	if v, _ := s.Reveal(); v != "super-secret-value" {
		t.Fatal("reveal")
	}
	var back SecretString
	if err := json.Unmarshal([]byte(`"[redacted:secret]"`), &back); !errors.Is(err, ErrPlaintextSecret) {
		t.Fatalf("redacted value parsed back: %v", err)
	}
}
