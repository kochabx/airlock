package policy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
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

func TestRegoSuites(t *testing.T) {
	for _, dir := range []string{".", filepath.Join("testdata", "custom")} {
		if report, err := RunTests(t.Context(), dir); err != nil {
			t.Fatalf("%s: %v\n%s", dir, err, report)
		}
	}
}

func compile(t *testing.T, src Source) *Compiled {
	t.Helper()
	c, err := Compile(t.Context(), []string{"k8s.list", "ops.exec", "awx.deploy"}, src)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func call(tool string, access broker.AccessLevel, args map[string]any, facts map[string]any) *broker.Call {
	return &broker.Call{
		Timestamp: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		Principal: broker.Principal{Subject: "observer", Agent: "agent", Environment: "staging", AllowedScopes: map[string][]string{"namespace": {"orders"}}},
		Binding:   broker.BindingMeta{Name: tool, Access: access, Scope: "namespace", Impact: "change"},
		Access:    access, Args: args, Facts: facts,
	}
}

func TestLayersMergeMonotonically(t *testing.T) {
	engine := NewEngine(compile(t, Source{}))
	read := call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders"}, nil)
	if d, err := engine.Evaluate(t.Context(), read); err != nil || d.Kind != broker.DecisionAllow {
		t.Fatalf("expected allow: %v %v", d, err)
	}
	// Guardrails beat the tenant allow-list; the asset decides the environment.
	shell := call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders", "env": "dev"}, map[string]any{
		"asset": map[string]any{"environment": "prod"}, "shell": map[string]any{"programs": []any{"rm"}},
	})
	if d, _ := engine.Evaluate(t.Context(), shell); d.Kind != broker.DecisionDeny || d.Reason() != "prod_destructive_command" {
		t.Fatalf("guardrail ignored: %v", d)
	}
	// Environment layer raises approval for P0 assets even outside production.
	write := call("awx.deploy", broker.AccessWrite, map[string]any{}, map[string]any{"asset": map[string]any{"environment": "staging", "criticality": "P0"}})
	write.Binding.Scope = "upstream" // AWX has no namespaces
	if d, _ := engine.Evaluate(t.Context(), write); d.Kind != broker.DecisionRequireApproval || d.Obligations.ApprovalQuorum != 2 {
		t.Fatalf("P0 quorum missing: %+v", d)
	}
}

func TestCustomLayerCannotRelax(t *testing.T) {
	permissive := Source{Modules: map[string]string{"open.rego": `package airlock.custom.open
import rego.v1
decision := {"decision": "allow", "reasons": ["anything goes"], "obligations": {"maxOutputLines": 5}}`}}
	engine := NewEngine(compile(t, permissive))
	if d, _ := engine.Evaluate(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"namespace": "kube-system"}, nil)); d.Kind != broker.DecisionDeny {
		t.Fatalf("custom layer relaxed the tenant layer: %v", d)
	}
	d, _ := engine.Evaluate(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders"}, nil))
	if d.Kind != broker.DecisionAllow || d.Obligations.MaxOutputLines != 5 {
		t.Fatalf("custom obligation not merged: %+v", d)
	}
	hijack := Source{Modules: map[string]string{"x.rego": "package airlock.guardrails\nimport rego.v1\ndecision := {}"}}
	if _, err := Compile(t.Context(), nil, hijack); err == nil {
		t.Fatal("custom source replaced the guardrails layer")
	}
	if _, err := Compile(t.Context(), nil, Source{Data: map[string]any{"airlock": map[string]any{"allowedTools": []any{"x"}}}}); err == nil {
		t.Fatal("custom data overrode the allow-list")
	}
}

// TestNonCamelCaseObligationKeysFailClosed: obligation keys are camelCase;
// a policy emitting any other spelling is not silently ignored.
func TestNonCamelCaseObligationKeysFailClosed(t *testing.T) {
	snake := Source{Modules: map[string]string{"snake.rego": `package airlock.custom.snake
import rego.v1
decision := {"decision": "allow", "reasons": [], "obligations": {"max_output_lines": 5}}`}}
	engine := NewEngine(compile(t, snake))
	d, _ := engine.Evaluate(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders"}, nil))
	if d.Kind != broker.DecisionDeny || d.Reason() != "policy_error" {
		t.Fatalf("snake_case obligation accepted: %+v", d)
	}
}

func TestMergeTightensObligations(t *testing.T) {
	d, err := Merge(
		layerDecision{Decision: "allow", Obligations: broker.Obligations{MaxOutputBytes: 100, RedactProfile: "strict", ApprovalQuorum: 1}},
		layerDecision{Decision: "require_approval", Reasons: []string{"x"}, Obligations: broker.Obligations{MaxOutputBytes: 500, RedactProfile: "strict", ApprovalQuorum: 2, ApproverRoles: []string{"sre"}}},
		layerDecision{Decision: "allow", Obligations: broker.Obligations{MaxOutputBytes: 50, Pseudonymize: true}},
	)
	if err != nil || d.Kind != broker.DecisionRequireApproval || d.Obligations.MaxOutputBytes != 50 || d.Obligations.RedactProfile != "strict" || d.Obligations.ApprovalQuorum != 2 || !d.Obligations.Pseudonymize {
		t.Fatalf("unexpected merge %+v %v", d, err)
	}
	d, _ = Merge(layerDecision{Decision: "allow", Obligations: broker.Obligations{ForcedArgs: map[string]any{"limit": 10.0}}}, layerDecision{Decision: "allow", Obligations: broker.Obligations{ForcedArgs: map[string]any{"limit": 20.0}}})
	if d.Kind != broker.DecisionDeny {
		t.Fatal("conflicting forced args did not deny")
	}
	if _, err := parseLayer(map[string]any{"decision": "allow", "obligations": map[string]any{"teleport": true}}); err == nil {
		t.Fatal("unknown obligation accepted")
	}
}

type vetoFunc func(string) error

func (v vetoFunc) Check(_ context.Context, tool string, _ map[string]any) error { return v(tool) }

func TestPluginVeto(t *testing.T) {
	engine := NewEngine(compile(t, Source{}))
	engine.Vetoes = []Veto{vetoFunc(func(string) error { return errors.New("no") })}
	if d, _ := engine.Evaluate(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders"}, nil)); d.Kind != broker.DecisionDeny || d.Reason() != "plugin_policy_denied" {
		t.Fatalf("veto ignored: %v", d)
	}
}

func TestShadowAndHotSwap(t *testing.T) {
	engine := NewEngine(compile(t, Source{}))
	strict := compile(t, Source{Modules: map[string]string{"deny.rego": `package airlock.custom.lockdown
import rego.v1
decision := {"decision": "deny", "reasons": ["lockdown"], "obligations": {}}`}})
	var diffs int
	var mu sync.Mutex
	engine.OnShadowDiff = func(ShadowDiff) { mu.Lock(); diffs++; mu.Unlock() }
	defer engine.Close()
	engine.SetShadow(strict)
	read := func() broker.Decision {
		d, _ := engine.Evaluate(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders"}, nil))
		return d
	}
	decision := read()
	engine.flushShadow()
	if decision.Kind != broker.DecisionAllow || diffs != 1 {
		t.Fatalf("shadow affected the decision or was not compared (diffs=%d)", diffs)
	}
	engine.SetShadow(nil)
	var group sync.WaitGroup
	for i := range 50 {
		group.Go(func() {
			if i == 25 {
				engine.Swap(strict)
			}
			_ = read()
		})
	}
	group.Wait()
	if d := read(); d.Kind != broker.DecisionDeny || d.PolicyVersion != strict.Version() {
		t.Fatalf("swap not applied: %v", d)
	}
}

type fixedEngine broker.Decision

func (f fixedEngine) Evaluate(context.Context, *broker.Call) (broker.Decision, error) {
	return broker.Decision(f), nil
}

func TestMiddlewareObligations(t *testing.T) {
	var seen map[string]any
	terminal := func(_ context.Context, c *broker.Call) (*broker.Result, error) {
		seen = c.Args
		return &broker.Result{}, nil
	}
	unknown := broker.NewPipeline(terminal, Middleware(fixedEngine{Kind: broker.DecisionAllow, Obligations: broker.Obligations{RequiredUnknowns: []string{"x"}}}, nil))
	if _, err := unknown.Execute(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{}, nil)); err == nil {
		t.Fatal("unknown required obligation was not enforced")
	}
	forced := broker.NewPipeline(terminal, Middleware(fixedEngine{Kind: broker.DecisionAllow, Obligations: broker.Obligations{ForcedArgs: map[string]any{"limit": 100.0}}}, nil))
	if _, err := forced.Execute(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"limit": 9999.0}, nil)); err != nil || seen["limit"] != 100.0 {
		t.Fatalf("forced argument not applied: %v %v", seen, err)
	}
	invalid := broker.NewPipeline(terminal, Middleware(fixedEngine{Kind: broker.DecisionAllow, Obligations: broker.Obligations{ForcedArgs: map[string]any{"limit": 100.0}}}, func(context.Context, *broker.Call) error { return errors.New("bad") }))
	if _, err := invalid.Execute(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{}, nil)); err == nil {
		t.Fatal("forced arguments that break the schema were accepted")
	}
}

func TestSignedBundleLoader(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	publicDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lock.rego"), []byte("package airlock.custom.lock\nimport rego.v1\ndecision := {\"decision\": \"deny\", \"reasons\": [\"bundle_lock\"], \"obligations\": {}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var signed bytes.Buffer
	if err := BuildBundle(&signed, dir, private, "r1", nil); err != nil {
		t.Fatal(err)
	}
	served := signed.Bytes()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"r1"`)
		_, _ = w.Write(served)
	}))
	defer server.Close()
	engine := NewEngine(compile(t, Source{}))
	loader := &Loader{Engine: engine, Tools: func() []string { return []string{"k8s.list"} }, BundleURL: server.URL, PublicKeyPEM: public, Logger: engine.Logger, Client: server.Client()}
	if err := loader.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if d, _ := engine.Evaluate(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders"}, nil)); d.Reason() != "bundle_lock" {
		t.Fatalf("bundle policy not active: %v", d)
	}
	tampered := bytes.Clone(served)
	tampered[len(tampered)/2] ^= 0xff
	if _, err := ReadBundle(bytes.NewReader(tampered), public); err == nil {
		t.Fatal("tampered bundle accepted")
	}
	if _, err := ReadBundle(bytes.NewReader(served), ""); err == nil {
		t.Fatal("bundle accepted without a verification key")
	}
}

func TestMLDSABundleSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	publicDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "lock.rego"), []byte("package airlock.custom.lock\nimport rego.v1\ndecision := {\"decision\": \"deny\", \"reasons\": [\"pq_lock\"], \"obligations\": {}}\n"), 0600)
	var signed bytes.Buffer
	if err := BuildBundle(&signed, dir, private, "r1", nil); err != nil {
		t.Fatal(err)
	}
	pqPublic, pqPrivate, err := GenerateMLDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignDetached(signed.Bytes(), pqPrivate)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(sig string) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".mldsa") {
				if sig == "" {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write([]byte(sig))
				return
			}
			_, _ = w.Write(signed.Bytes())
		}))
	}
	load := func(server *httptest.Server) (*Engine, error) {
		engine := NewEngine(compile(t, Source{}))
		loader := &Loader{Engine: engine, Tools: func() []string { return []string{"k8s.list"} }, BundleURL: server.URL + "/b.tar.gz", PublicKeyPEM: public, MLDSAPublicKey: pqPublic, Logger: engine.Logger, Client: server.Client()}
		return engine, loader.Load(t.Context())
	}
	good := serve(signature)
	defer good.Close()
	engine, err := load(good)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := engine.Evaluate(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders"}, nil)); d.Reason() != "pq_lock" {
		t.Fatalf("bundle with valid ML-DSA signature not active: %v", d)
	}
	otherPublic, otherPrivate, _ := GenerateMLDSAKey()
	_ = otherPublic
	forged, _ := SignDetached(signed.Bytes(), otherPrivate)
	for name, sig := range map[string]string{"missing": "", "forged": forged} {
		server := serve(sig)
		if _, err := load(server); err == nil {
			t.Errorf("%s ML-DSA signature accepted", name)
		}
		server.Close()
	}
}

// TestForcedArgsConflictWithParamLock: obligations may only tighten static
// locks; a forced value that disagrees with a lock fails closed.
func TestForcedArgsConflictWithParamLock(t *testing.T) {
	var reached bool
	terminal := func(context.Context, *broker.Call) (*broker.Result, error) {
		reached = true
		return &broker.Result{}, nil
	}
	locked := func(args map[string]any) *broker.Call {
		c := call("k8s.list", broker.AccessRead, args, nil)
		c.Binding.ParamLocks = map[string]any{"namespace": "production", "limit": 10}
		return c
	}
	conflict := broker.NewPipeline(terminal, Middleware(fixedEngine{Kind: broker.DecisionAllow, Obligations: broker.Obligations{ForcedArgs: map[string]any{"namespace": "kube-system"}}}, nil))
	c := locked(map[string]any{"namespace": "production"})
	_, err := conflict.Execute(t.Context(), c)
	var rejection *broker.Rejection
	if err == nil || reached || !errors.As(err, &rejection) || rejection.Reason != "forced_args_conflict" || c.Decision.Kind != broker.DecisionDeny {
		t.Fatalf("conflicting forcedArgs not failed closed: %v reached=%v", err, reached)
	}
	same := broker.NewPipeline(terminal, Middleware(fixedEngine{Kind: broker.DecisionAllow, Obligations: broker.Obligations{ForcedArgs: map[string]any{"limit": 10.0, "pageSize": 5.0}}}, nil))
	if _, err := same.Execute(t.Context(), locked(map[string]any{"namespace": "production", "limit": 10})); err != nil || !reached {
		t.Fatalf("agreeing forcedArgs rejected: %v", err)
	}
}

// TestLocalChangeAppliesDespiteBundle304: a 304 from the bundle server must
// not mask a local policy change, and a broken local policy keeps the last
// good one installed.
func TestLocalChangeAppliesDespiteBundle304(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	publicDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	bundleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(bundleDir, "remote.rego"), []byte("package airlock.custom.remote\nimport rego.v1\ndecision := {\"decision\": \"allow\", \"reasons\": [], \"obligations\": {}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var signed bytes.Buffer
	if err := BuildBundle(&signed, bundleDir, private, "r1", nil); err != nil {
		t.Fatal(err)
	}
	var notModified int
	var mu sync.Mutex
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"r1"` {
			mu.Lock()
			notModified++
			mu.Unlock()
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"r1"`)
		_, _ = w.Write(signed.Bytes())
	}))
	defer server.Close()

	localDir := t.TempDir()
	local := filepath.Join(localDir, "local.rego")
	writeLocal := func(body string) {
		t.Helper()
		if err := os.WriteFile(local, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeLocal("package airlock.custom.local\nimport rego.v1\ndecision := {\"decision\": \"allow\", \"reasons\": [], \"obligations\": {}}\n")
	engine := NewEngine(compile(t, Source{}))
	loader := &Loader{Engine: engine, Tools: func() []string { return []string{"k8s.list"} }, Directory: localDir, BundleURL: server.URL, PublicKeyPEM: public, Logger: engine.Logger, Client: server.Client()}
	read := func() broker.Decision {
		d, _ := engine.Evaluate(t.Context(), call("k8s.list", broker.AccessRead, map[string]any{"namespace": "orders"}, nil))
		return d
	}
	if err := loader.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if d := read(); d.Kind != broker.DecisionAllow {
		t.Fatalf("initial policy denied: %v", d)
	}

	writeLocal("package airlock.custom.local\nimport rego.v1\ndecision := {\"decision\": \"deny\", \"reasons\": [\"local_lock\"], \"obligations\": {}}\n")
	if err := loader.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if notModified != 1 {
		t.Fatalf("second fetch was not a 304 (count=%d)", notModified)
	}
	if d := read(); d.Kind != broker.DecisionDeny || d.Reason() != "local_lock" {
		t.Fatalf("local deny ignored after bundle 304: %v", d)
	}
	version := engine.Version()

	writeLocal("package airlock.custom.local\nthis is not rego\n")
	if err := loader.Load(t.Context()); err == nil {
		t.Fatal("invalid local policy accepted")
	}
	if d := read(); d.Reason() != "local_lock" || engine.Version() != version {
		t.Fatalf("invalid local policy replaced the last good one: %v", d)
	}
}

func TestPolicyVersionFingerprintsCompiledInputs(t *testing.T) {
	version := func(tools []string, src Source) string {
		t.Helper()
		compiled, err := Compile(t.Context(), tools, src)
		if err != nil {
			t.Fatal(err)
		}
		sum := compiled.Version()
		if raw, err := hex.DecodeString(sum); err != nil || len(raw) != sha256.Size {
			t.Fatalf("version is not a full SHA-256: %q", sum)
		}
		return sum
	}

	tools := []string{"k8s.list"}
	base := version(tools, Source{})
	if got := version(tools, Source{Modules: map[string]string{}, Revision: "123"}); got != base {
		t.Fatalf("empty source with revision changed version: %q", got)
	}
	data := version(tools, Source{Data: map[string]any{"region": "a", "environment": "staging"}})
	if got := version(tools, Source{Data: map[string]any{"environment": "staging", "region": "a"}}); got != data {
		t.Fatalf("data key order changed version: %q", got)
	}
	for label, got := range map[string]string{
		"tool allow-list": version([]string{"k8s.get"}, Source{}),
		"policy data":     data,
		"custom module": version(tools, Source{Modules: map[string]string{"allow.rego": `package airlock.custom.allow
decision := {"decision": "allow"}`}}),
	} {
		if got == base {
			t.Errorf("%s did not change version", label)
		}
	}
}

func TestMergeRejectsConflictingRedactProfiles(t *testing.T) {
	decision, err := Merge(
		layerDecision{Decision: "allow", Obligations: broker.Obligations{RedactProfile: "standard"}},
		layerDecision{Decision: "allow", Obligations: broker.Obligations{RedactProfile: "strict"}},
	)
	if err != nil || decision.Kind != broker.DecisionDeny || decision.Reason() != "obligation_conflict" {
		t.Fatalf("unexpected profile conflict result: %+v %v", decision, err)
	}
}
