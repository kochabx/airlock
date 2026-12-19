package manage

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/policy"
)

func parseNotifyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !controlplane.Loopback(u.Hostname()))) {
		return nil, fmt.Errorf("notify webhook URL must be https (http only for loopback)")
	}
	return u, nil
}

// ListLLMRoutes returns all dynamic LLM routes.
func (s *GovernanceService) ListLLMRoutes(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	return s.Store.ListLLMRoutes(ctx)
}

// PutLLMRoute validates and persists a dynamic LLM route, rejecting names
// defined in the static YAML baseline with ErrGovernanceConflict.
func (s *GovernanceService) PutLLMRoute(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	if llm := s.staticConfig().LLM; llm != nil {
		if _, static := llm.Routes[name]; static {
			return brokercp.ErrGovernanceConflict
		}
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceLLMRoutes, name)
	if err != nil {
		return err
	}
	var r controlplane.LLMRoute
	if err := json.Unmarshal(spec, &r, json.RejectUnknownMembers(true)); err != nil || name == "" || len(r.Targets) == 0 {
		return fmt.Errorf("%w: invalid LLM route", brokercp.ErrGovernanceInvalid)
	}
	for _, t := range r.Targets {
		if t.Provider == "" || t.Weight < 0 {
			return fmt.Errorf("%w: invalid LLM route target", brokercp.ErrGovernanceInvalid)
		}
		if llmCfg := s.BootCfg.LLM; llmCfg != nil {
			if _, ok := llmCfg.Providers[t.Provider]; !ok {
				return fmt.Errorf("%w: unknown LLM provider %q", brokercp.ErrGovernanceInvalid, t.Provider)
			}
		}
	}
	if err := s.Store.PutLLMRoute(ctx, name, spec, actor, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

// DeleteLLMRoute deletes a dynamic LLM route.
func (s *GovernanceService) DeleteLLMRoute(ctx context.Context, name, _ string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceLLMRoutes, name)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteLLMRoute(ctx, name, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

// ListA2AAgents returns all dynamic A2A agents.
func (s *GovernanceService) ListA2AAgents(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	return s.Store.ListA2AAgents(ctx)
}

// PutA2AAgent validates and persists a dynamic A2A agent, rejecting names
// defined in the static YAML baseline with ErrGovernanceConflict.
func (s *GovernanceService) PutA2AAgent(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	if a2a := s.staticConfig().A2A; a2a != nil {
		if _, static := a2a.Agents[name]; static {
			return brokercp.ErrGovernanceConflict
		}
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceA2AAgents, name)
	if err != nil {
		return err
	}
	var a controlplane.A2AAgent
	if err := json.Unmarshal(spec, &a, json.RejectUnknownMembers(true)); err != nil || name == "" || a.Endpoint == "" {
		return fmt.Errorf("%w: invalid A2A agent", brokercp.ErrGovernanceInvalid)
	}
	if u, err := url.Parse(a.Endpoint); err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !controlplane.Loopback(u.Hostname()))) {
		return fmt.Errorf("%w: A2A agent endpoint must be https (http only for loopback)", brokercp.ErrGovernanceInvalid)
	}
	if a.TLS != nil && (a.TLS.CAFile != "" || a.TLS.CertFile != "" || a.TLS.KeyFile != "") {
		return fmt.Errorf("%w: dynamic A2A agents cannot configure host TLS file paths", brokercp.ErrGovernanceInvalid)
	}
	if err := s.Store.PutA2AAgent(ctx, name, spec, actor, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

// DeleteA2AAgent deletes a dynamic A2A agent.
func (s *GovernanceService) DeleteA2AAgent(ctx context.Context, name, _ string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceA2AAgents, name)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteA2AAgent(ctx, name, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

// ListComposites returns all dynamic composite tools.
func (s *GovernanceService) ListComposites(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	return s.Store.ListComposites(ctx)
}

// PutComposite validates and persists a dynamic composite tool, rejecting names
// defined in the static YAML baseline with ErrGovernanceConflict.
func (s *GovernanceService) PutComposite(ctx context.Context, name string, spec jsontext.Value, actor string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	for _, existing := range s.staticConfig().Agent.Calls.Composites {
		if existing.Name == name {
			return brokercp.ErrGovernanceConflict
		}
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceComposites, name)
	if err != nil {
		return err
	}
	var c protocol.Composite
	if err := json.Unmarshal(spec, &c, json.RejectUnknownMembers(true)); err != nil || name == "" || len(c.Steps) == 0 {
		return fmt.Errorf("%w: invalid composite tool", brokercp.ErrGovernanceInvalid)
	}
	c.Name = name
	tools := map[string]broker.AccessLevel{}
	for _, t := range s.liveConfig().Tools {
		tools[t.Name] = broker.AccessLevel(t.Access)
	}
	if err := protocol.ValidateComposites([]protocol.Composite{c}, tools); err != nil {
		return fmt.Errorf("%w: %v", brokercp.ErrGovernanceInvalid, err)
	}
	if err := s.Store.PutComposite(ctx, name, spec, actor, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

// DeleteComposite deletes a dynamic composite tool.
func (s *GovernanceService) DeleteComposite(ctx context.Context, name, _ string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	version, err := s.Store.Version(ctx, brokercp.ResourceComposites, name)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteComposite(ctx, name, version); err != nil {
		return err
	}
	s.sync()
	return nil
}

// ListCustomPolicies returns all custom OPA policies.
func (s *GovernanceService) ListCustomPolicies(ctx context.Context) ([]brokercp.CustomPolicyRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	return s.Store.ListPolicies(ctx)
}

var (
	validCustomPolicyName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	regoPackageDecl       = regexp.MustCompile(`(?m)^\s*package\s+([A-Za-z0-9_.]+)`)
)

// PutCustomPolicy compiles, tests, and persists a custom OPA policy.
func (s *GovernanceService) PutCustomPolicy(ctx context.Context, rec brokercp.CustomPolicyRecord, actor string) (brokercp.CustomPolicyRecord, error) {
	if err := s.ensureStore(); err != nil {
		return brokercp.CustomPolicyRecord{}, err
	}
	if !validCustomPolicyName.MatchString(rec.Name) || strings.TrimSpace(rec.Rego) == "" {
		return brokercp.CustomPolicyRecord{}, fmt.Errorf("%w: invalid policy name or empty rego", brokercp.ErrGovernanceInvalid)
	}
	if rec.Mode != "" && rec.Mode != "enforce" && rec.Mode != "shadow" {
		return brokercp.CustomPolicyRecord{}, fmt.Errorf("%w: mode must be enforce or shadow", brokercp.ErrGovernanceInvalid)
	}
	pkgMatch := regoPackageDecl.FindStringSubmatch(rec.Rego)
	if len(pkgMatch) < 2 || !strings.HasPrefix(pkgMatch[1], "airlock.custom.") {
		return brokercp.CustomPolicyRecord{}, fmt.Errorf("%w: rego must declare a package under airlock.custom.*", brokercp.ErrGovernanceInvalid)
	}
	src := policy.Source{Modules: map[string]string{}}
	if s.BootCfg.Policy.Directory != "" {
		if dirSrc, err := policy.LoadDirectory(s.BootCfg.Policy.Directory); err == nil {
			maps.Copy(src.Modules, dirSrc.Modules)
		}
	}
	existing, err := s.Store.ListPolicies(ctx)
	if err != nil {
		return brokercp.CustomPolicyRecord{}, err
	}
	for _, p := range existing {
		if p.Enabled && p.Name != rec.Name {
			src.Modules["db_"+p.Name+".rego"] = p.Rego
		}
	}
	src.Modules["db_"+rec.Name+".rego"] = rec.Rego
	if _, err := policy.Compile(ctx, nil, src, PolicyCompileOptions(s.BootCfg)...); err != nil {
		return brokercp.CustomPolicyRecord{}, fmt.Errorf("%w: rego compile failed: %v", brokercp.ErrGovernanceInvalid, err)
	}
	if rec.TestRego != "" {
		tmpDir, err := os.MkdirTemp("", "airlock-policy-test-*")
		if err != nil {
			return brokercp.CustomPolicyRecord{}, err
		}
		defer func() { _ = os.RemoveAll(tmpDir) }()
		if err := os.WriteFile(filepath.Join(tmpDir, rec.Name+".rego"), []byte(rec.Rego), 0o600); err != nil {
			return brokercp.CustomPolicyRecord{}, err
		}
		if err := os.WriteFile(filepath.Join(tmpDir, rec.Name+"_test.rego"), []byte(rec.TestRego), 0o600); err != nil {
			return brokercp.CustomPolicyRecord{}, err
		}
		if _, err := policy.RunTests(ctx, tmpDir); err != nil {
			return brokercp.CustomPolicyRecord{}, fmt.Errorf("%w: rego tests failed: %v", brokercp.ErrGovernanceInvalid, err)
		}
	}
	saved, err := s.Store.PutPolicy(ctx, rec, actor)
	if err != nil {
		return brokercp.CustomPolicyRecord{}, err
	}
	s.sync()
	return saved, nil
}

// DeleteCustomPolicy deletes a custom OPA policy.
func (s *GovernanceService) DeleteCustomPolicy(ctx context.Context, name, _ string) error {
	if err := s.ensureStore(); err != nil {
		return err
	}
	version, err := s.Store.Version(ctx, brokercp.ResourcePolicies, name)
	if err != nil {
		return err
	}
	if err := s.Store.DeletePolicy(ctx, name, version); err != nil {
		return err
	}
	s.sync()
	return nil
}
