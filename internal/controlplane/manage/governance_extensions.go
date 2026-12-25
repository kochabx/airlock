package manage

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/dataplane/policy"
)

func parseNotifyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !netguard.IsLoopbackHost(u.Hostname()))) {
		return nil, fmt.Errorf("notify webhook URL must be https (http only for loopback)")
	}
	return u, nil
}

// ListLLMRoutes returns static YAML and dynamic LLM routes.
func (s *GovernanceService) ListLLMRoutes(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	items, err := s.Store.ListLLMRoutes(ctx)
	if err != nil {
		return nil, err
	}
	static := map[string]bool{}
	if llm := s.staticConfig().LLM; llm != nil {
		for name, route := range llm.Routes {
			raw, merr := json.Marshal(route)
			if merr != nil {
				return nil, merr
			}
			static[name] = true
			items = append(items, brokercp.NamedJSONRecord{Name: name, Spec: raw, Source: "static"})
		}
	}
	return mergeNamedRecords(items, static), nil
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
	var r controlplane.LLMRoute
	if err := json.Unmarshal(spec, &r, json.RejectUnknownMembers(true)); err != nil || name == "" || len(r.Targets) == 0 {
		return fmt.Errorf("%w: invalid LLM route", brokercp.ErrGovernanceInvalid)
	}
	var providers map[string]controlplane.LLMProvider
	if llm := s.liveConfig().LLM; llm != nil {
		providers = llm.Providers
	}
	if err := controlplane.ValidateLLMRoute(name, r, providers); err != nil {
		return fmt.Errorf("%w: %w", brokercp.ErrGovernanceInvalid, err)
	}
	if err := s.Store.PutLLMRoute(ctx, name, spec, actor, brokercp.AnyGovernanceVersion); err != nil {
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
	if err := s.Store.DeleteLLMRoute(ctx, name, brokercp.AnyGovernanceVersion); err != nil {
		return err
	}
	s.sync()
	return nil
}

// ListA2AAgents returns static YAML and dynamic A2A agents.
func (s *GovernanceService) ListA2AAgents(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	items, err := s.Store.ListA2AAgents(ctx)
	if err != nil {
		return nil, err
	}
	static := map[string]bool{}
	if a2a := s.staticConfig().A2A; a2a != nil {
		for name, agent := range a2a.Agents {
			raw, merr := json.Marshal(agent)
			if merr != nil {
				return nil, merr
			}
			static[name] = true
			items = append(items, brokercp.NamedJSONRecord{Name: name, Spec: raw, Source: "static"})
		}
	}
	return mergeNamedRecords(items, static), nil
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
	var a controlplane.A2AAgent
	if err := json.Unmarshal(spec, &a, json.RejectUnknownMembers(true)); err != nil || name == "" || a.Endpoint == "" {
		return fmt.Errorf("%w: invalid A2A agent", brokercp.ErrGovernanceInvalid)
	}
	if u, err := url.Parse(a.Endpoint); err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme !=
		"http" || !netguard.IsLoopbackHost(u.Hostname()))) {
		return fmt.Errorf("%w: A2A agent endpoint must be https (http only for loopback)", brokercp.ErrGovernanceInvalid)
	}
	if a.TLS != nil && (a.TLS.CAFile != "" || a.TLS.CertFile != "" || a.TLS.KeyFile != "") {
		return fmt.Errorf("%w: dynamic A2A agents cannot configure host TLS file paths", brokercp.ErrGovernanceInvalid)
	}
	if err := s.Store.PutA2AAgent(ctx, name, spec, actor, brokercp.AnyGovernanceVersion); err != nil {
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
	if err := s.Store.DeleteA2AAgent(ctx, name, brokercp.AnyGovernanceVersion); err != nil {
		return err
	}
	s.sync()
	return nil
}

// ListComposites returns static YAML and dynamic composite tools.
func (s *GovernanceService) ListComposites(ctx context.Context) ([]brokercp.NamedJSONRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	items, err := s.Store.ListComposites(ctx)
	if err != nil {
		return nil, err
	}
	static := map[string]bool{}
	for _, comp := range s.staticConfig().Agent.Calls.Composites {
		raw, merr := json.Marshal(comp)
		if merr != nil {
			return nil, merr
		}
		static[comp.Name] = true
		items = append(items, brokercp.NamedJSONRecord{Name: comp.Name, Spec: raw, Source: "static"})
	}
	return mergeNamedRecords(items, static), nil
}

func mergeNamedRecords(items []brokercp.NamedJSONRecord, static map[string]bool) []brokercp.NamedJSONRecord {
	if len(static) == 0 {
		slices.SortFunc(items, func(a, b brokercp.NamedJSONRecord) int { return cmp.Compare(a.Name, b.Name) })
		return items
	}
	out := make([]brokercp.NamedJSONRecord, 0, len(items))
	for _, item := range items {
		if static[item.Name] && item.Source != "static" {
			continue
		}
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b brokercp.NamedJSONRecord) int { return cmp.Compare(a.Name, b.Name) })
	return out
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
	var c protocol.Composite
	if err := json.Unmarshal(spec, &c, json.RejectUnknownMembers(true)); err != nil || name == "" || len(c.Steps) == 0 {
		return fmt.Errorf("%w: invalid composite tool", brokercp.ErrGovernanceInvalid)
	}
	c.Name = name
	tools := map[string]broker.AccessLevel{}
	if s.Catalog != nil {
		if activeTools, err := s.Catalog.ListTools(ctx, "", brokercp.ToolActive); err == nil {
			for _, t := range activeTools {
				access := broker.AccessLevel(t.Spec.Access)
				if access == "" {
					access = broker.AccessRead
				}
				tools[t.ExposedName] = access
			}
		}
	}
	if err := protocol.ValidateComposites([]protocol.Composite{c}, tools); err != nil {
		return fmt.Errorf("%w: %w", brokercp.ErrGovernanceInvalid, err)
	}
	if err := s.Store.PutComposite(ctx, name, spec, actor, brokercp.AnyGovernanceVersion); err != nil {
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
	if err := s.Store.DeleteComposite(ctx, name, brokercp.AnyGovernanceVersion); err != nil {
		return err
	}
	s.sync()
	return nil
}

// ListCustomPolicies returns static directory and dynamic custom OPA policies.
func (s *GovernanceService) ListCustomPolicies(ctx context.Context) ([]brokercp.CustomPolicyRecord, error) {
	if err := s.ensureStore(); err != nil {
		return nil, err
	}
	items, err := s.Store.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	p := s.staticConfig().Policy
	items = append(items, loadStaticPolicies(p.Directory, "enforce")...)
	items = append(items, loadStaticPolicies(p.ShadowDir, "shadow")...)
	slices.SortFunc(items, func(a, b brokercp.CustomPolicyRecord) int {
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.Source, b.Source)
	})
	return items, nil
}

func loadStaticPolicies(dir, mode string) []brokercp.CustomPolicyRecord {
	if dir == "" {
		return nil
	}
	src, err := policy.LoadDirectory(dir)
	if err != nil {
		return nil
	}
	out := make([]brokercp.CustomPolicyRecord, 0, len(src.Modules))
	for rel, rego := range src.Modules {
		base := strings.TrimSuffix(rel, ".rego")
		var testRego string
		//nolint:gosec // G304: operator-configured policy directory
		if raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(base+"_test.rego"))); err == nil {
			testRego = string(raw)
		}
		out = append(out, brokercp.CustomPolicyRecord{
			Name:     base,
			Rego:     rego,
			TestRego: testRego,
			Mode:     mode,
			Enabled:  true,
			Source:   "static",
		})
	}
	return out
}

var (
	validCustomPolicyName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	regoPackageDecl       = regexp.MustCompile(`(?m)^\s*package\s+([A-Za-z0-9_.]+)`)
)

// PutCustomPolicy compiles, tests, and persists a custom OPA policy.
func (s *GovernanceService) PutCustomPolicy(ctx context.Context, rec brokercp.CustomPolicyRecord,
	actor string) (brokercp.CustomPolicyRecord, error) {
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
		return brokercp.CustomPolicyRecord{}, fmt.Errorf("%w: rego must declare a package under airlock.custom.*",
			brokercp.ErrGovernanceInvalid)
	}
	src := policy.Source{Modules: map[string]string{}}
	if s.liveConfig().Policy.Directory != "" {
		if dirSrc, err := policy.LoadDirectory(s.liveConfig().Policy.Directory); err == nil {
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
	if _, err := policy.Compile(ctx, nil, src, PolicyCompileOptions(s.liveConfig())...); err != nil {
		return brokercp.CustomPolicyRecord{}, fmt.Errorf("%w: rego compile failed: %w", brokercp.ErrGovernanceInvalid, err)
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
			return brokercp.CustomPolicyRecord{}, fmt.Errorf("%w: rego tests failed: %w", brokercp.ErrGovernanceInvalid, err)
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
	if err := s.Store.DeletePolicy(ctx, name, brokercp.AnyGovernanceVersion); err != nil {
		return err
	}
	s.sync()
	return nil
}
