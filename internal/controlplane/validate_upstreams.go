package controlplane

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/go-playground/validator/v10"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
)

// checkUpstreams validates every upstream and resolves its file paths.
func checkUpstreams(cfg *Config) error {
	base := filepath.Dir(cfg.Path)
	for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		source := cfg.Upstreams[name]
		if err := checkUpstream(base, name, &source, cfg.TLS); err != nil {
			return err
		}
		cfg.Upstreams[name] = source
	}
	return nil
}

func checkScope(label, scope string) error {
	if !broker.ValidToolScope(scope) {
		return fmt.Errorf("%s: invalid scope %q", label, scope)
	}
	return nil
}

func checkRules(cfg *Config) error {
	for _, tool := range cfg.Tools {
		if err := checkScope(fmt.Sprintf("tool %q", tool.Name), tool.Scope); err != nil {
			return err
		}
	}
	for i, rule := range cfg.Rules {
		if err := checkScope(fmt.Sprintf("rule %d", i+1), rule.Scope); err != nil {
			return err
		}
		for _, server := range rule.Upstreams() {
			if _, ok := cfg.Upstreams[server]; !ok {
				return fmt.Errorf("rule %d references unknown upstream %q", i+1, server)
			}
		}
		// A malformed glob would silently match nothing.
		for _, pattern := range slices.Concat(rule.Match, rule.Exclude) {
			if _, err := path.Match(pattern, ""); err != nil {
				return fmt.Errorf("rule %d: invalid pattern %q: %w", i+1, pattern, err)
			}
		}
	}
	return nil
}

// checkOpenAPI resolves the document path and checks what can be checked
// without reading it; the connector checks the rest against the document.
func checkOpenAPI(base, name string, o *OpenAPI) error {
	if o == nil {
		return nil
	}
	if o.SpecFile == "" && len(o.SpecData) == 0 {
		return fmt.Errorf("upstream %q: openapi requires specFile or inline spec", name)
	}
	if o.SpecFile != "" {
		o.SpecFile = relative(base, o.SpecFile)
	}
	names := map[string]bool{}
	for _, op := range o.Operations {
		if method, p, ok := strings.Cut(op.ID, " "); ok {
			methods := []string{"GET", "PUT", "POST", "DELETE", "PATCH", "HEAD", "OPTIONS"}
			if !slices.Contains(methods, method) || !strings.HasPrefix(p, "/") {
				return fmt.Errorf("upstream %q: operation %q must be an operationId or \"METHOD /path\"", name, op.ID)
			}
			if op.ReadOnly && method != "GET" && method != "HEAD" {
				return fmt.Errorf("upstream %q: operation %q: only GET and HEAD can be readOnly", name, op.ID)
			}
			if op.Name == "" {
				return fmt.Errorf("upstream %q: operation %q needs a name", name, op.ID)
			}
		}
		key := op.Name
		if key == "" {
			key = op.ID
		}
		if names[key] {
			return fmt.Errorf("upstream %q: tool %q is declared twice", name, key)
		}
		names[key] = true
	}
	return nil
}

// ReservedEnv reports gateway variables a tool secret may never read.
func ReservedEnv(name string) bool {
	return strings.HasPrefix(name, "AIRLOCK_") && !strings.HasPrefix(name, "AIRLOCK_TOOL_")
}

var (
	envVarNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	secretRefPrefixes = []string{
		broker.SecretPrefixStore, broker.SecretPrefixEnv, broker.SecretPrefixVault,
		broker.SecretPrefixOAuth, broker.SecretPrefixExec,
	}
)

func validSecretRef(ref string) bool {
	for _, p := range secretRefPrefixes {
		if strings.HasPrefix(ref, p) && len(ref) > len(p) {
			return true
		}
	}
	return false
}

// checkUpstream validates transport-specific endpoint/container rules, gives an https
// upstream that sets no TLS files of its own the shared tls defaults, and
// resolves paths.
func checkUpstream(base, name string, source *Upstream, defaults *TLS) error {
	if source.Transport == broker.TransportStdio {
		c := source.Container
		if c == nil || strings.TrimSpace(c.Image) == "" || strings.ContainsAny(c.Image, " \t\r\n") {
			return fmt.Errorf("upstream %q: container.image is required and cannot contain whitespace", name)
		}
		if c.Path != "" && !strings.HasPrefix(c.Path, "/") {
			return fmt.Errorf("upstream %q: container.path must start with /", name)
		}
		for k := range c.Env {
			if !envVarNamePattern.MatchString(k) || ReservedEnv(k) {
				return fmt.Errorf("upstream %q: invalid container env key %q", name, k)
			}
		}
		for k, ref := range c.SecretEnv {
			if !envVarNamePattern.MatchString(k) || ReservedEnv(k) {
				return fmt.Errorf("upstream %q: invalid container secretEnv key %q", name, k)
			}
			if !validSecretRef(ref) {
				return fmt.Errorf("upstream %q: invalid container secretEnv reference %q", name, ref)
			}
		}
		if len(c.EgressAllow) > 0 {
			if c.Network != "isolated" {
				return fmt.Errorf("upstream %q: container.egressAllow is only supported when network is isolated", name)
			}
			for _, entry := range c.EgressAllow {
				if _, err := brokercp.ParseEgressRule(entry); err != nil {
					return fmt.Errorf("upstream %q: container.egressAllow %w", name, err)
				}
			}
		}
		if len(c.Mounts) > 0 {
			if err := brokercp.ValidateRunnerMounts(c.Mounts); err != nil {
				return fmt.Errorf("upstream %q: container.mounts: %w", name, err)
			}
		}
		return nil
	}
	if err := checkOpenAPI(base, name, source.OpenAPI); err != nil {
		return err
	}
	if err := checkTLSPaths(base, "upstream "+name+".tls", source.TLS); err != nil {
		return err
	}
	endpoint, err := url.Parse(source.Endpoint)
	if err != nil || endpoint.User != nil || endpoint.Fragment != "" {
		return fmt.Errorf("invalid endpoint for upstream %q", name)
	}
	if source.SecretRef != "" && !validSecretRef(source.SecretRef) {
		return fmt.Errorf("upstream %q: invalid secretRef %q", name, source.SecretRef)
	}
	credential := source.SecretRef != ""
	if endpoint.Scheme == "http" && credential {
		return fmt.Errorf("upstream %q requires an HTTPS endpoint when credentials are configured", name)
	}
	hasTLS := source.TLS != nil && (source.TLS.CAFile != "" || source.TLS.CertFile != "" || source.TLS.KeyFile != "")
	plainAllowed := endpoint.Scheme == "http" && !credential && !hasTLS
	if endpoint.Hostname() == "" || (endpoint.Scheme != "https" && !plainAllowed) {
		return fmt.Errorf("invalid endpoint for upstream %q", name)
	}
	ApplyDefaultTLS(source, defaults)
	reserved := source.Header == "Host" || source.Header == "Cookie"
	if source.Header != "" && (!credential || http.CanonicalHeaderKey(source.Header) != source.Header || reserved) {
		return fmt.Errorf("invalid auth header for upstream %q", name)
	}
	return nil
}

var dynamicUpstreamName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

var dynamicValidator = validator.New(validator.WithRequiredStructEnabled())

// ValidateDynamicUpstream checks a DB-managed upstream and its rules before
// persistence or overlay merge.
func ValidateDynamicUpstream(cfg Config, name string, u *Upstream, rules []Rule) error {
	if !dynamicUpstreamName.MatchString(name) {
		return fmt.Errorf("invalid upstream name %q", name)
	}
	if u == nil {
		return errors.New("upstream configuration is required")
	}
	if err := dynamicValidator.Struct(u); err != nil {
		return err
	}
	if u.TLS != nil && (u.TLS.CAFile != "" || u.TLS.CertFile != "" || u.TLS.KeyFile != "") {
		return errors.New("dynamic upstreams cannot configure host TLS file paths")
	}
	if u.OpenAPI != nil && u.OpenAPI.SpecFile != "" {
		return errors.New("dynamic OpenAPI upstreams must use inline specData, not specFile")
	}
	if u.Transport == broker.TransportOpenAPI && (u.OpenAPI == nil || len(u.OpenAPI.SpecData) == 0) {
		return errors.New("openapi spec content is required")
	}
	if err := checkUpstream("", name, u, nil); err != nil {
		return err
	}
	tmp := Config{
		Upstreams: map[string]Upstream{name: *u},
		Rules:     rules,
	}
	for i, r := range rules {
		if err := dynamicValidator.Struct(r); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
		if r.Upstream != name {
			return fmt.Errorf("rule %d must target upstream %q", i+1, name)
		}
		if r.Access == string(broker.AccessWrite) && strings.TrimSpace(r.Impact) == "" {
			return fmt.Errorf("rule %d: write access requires impact", i+1)
		}
	}
	return checkRules(&tmp)
}
