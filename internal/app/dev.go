package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/accounts"

	"go.yaml.in/yaml/v3"
)

// Development gateway (`airlock dev`): one command turns a list of MCP
// servers into a local, fully governed gateway. Everything it writes lives
// in one directory: the configuration, random keys, the SQLite database, the
// audit log and the agent token. Read-only tools are exposed as read rules
// (and, with AutoApproveRead, accepted without review); everything else is a
// write rule that needs an approved plan.

// Dev identity and file names.
const (
	DevAgent       = "dev-agent"
	DevRole        = "dev"
	DevEnvironment = "development"
	devConfigFile  = "airlock.yaml"
	devEnvFile     = "dev.env"
	devTokenFile   = "agent.token"
	devTokenTTL    = 30 * 24 * time.Hour
	devSessionVar  = "AIRLOCK_DEV_SESSION_KEY"
	devSealVar     = "AIRLOCK_DEV_ENCRYPTION_KEY"
)

// DevOptions describes the gateway to prepare.
type DevOptions struct {
	// Dir holds every file the gateway writes.
	Dir string
	// Listen is a loopback host:port.
	Listen string
	// Upstreams are the MCP servers to put behind the gateway. Empty
	// reuses the configuration a previous run wrote in Dir.
	Upstreams       map[string]controlplane.Upstream
	AutoApproveRead bool
}

// DevSession is what a client needs to connect.
type DevSession struct {
	ConfigPath string
	Endpoint   string
	ConsoleURL string
	Agent      string
	Token      string
	// ReadOnly lists, per upstream, the tools exposed by its read rule.
	ReadOnly map[string][]string
	// Unreachable upstreams could not be classified; all their tools go
	// through the write rule until the next run.
	Unreachable map[string]string
}

// PrepareDev writes (or reuses) the development configuration in opts.Dir,
// loads its keys into the environment and makes sure the agent account and
// its token exist. The gateway is started separately with Serve.
func PrepareDev(ctx context.Context, opts DevOptions, logger *slog.Logger) (DevSession, error) {
	host, _, err := net.SplitHostPort(opts.Listen)
	if err != nil || !controlplane.Loopback(host) {
		return DevSession{}, fmt.Errorf("--listen must be a loopback address such as 127.0.0.1:8080, got %q", opts.Listen)
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return DevSession{}, err
	}
	dir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return DevSession{}, err
	}
	if err := loadDevKeys(filepath.Join(dir, devEnvFile)); err != nil {
		return DevSession{}, err
	}
	session := DevSession{
		ConfigPath:  filepath.Join(dir, devConfigFile),
		Endpoint:    "http://" + opts.Listen + "/mcp",
		ConsoleURL:  "http://" + opts.Listen + "/ui/",
		Agent:       DevAgent,
		ReadOnly:    map[string][]string{},
		Unreachable: map[string]string{},
	}
	if len(opts.Upstreams) == 0 {
		if _, err := os.Stat(session.ConfigPath); err != nil {
			return session, errors.New("no upstreams: pass --upstream name=url or --stdio \"name=command args\"")
		}
	} else {
		for name, settings := range opts.Upstreams {
			tools, err := discoverUpstream(ctx, settings, []controlplane.Rule{{Match: []string{"*"}}})
			if err != nil {
				session.Unreachable[name] = err.Error()
				logger.Warn("dev: upstream unreachable; all its tools will need approval", "upstream", name, "error", err)
				continue
			}
			for _, t := range tools {
				if readOnly, _ := t.Annotations["readOnlyHint"].(bool); readOnly {
					session.ReadOnly[name] = append(session.ReadOnly[name], t.Name)
				}
			}
			slices.Sort(session.ReadOnly[name])
		}
		doc, err := DevConfig(opts, dir, session.ReadOnly)
		if err != nil {
			return session, err
		}
		if err := os.WriteFile(session.ConfigPath, doc, 0o600); err != nil {
			return session, err
		}
	}
	cfg, err := controlplane.Load(session.ConfigPath)
	if err != nil {
		return session, fmt.Errorf("%s: %w", session.ConfigPath, err)
	}
	if cfg.Listen != opts.Listen {
		session.Endpoint = "http://" + cfg.Listen + "/mcp"
		session.ConsoleURL = "http://" + cfg.Listen + "/ui/"
	}
	session.Token, err = devToken(ctx, cfg, filepath.Join(dir, devTokenFile))
	return session, err
}

type devRule struct {
	Name     string   `yaml:"name"`
	Upstream string   `yaml:"upstream"`
	Prefix   string   `yaml:"prefix"`
	Match    []string `yaml:"match"`
	Access   string   `yaml:"access"`
	Roles    []string `yaml:"roles"`
	Approval bool     `yaml:"approval,omitempty"`
}

type devUpstream struct {
	Transport string   `yaml:"transport"`
	Endpoint  string   `yaml:"endpoint,omitempty"`
	Command   string   `yaml:"command,omitempty"`
	Args      []string `yaml:"args,omitempty"`
}

// DevConfig renders the development configuration: per upstream a read
// rule for the tools that declared readOnlyHint, then a write rule with
// approval for everything else (including tools added later).
func DevConfig(opts DevOptions, dir string, readOnly map[string][]string) ([]byte, error) {
	upstreams := map[string]devUpstream{}
	var rules []devRule
	for _, name := range slices.Sorted(maps.Keys(opts.Upstreams)) {
		u := opts.Upstreams[name]
		upstreams[name] = devUpstream{Transport: u.Transport, Endpoint: u.Endpoint, Command: u.Command, Args: u.Args}
		prefix := name + "."
		if names := readOnly[name]; len(names) > 0 {
			match := make([]string, len(names))
			for i, n := range names {
				match[i] = globLiteral(n)
			}
			rules = append(rules, devRule{
				Name: name + "-read", Upstream: name, Prefix: prefix, Match: match, Access: "read", Roles: []string{DevRole},
			})
		}
		rules = append(rules, devRule{
			Name: name + "-write", Upstream: name, Prefix: prefix, Match: []string{"*"}, Access: "write",
			Roles: []string{DevRole}, Approval: true,
		})
	}
	doc := map[string]any{
		"environment": DevEnvironment,
		"listen":      opts.Listen,
		"console":     map[string]any{"sessionKey": "${" + devSessionVar + "}"},
		"approval":    map[string]any{"encryptionKey": "${" + devSealVar + "}"},
		"storage":     map[string]any{"mode": controlplane.StorageSQLite, "path": filepath.Join(dir, "airlock.db")},
		"audit":       map[string]any{"file": filepath.Join(dir, "audit.jsonl"), "hashChain": true, "failure": "block"},
		"dev":         map[string]any{"autoApproveRead": opts.AutoApproveRead},
		"upstreams":   upstreams,
		"rules":       rules,
	}
	var buf bytes.Buffer
	buf.WriteString("# Written by `airlock dev`; rerun it with --upstream/--stdio to regenerate.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), enc.Close()
}

// globLiteral escapes a tool name for path.Match.
func globLiteral(name string) string {
	var b strings.Builder
	for _, r := range name {
		if strings.ContainsRune(`*?[]\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// loadDevKeys reads the development keys, creating them on first use, and
// exports them so the configuration's ${VAR} references resolve.
func loadDevKeys(path string) error {
	//nolint:gosec // G304: dev-mode state directory key file
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		var b strings.Builder
		for _, name := range []string{devSessionVar, devSealVar} {
			key := make([]byte, 32)
			_, _ = rand.Read(key)
			fmt.Fprintf(&b, "%s=%s\n", name, base64.StdEncoding.EncodeToString(key))
		}
		data = []byte(b.String())
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(scanner.Text()), "=")
		if !ok || strings.HasPrefix(key, "#") {
			continue
		}
		if _, set := os.LookupEnv(key); !set {
			if err := os.Setenv(key, value); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

// devToken makes sure the agent service account exists and returns a
// working API token, reusing the one saved by an earlier run.
func devToken(ctx context.Context, cfg controlplane.Config, path string) (string, error) {
	store, closeDB, err := OpenAccounts(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer func() { _ = closeDB() }()
	//nolint:gosec // G304: dev-mode state directory token file
	if raw, err := os.ReadFile(path); err == nil {
		token := strings.TrimSpace(string(raw))
		if u, _, err := store.Authenticate(ctx, token); err == nil && u.Username == DevAgent {
			return token, nil
		}
	}
	if _, err := store.Get(ctx, DevAgent); errors.Is(err, broker.ErrAccountNotFound) {
		profile := accounts.Profile{Roles: []string{DevRole}, Environments: []string{DevEnvironment}}
		if _, err := store.CreateService(ctx, DevAgent, profile, false); err != nil {
			return "", fmt.Errorf("create %s: %w", DevAgent, err)
		}
	} else if err != nil {
		return "", err
	}
	_, token, err := store.IssueToken(ctx, DevAgent, "airlock-dev "+time.Now().UTC().Format("2006-01-02T15:04"), devTokenTTL)
	if err != nil {
		return "", fmt.Errorf("issue token: %w", err)
	}
	return token, os.WriteFile(path, []byte(token+"\n"), 0o600)
}
