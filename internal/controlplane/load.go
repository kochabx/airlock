package controlplane

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/go-playground/validator/v10"
)

// Load runs the loading steps in order: read the main file, load the
// upstreams and exports files, resolve relative paths and check cross-field
// rules. Exposure rules stay unexpanded: the gateway expands them from the
// descriptors approved in the console (ExpandFromStore).
func Load(path string) (Config, error) {
	cfg, err := readMain(path)
	if err != nil {
		return cfg, err
	}
	validate := validator.New(validator.WithRequiredStructEnabled())
	if err := validate.Struct(cfg); err != nil {
		return cfg, err
	}
	// An absolute base keeps resolved paths stable for later consumers
	// (check, reload) that join relative settings again.
	base, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return cfg, err
	}
	// An absolute path keeps Files() and reloads stable when the working
	// directory changes.
	if cfg.Path, err = filepath.Abs(path); err != nil {
		return cfg, err
	}
	if err := loadSources(&cfg, base, validate); err != nil {
		return cfg, err
	}
	resolvePaths(&cfg, base)
	if err := checkConfig(&cfg); err != nil {
		return cfg, err
	}
	if cfg.Registry, err = LoadRegistry(cfg.RegistryFile); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// removedKeys explain configuration that moved elsewhere.
var removedKeys = []struct{ key, hint string }{
	{"identities", "callers are users now; create them in the console (serve --ui) and issue API tokens"},
	{"reviewers", "reviewers are console users with the approver role; TOTP and larkOpenId are in their profile"},
	{"adminToken", "sign in as a user with the admin role, or use that user's API token"},
	{"approval.requireTotp", "every user enrolls TOTP at first login and approvals always need it"},
	{"oidc.rolesClaim", "map roles in oidc.groups; groupsClaim may point at a roles claim such as realm_access.roles"},
	{"oidc.environmentsClaim", "grant environments in oidc.groups"},
	{"oidc.tenantClaim", "grant the tenant in oidc.groups"},
	{"oidc.ui.sessionKey", "moved to console.sessionKey"},
	{"approval.store", "moved to storage.mode: sqlite, postgres (with Redis) or memory"},
	{"approval.path", "moved to storage.path"},
	{"approval.dsn", "moved to storage.postgres.dsn"},
	{"redis", "moved to storage.redis (with storage.mode: postgres)"},
	{"exportsLockFile", "downstream tools are reviewed in the console (or `airlock exports approve`) and kept in the approval database"},
}

// readMain decodes the main file with defaults and environment overrides;
// unknown keys are rejected.
func readMain(path string) (Config, error) {
	var cfg Config
	main := newViper(false)
	main.SetDefault("audit.failure", "block")
	// A local SQLite file is the default; memory is for development only.
	main.SetDefault("storage.mode", StorageSQLite)
	for key, env := range envBindings {
		if err := main.BindEnv(key, env); err != nil {
			return cfg, err
		}
	}
	raw, err := readRooted(path)
	if err != nil {
		return cfg, err
	}
	if err := main.ReadConfig(bytes.NewReader(raw)); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	for _, m := range removedKeys {
		if main.IsSet(m.key) {
			return cfg, fmt.Errorf("%s: %s was removed: %s", path, m.key, m.hint)
		}
	}
	if err := main.UnmarshalExact(&cfg, decoderOptions); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.Plugins.Directory == "" {
		cfg.Plugins.Directory = "plugins"
	}
	return cfg, nil
}

// loadSources fills upstreams and capabilities from their files, or keeps
// the inline ones; each pair is one or the other.
func loadSources(cfg *Config, base string, validate *validator.Validate) error {
	inlineServers := len(cfg.Upstreams) > 0
	inlineTools := len(cfg.Tools)+len(cfg.Rules)+len(cfg.Resources)+len(cfg.Prompts) > 0
	switch {
	case cfg.UpstreamsFile != "" && inlineServers:
		return errors.New("set either upstreamsFile or inline upstreams, not both")
	case cfg.UpstreamsFile == "" && !inlineServers:
		return errors.New("configure upstreamsFile or inline upstreams")
	case cfg.ExportsFile != "" && inlineTools:
		return errors.New("set either exportsFile or inline tools/rules/resources/prompts, not both")
	case cfg.ExportsFile == "" && !inlineTools:
		return errors.New("configure exportsFile or inline tools, rules, resources or prompts")
	}
	if cfg.UpstreamsFile != "" {
		cfg.UpstreamsFile = relative(base, cfg.UpstreamsFile)
		var sources struct {
			Upstreams map[string]Upstream `json:"upstreams" validate:"required,dive"`
		}
		if err := DecodeFile(cfg.UpstreamsFile, &sources); err != nil {
			return err
		}
		if err := validate.Struct(sources); err != nil {
			return err
		}
		cfg.Upstreams = sources.Upstreams
	}
	if cfg.ExportsFile != "" {
		cfg.ExportsFile = relative(base, cfg.ExportsFile)
		var exposure struct {
			Tools     []Tool     `json:"tools" validate:"dive"`
			Rules     []Rule     `json:"rules" validate:"dive"`
			Resources []Resource `json:"resources" validate:"dive"`
			Prompts   []Prompt   `json:"prompts" validate:"dive"`
		}
		if err := DecodeFile(cfg.ExportsFile, &exposure); err != nil {
			return err
		}
		if err := validate.Struct(exposure); err != nil {
			return err
		}
		if len(exposure.Tools)+len(exposure.Rules)+len(exposure.Resources)+len(exposure.Prompts) == 0 {
			return fmt.Errorf("capabilities file declares no tools, rules, resources or prompts")
		}
		cfg.Tools, cfg.Rules, cfg.Resources, cfg.Prompts = exposure.Tools, exposure.Rules, exposure.Resources, exposure.Prompts
	}
	return nil
}

// resolvePaths makes every file setting absolute against the directory of
// the main file.
func resolvePaths(cfg *Config, base string) {
	if cfg.Storage.Mode == StorageSQLite && cfg.Storage.Path == "" {
		cfg.Storage.Path = DefaultStatePath()
	}
	fields := []*string{
		&cfg.Plugins.Directory, &cfg.Plugins.PublicKeyFile, &cfg.Audit.File,
		&cfg.AssetsFile, &cfg.RegistryFile, &cfg.Policy.Directory, &cfg.Policy.PublicKeyFile, &cfg.Policy.MLDSAPublicKeyFile,
		&cfg.Policy.ShadowDir, &cfg.Storage.Path, &cfg.LogFile, &cfg.Audit.ForensicsFile, &cfg.Audit.ForensicsPublicKeyFile,
	}
	if cfg.Audit.FlightRecorder != nil {
		fields = append(fields, &cfg.Audit.FlightRecorder.Directory)
	}
	if t := cfg.TLS; t != nil {
		fields = append(fields, &t.CAFile, &t.CertFile, &t.KeyFile)
	}
	if r := cfg.Storage.Redis; r != nil {
		fields = append(fields, &r.CAFile, &r.CertFile, &r.KeyFile)
	}
	if v := cfg.Secrets.Vault; v != nil {
		fields = append(fields, &v.CAFile)
	}
	for _, field := range fields {
		if *field != "" {
			*field = relative(base, *field)
		}
	}
	for name, o := range cfg.Secrets.OAuth {
		for _, field := range []*string{&o.SubjectTokenFile, &o.CAFile} {
			if *field != "" {
				*field = relative(base, *field)
			}
		}
		cfg.Secrets.OAuth[name] = o
	}
}

func relative(base, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

// Files lists every file the configuration was assembled from.
func (c Config) Files() []string {
	files := []string{c.Path}
	for _, f := range []string{c.UpstreamsFile, c.ExportsFile, c.RegistryFile} {
		if f != "" {
			files = append(files, f)
		}
	}
	if c.AssetsFile != "" {
		files = append(files, c.AssetsFile)
	}
	return files
}

// ExpandFromStore expands rules from descriptors approved in the console.
// It returns what it had to withhold.
func ExpandFromStore(cfg *Config, reviewed *ReviewedSet) ([]string, error) {
	explicit := map[string]bool{}
	for _, t := range cfg.Tools {
		explicit[t.Name] = true
	}
	expanded, skipped, err := ExpandRules(cfg.Rules, reviewed, explicit)
	if err != nil {
		return nil, err
	}
	cfg.Tools = append(cfg.Tools, expanded...)
	return skipped, nil
}

// DefaultStatePath is the SQLite database used when storage.path is not
// set: $XDG_STATE_HOME/airlock/airlock.db, else ~/.local/state/airlock/airlock.db.
func DefaultStatePath() string {
	dir := os.Getenv("XDG_STATE_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "."
		}
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "airlock", "airlock.db")
}
