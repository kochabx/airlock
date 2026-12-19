package controlplane

import (
	"context"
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
	return LoadContext(context.Background(), path)
}

func LoadContext(ctx context.Context, path string) (Config, error) {
	cfg, err := readMain(ctx, path)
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
	if err := loadSources(ctx, &cfg, base, validate); err != nil {
		return cfg, err
	}
	resolvePaths(&cfg, base)
	if err := checkConfig(&cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// readMain decodes the main file with defaults and environment overrides;
// unknown keys are rejected.
func readMain(ctx context.Context, path string) (Config, error) {
	var cfg Config
	raw, err := ReadFile(ctx, path)
	if err != nil {
		return cfg, err
	}
	if err := Decode(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.Audit.Failure == "" {
		cfg.Audit.Failure = "block"
	}
	if err := applyEnvOverrides(&cfg); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if ep := os.Getenv("AIRLOCK_RUNNER_ENDPOINT"); ep != "" {
		if cfg.Runtime == nil {
			cfg.Runtime = &Runtime{}
		}
		if cfg.Runtime.Endpoint == "" {
			cfg.Runtime.Endpoint = ep
		}
		if cfg.Runtime.Token.IsZero() && os.Getenv("AIRLOCK_RUNNER_TOKEN") != "" {
			cfg.Runtime.Token = SecretFromEnv("AIRLOCK_RUNNER_TOKEN")
		}
	}
	if cfg.Plugins.Directory == "" {
		cfg.Plugins.Directory = "plugins"
	}
	return cfg, nil
}

// loadSources fills upstreams and capabilities from their files, or keeps
// the inline ones; each pair is one or the other.
func loadSources(ctx context.Context, cfg *Config, base string, validate *validator.Validate) error {
	inlineServers := len(cfg.Upstreams) > 0
	inlineTools := len(cfg.Tools)+len(cfg.Rules)+len(cfg.Resources)+len(cfg.Prompts) > 0
	switch {
	case cfg.UpstreamsFile != "" && inlineServers:
		return errors.New("set either upstreamsFile or inline upstreams, not both")
	case cfg.UpstreamsFile == "" && !inlineServers && cfg.Storage.IsMemory():
		return errors.New("configure upstreamsFile or inline upstreams")
	case cfg.ExportsFile != "" && inlineTools:
		return errors.New("set either exportsFile or inline tools/rules/resources/prompts, not both")
	case cfg.ExportsFile == "" && !inlineTools && cfg.Storage.IsMemory():
		return errors.New("configure exportsFile or inline tools, rules, resources or prompts")
	}
	if cfg.UpstreamsFile != "" {
		cfg.UpstreamsFile = relative(base, cfg.UpstreamsFile)
		var sources struct {
			Upstreams map[string]Upstream `json:"upstreams" validate:"required,dive"`
		}
		if err := DecodeFileContext(ctx, cfg.UpstreamsFile, &sources); err != nil {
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
		if err := DecodeFileContext(ctx, cfg.ExportsFile, &exposure); err != nil {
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
	if cfg.Storage.IsSQLite() && cfg.Storage.Path == "" {
		cfg.Storage.Path = DefaultStatePath()
	}
	fields := []*string{
		&cfg.Plugins.Directory, &cfg.Plugins.PublicKeyFile, &cfg.Audit.File,
		&cfg.AssetsFile, &cfg.Policy.Directory, &cfg.Policy.PublicKeyFile, &cfg.Policy.MLDSAPublicKeyFile,
		&cfg.Policy.ShadowDir, &cfg.Storage.Path, &cfg.LogFile, &cfg.Audit.ForensicsFile, &cfg.Audit.ForensicsPublicKeyFile,
	}
	if cfg.Audit.FlightRecorder != nil {
		fields = append(fields, &cfg.Audit.FlightRecorder.Directory)
	}
	if t := cfg.TLS; t != nil {
		fields = append(fields, &t.CAFile, &t.CertFile, &t.KeyFile)
	}
	if r := cfg.Storage.Redis; r != nil && r.TLS != nil {
		fields = append(fields, &r.TLS.CAFile, &r.TLS.CertFile, &r.TLS.KeyFile)
	}
	if v := cfg.Secrets.Vault; v != nil && v.TLS != nil {
		fields = append(fields, &v.TLS.CAFile, &v.TLS.CertFile, &v.TLS.KeyFile)
	}
	if rt := cfg.Runtime; rt != nil && rt.TLS != nil {
		fields = append(fields, &rt.TLS.CAFile, &rt.TLS.CertFile, &rt.TLS.KeyFile)
	}
	for _, field := range fields {
		if *field != "" {
			*field = relative(base, *field)
		}
	}
	for name, o := range cfg.Secrets.OAuth {
		if o.SubjectTokenFile != "" {
			o.SubjectTokenFile = relative(base, o.SubjectTokenFile)
		}
		if o.TLS != nil {
			for _, field := range []*string{&o.TLS.CAFile, &o.TLS.CertFile, &o.TLS.KeyFile} {
				if *field != "" {
					*field = relative(base, *field)
				}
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
	for _, f := range []string{c.UpstreamsFile, c.ExportsFile} {
		if f != "" {
			files = append(files, f)
		}
	}
	if c.AssetsFile != "" {
		files = append(files, c.AssetsFile)
	}
	return files
}

// ExpandFromStore expands rules and hydrates dynamic tool exports that omit
// description or inputSchema from descriptors approved in the console.
// It returns what it had to withhold.
func ExpandFromStore(cfg *Config, reviewed *ReviewedSet) ([]string, error) {
	explicit := map[string]bool{}
	var hydrated []Tool
	var preSkipped []string
	for _, t := range cfg.Tools {
		explicit[t.Name] = true
		if t.InputSchema != nil && t.Description != "" {
			hydrated = append(hydrated, t)
			continue
		}
		var found *ReviewedTool
		if reviewed != nil {
			for i := range reviewed.Upstreams[t.Upstream].Tools {
				if reviewed.Upstreams[t.Upstream].Tools[i].Name == t.Tool {
					found = &reviewed.Upstreams[t.Upstream].Tools[i]
					break
				}
			}
		}
		if found == nil {
			preSkipped = append(preSkipped, fmt.Sprintf("tool %s: %s.%s is not approved yet", t.Name, t.Upstream, t.Tool))
			continue
		}
		if t.Description == "" {
			t.Description = found.Description
			if t.Description == "" {
				t.Description = found.Name
			}
		}
		if t.InputSchema == nil {
			t.InputSchema = closedSchema(found.InputSchema)
		}
		if t.SchemaSHA256 == "" {
			t.SchemaSHA256 = found.SHA256
		}
		if t.Access == "write" && t.Impact == "" {
			t.Impact = fmt.Sprintf("Runs %s on %s", t.Tool, t.Upstream)
		}
		hydrated = append(hydrated, t)
	}
	expanded, skipped, err := ExpandRules(cfg.Rules, reviewed, explicit)
	if err != nil {
		return nil, err
	}
	cfg.Tools = append(hydrated, expanded...)
	return append(preSkipped, skipped...), nil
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
