package plugin

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/kochabx/airlock/internal/broker"
)

const APIVersion = "airlock/v1"

// Manifest is plugin.yaml. Keys are camelCase, like every configuration file.
type Manifest struct {
	APIVersion string `json:"apiVersion"`
	Metadata   struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"metadata"`
	Spec struct {
		Upstream *Upstream           `json:"upstream"`
		Tools    []PackTool          `json:"tools"`
		Policy   string              `json:"policy"`
		Redact   map[string][]string `json:"redact"`
		Hooks    *HookSpec           `json:"hooks"`
		Requires []string            `json:"requires"`
	} `json:"spec"`
}

type PackTool struct {
	Name        string         `json:"name"`
	InputSchema map[string]any `json:"inputSchema"`
}

type Upstream struct {
	Transport  string   `json:"transport"`
	Command    string   `json:"command"`
	Args       []string `json:"args"`
	Endpoint   string   `json:"endpoint"`
	Credential string   `json:"credential"`
}

type HookSpec struct {
	Command     string   `json:"command"`
	Args        []string `json:"args"`
	Points      []string `json:"points"`
	Credentials []string `json:"credentials"`
}

// Decoder decodes one YAML document into a struct with camelCase json tags,
// rejecting unknown keys. The gateway passes its shared Viper loader.
type Decoder func(raw []byte, target any) error

// strictYAML is the fallback decoder: YAML to JSON, then a strict
// encoding/json/v2 decode, which matches the shared loader's rules.
func strictYAML(raw []byte, target any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var doc any
	if err := decoder.Decode(&doc); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("expected one YAML document")
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return json.Unmarshal(encoded, target, json.RejectUnknownMembers(true))
}

func (d Decoder) orDefault() Decoder {
	if d == nil {
		return strictYAML
	}
	return d
}

type Loaded struct {
	Manifest
	PolicySource string
	Secrets      Credentials
}

// Verifier checks a whole plugin artifact (see SignatureVerifier) before it
// is installed or loaded.
type Verifier interface {
	Verify(name string, root *os.Root) error
}

type Credentials map[string]string

func (c Credentials) Get(alias string) (string, error) {
	if value, ok := c[alias]; ok {
		return value, nil
	}
	return "", fmt.Errorf("plugin credential %q not granted", alias)
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Settings selects and authorizes plugins.
type Settings struct {
	Directory string
	Enabled   []string
	Grant     map[string]Grant
	// Decode reads plugin.yaml; nil uses the strict built-in decoder.
	Decode Decoder
}

// Grant is what an operator allows one plugin.
type Grant struct {
	Capabilities []string
	Credentials  map[string]string
}

// Discover loads and verifies every enabled plugin with its grant.
func Discover(cfg Settings, verify Verifier) ([]Loaded, error) {
	result := make([]Loaded, 0, len(cfg.Enabled))
	seen := map[string]bool{}
	for _, name := range cfg.Enabled {
		if !identifier.MatchString(name) || seen[name] {
			return nil, fmt.Errorf("invalid or duplicate plugin %q", name)
		}
		seen[name] = true
		loaded, err := discoverOne(cfg.Directory, name, cfg.Grant[name], verify, cfg.Decode)
		if err != nil {
			return nil, fmt.Errorf("plugin %s: %w", name, err)
		}
		result = append(result, loaded)
	}
	return result, nil
}

func discoverOne(directory, name string, grant Grant, verify Verifier, decode Decoder) (Loaded, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return Loaded{}, err
	}
	defer root.Close()
	artifact, err := root.OpenRoot(name)
	if err != nil {
		return Loaded{}, err
	}
	defer artifact.Close()
	return loadManifest(artifact, name, &grant, verify, decode)
}

func loadManifest(root *os.Root, name string, grant *Grant, verify Verifier, decode Decoder) (Loaded, error) {
	var out Loaded
	data, err := root.ReadFile("plugin.yaml")
	if err != nil {
		return out, err
	}
	// The signature is checked before the manifest is parsed: untrusted
	// YAML never reaches the decoder. The signed message binds the name,
	// so the name used here must be the one the manifest then declares.
	signedName := name
	if signedName == "" {
		signedName = peekName(data)
	}
	if verify != nil {
		if err := verify.Verify(signedName, root); err != nil {
			return out, err
		}
	}
	out.Manifest, err = decodeManifest(data, signedName, decode)
	if err != nil {
		return out, err
	}
	for _, capability := range out.Spec.Requires {
		if grant != nil && !slices.Contains(grant.Capabilities, capability) {
			return out, fmt.Errorf("required capability %q not granted", capability)
		}
	}
	require := func(capability string) error {
		if !slices.Contains(out.Spec.Requires, capability) {
			return fmt.Errorf("capability %q missing from requires", capability)
		}
		return nil
	}
	var aliases []string
	switch out.Metadata.Kind {
	case "Upstream":
		aliases, err = checkUpstream(root, &out, require)
	case "Pack":
		err = checkPack(root, &out, require)
	case "Hook":
		aliases, err = checkHook(root, &out, require)
	default:
		err = errors.New("unknown plugin kind")
	}
	if err != nil {
		return out, err
	}
	out.Secrets, err = grantSecrets(aliases, grant, require)
	return out, err
}

// checkUpstream validates an Upstream plugin; its credential, if any, is
// the one secret it may receive.
func checkUpstream(root *os.Root, out *Loaded, require func(string) error) ([]string, error) {
	spec := out.Spec
	var aliases []string
	var err error
	if spec.Upstream == nil || spec.Hooks != nil || len(spec.Tools) > 0 || spec.Policy != "" ||
		len(spec.Redact) > 0 {
		return nil, errors.New("Upstream requires only spec.upstream")
	}
	if err := require("upstream"); err != nil {
		return nil, err
	}
	if spec.Upstream.Transport == broker.TransportStdio {
		spec.Upstream.Command, err = resolveCommand(root, spec.Upstream.Command)
		if err != nil {
			return nil, err
		}
	}
	if err := validateUpstream(spec.Upstream); err != nil {
		return nil, err
	}
	if spec.Upstream.Credential != "" {
		aliases = append(aliases, spec.Upstream.Credential)
	}
	return aliases, nil
}

// checkPack validates a Pack plugin and reads its policy source into out.
func checkPack(root *os.Root, out *Loaded, require func(string) error) error {
	spec := out.Spec
	if spec.Upstream != nil || spec.Hooks != nil ||
		(len(spec.Tools) == 0 && spec.Policy == "" && len(spec.Redact) == 0) {
		return errors.New("kind Pack requires tools, policy or redact")
	}
	if len(spec.Tools) > 0 {
		if err := require("tools"); err != nil {
			return err
		}
	}
	if len(spec.Redact) > 0 {
		if err := require("redact"); err != nil {
			return err
		}
	}
	if spec.Policy != "" {
		if err := require("policy"); err != nil {
			return err
		}
		if !filepath.IsLocal(spec.Policy) {
			return errors.New("policy must be inside the plugin directory")
		}
		source, err := root.ReadFile(spec.Policy)
		if err != nil {
			return err
		}
		out.PolicySource = string(source)
	}
	return nil
}

// checkHook validates a Hook plugin and returns the credentials it asks for.
func checkHook(root *os.Root, out *Loaded, require func(string) error) ([]string, error) {
	spec := out.Spec
	var err error
	if spec.Hooks == nil || spec.Upstream != nil || len(spec.Tools) > 0 || spec.Policy != "" ||
		len(spec.Redact) > 0 {
		return nil, errors.New("Hook requires only spec.hooks")
	}
	if len(spec.Hooks.Points) == 0 {
		return nil, errors.New("hook requires at least one hook point")
	}
	spec.Hooks.Command, err = resolveCommand(root, spec.Hooks.Command)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, point := range spec.Hooks.Points {
		if (point != "post_call" && point != "audit_sink") || seen[point] {
			return nil, fmt.Errorf("invalid hook point %q", point)
		}
		seen[point] = true
		if err := require("hook:" + point); err != nil {
			return nil, err
		}
	}
	return spec.Hooks.Credentials, nil
}

// grantSecrets resolves each credential alias through the operator's grant
// (nil grant: validate only, resolve nothing).
func grantSecrets(aliases []string, grant *Grant, require func(string) error) (Credentials, error) {
	secrets := Credentials{}
	for _, alias := range aliases {
		if err := require("secret:" + alias); err != nil {
			return nil, err
		}
		if !envName.MatchString(alias) || strings.HasPrefix(alias, "AIRLOCK_") {
			return nil, errors.New("invalid credential grant")
		}
		if grant == nil {
			continue
		}
		source := grant.Credentials[alias]
		if !envName.MatchString(source) {
			return nil, errors.New("invalid credential grant")
		}
		value, err := envSecret(source)
		if err != nil {
			return nil, err
		}
		secrets[alias] = value
	}
	return secrets, nil
}

func resolveCommand(root *os.Root, command string) (string, error) {
	if filepath.IsAbs(command) {
		return command, nil
	}
	if !filepath.IsLocal(command) {
		return "", errors.New("command must be an absolute path or a path inside the plugin")
	}
	info, err := root.Stat(command)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", errors.New("bundled command must be an executable regular file")
	}
	return filepath.Abs(filepath.Join(root.Name(), command))
}

func decodeManifest(data []byte, name string, decode Decoder) (Manifest, error) {
	var manifest Manifest
	if err := decode.orDefault()(data, &manifest); err != nil {
		return manifest, err
	}
	actual := manifest.Metadata.Name
	if manifest.APIVersion != APIVersion || !identifier.MatchString(actual) || (name != "" && actual != name) {
		return manifest, errors.New("invalid apiVersion or metadata.name")
	}
	return manifest, nil
}

// peekName reads metadata.name from plugin.yaml without a YAML decoder: a
// line "  name: <identifier>" under "metadata:". The full decode, after
// signature verification, must agree with it.
func peekName(data []byte) string {
	inMetadata := false
	for line := range strings.SplitSeq(string(data), "\n") {
		trimmed := strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(trimmed, "metadata:"):
			inMetadata = true
		case inMetadata && strings.HasPrefix(trimmed, " "):
			key, value, ok := strings.Cut(strings.TrimSpace(trimmed), ":")
			if ok && key == "name" {
				value = strings.Trim(strings.TrimSpace(value), `"'`)
				if identifier.MatchString(value) {
					return value
				}
				return ""
			}
		case trimmed != "" && !strings.HasPrefix(trimmed, "#"):
			inMetadata = false
		}
	}
	return ""
}

func envSecret(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("missing secret environment variable %q", name)
	}
	return value, nil
}
