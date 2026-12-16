package controlplane

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"regexp"
	"strings"
)

type SecretProvider interface{ Get(string) (string, error) }
type EnvSecrets struct{}

func (EnvSecrets) Get(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("missing secret environment variable %q", name)
	}
	return value, nil
}

// Redacted is what every textual form of a SecretString prints.
const Redacted = "[redacted:secret]"

// secretReference is the only accepted spelling of a credential in
// configuration: a whole-value ${VAR} reference.
var secretReference = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)

// ErrPlaintextSecret rejects credential values that are not ${VAR}
// references, so secrets never get committed with the configuration.
var ErrPlaintextSecret = errors.New(
	"credentials must be a ${VAR} environment reference; plaintext values are not accepted",
)

// SecretString is a credential in configuration: a reference to the
// environment variable that holds it. The value is read only through
// Reveal, and every formatting or serialisation path prints [redacted:secret], so
// neither logs, %+v nor configuration snapshots can carry it.
type SecretString struct{ env string }

// SecretFromEnv refers to a variable by name (for credentials that do not
// come from configuration text, such as plugin grants).
func SecretFromEnv(name string) SecretString { return SecretString{env: name} }

// ParseSecret accepts exactly ${VAR}; the empty string is an unset secret.
func ParseSecret(text string) (SecretString, error) {
	if text == "" {
		return SecretString{}, nil
	}
	m := secretReference.FindStringSubmatch(text)
	if m == nil {
		return SecretString{}, ErrPlaintextSecret
	}
	return SecretString{env: m[1]}, nil
}

// IsZero reports an unset secret.
func (s SecretString) IsZero() bool { return s.env == "" }

// Env is the variable name (not secret; used for diagnostics).
func (s SecretString) Env() string { return s.env }

// Reveal reads the value; an unset reference or empty variable is an error.
func (s SecretString) Reveal() (string, error) {
	if s.env == "" {
		return "", errors.New("secret is not configured")
	}
	return EnvSecrets{}.Get(s.env)
}

// RevealOrEmpty reads the value, or "" when unset or missing (diagnostics).
func (s SecretString) RevealOrEmpty() string {
	if s.env == "" {
		return ""
	}
	return os.Getenv(s.env)
}

func (SecretString) String() string                  { return Redacted }
func (SecretString) GoString() string                { return Redacted }
func (SecretString) Format(f fmt.State, _ rune)      { _, _ = f.Write([]byte(Redacted)) }
func (SecretString) MarshalText() ([]byte, error)    { return []byte(Redacted), nil }
func (SecretString) MarshalJSON() ([]byte, error)    { return []byte(`"` + Redacted + `"`), nil }
func (SecretString) LogValue() slog.Value            { return slog.StringValue(Redacted) }
func (s *SecretString) UnmarshalText(b []byte) error { return s.parse(string(b)) }

func (s *SecretString) parse(text string) error {
	parsed, err := ParseSecret(text)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

var secretType = reflect.TypeFor[SecretString]()

// SecretEnvNames lists every environment variable the configuration reads
// a gateway credential from (encryption keys, session keys, Vault and IdP
// secrets). Tool secrets (secrets.env) may never point at these.
func (c Config) SecretEnvNames() []string {
	seen := map[string]bool{}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer, reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			if v.Type() == secretType {
				if s := v.Interface().(SecretString); s.env != "" {
					seen[s.env] = true
				}
				return
			}
			for i := range v.NumField() {
				if v.Type().Field(i).IsExported() {
					walk(v.Field(i))
				}
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				walk(v.Index(i))
			}
		case reflect.Map:
			for iter := v.MapRange(); iter.Next(); {
				walk(iter.Value())
			}
		default:
		}
	}
	walk(reflect.ValueOf(c))
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	return out
}

// NamedTLS pairs a config path prefix with a TLS block.
type NamedTLS struct {
	Path string
	TLS  *TLS
}

// NamedEnv pairs an environment variable name with the config path that reads it.
type NamedEnv struct {
	Env  string
	Path string
}

var tlsPtrType = reflect.TypeFor[*TLS]()

// TLSConfigs returns every non-nil *TLS block in the configuration with its dot-separated path.
func (c Config) TLSConfigs() []NamedTLS {
	var out []NamedTLS
	walkConfig(reflect.ValueOf(c), "", func(path string, v reflect.Value) bool {
		if v.Type() == tlsPtrType {
			if t := v.Interface().(*TLS); t != nil {
				out = append(out, NamedTLS{Path: path, TLS: t})
			}
			return true
		}
		return false
	})
	return out
}

// SecretEnvRefs returns every environment variable referenced by SecretString
// fields or secrets.env aliases along with its config path.
func (c Config) SecretEnvRefs() []NamedEnv {
	var out []NamedEnv
	walkConfig(reflect.ValueOf(c), "", func(path string, v reflect.Value) bool {
		if v.Type() == secretType {
			if s := v.Interface().(SecretString); s.env != "" {
				out = append(out, NamedEnv{Env: s.env, Path: path})
			}
			return true
		}
		return false
	})
	for alias, name := range c.Secrets.Env {
		if name != "" {
			out = append(out, NamedEnv{Env: name, Path: "secrets.env." + alias})
		}
	}
	return out
}

func walkConfig(v reflect.Value, path string, visit func(string, reflect.Value) bool) {
	if !v.IsValid() {
		return
	}
	if visit(path, v) {
		return
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			walkConfig(v.Elem(), path, visit)
		}
	case reflect.Struct:
		t := v.Type()
		for i := range v.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				name = f.Name
			}
			next := name
			if path != "" {
				next = path + "." + name
			}
			walkConfig(v.Field(i), next, visit)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			walkConfig(v.Index(i), path, visit)
		}
	case reflect.Map:
		for iter := v.MapRange(); iter.Next(); {
			k := fmt.Sprint(iter.Key().Interface())
			next := k
			if path != "" {
				next = path + "." + k
			}
			walkConfig(iter.Value(), next, visit)
		}
	}
}
