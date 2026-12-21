package controlplane

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
)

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
	value := os.Getenv(s.env)
	if value == "" {
		return "", fmt.Errorf("missing secret environment variable %q", s.env)
	}
	return value, nil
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
	c.walkSecretRefs(func(ref NamedEnv) { seen[ref.Env] = true })
	return slices.Sorted(maps.Keys(seen))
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
	configFields().walk(reflect.ValueOf(c), "", func(path string, v reflect.Value) bool {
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
	c.walkSecretRefs(func(ref NamedEnv) { out = append(out, ref) })
	for alias, name := range c.Secrets.Env {
		if name != "" {
			out = append(out, NamedEnv{Env: name, Path: "secrets.env." + alias})
		}
	}
	return out
}

func (c Config) walkSecretRefs(visit func(NamedEnv)) {
	configFields().walk(reflect.ValueOf(c), "", func(path string, v reflect.Value) bool {
		if v.Type() != secretType {
			return false
		}
		if name := v.Interface().(SecretString).env; name != "" {
			visit(NamedEnv{Env: name, Path: path})
		}
		return true
	})
}

func (n *configField) walk(v reflect.Value, path string, visit func(string, reflect.Value) bool) {
	if !v.IsValid() || visit(path, v) {
		return
	}
	for v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	for _, child := range n.children {
		child.walk(child.field(v), joinField(path, childName(child.Path)), visit)
	}
	if n.element == nil {
		return
	}
	switch v.Kind() {
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			n.element.walk(v.Index(i), joinField(path, strconv.Itoa(i)), visit)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			n.element.walk(it.Value(), joinField(path, fmt.Sprint(it.Key().Interface())), visit)
		}
	default: // Only aggregate fields can contain nested secret references.
	}
}
