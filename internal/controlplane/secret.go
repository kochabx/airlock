package controlplane

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"regexp"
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
const Redacted = "[REDACTED]"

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
// Reveal, and every formatting or serialisation path prints [REDACTED], so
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

// secretHook decodes ${VAR} into SecretString fields only; every other
// string in the configuration is left exactly as written.
func secretHook(from, to reflect.Type, data any) (any, error) {
	if to != secretType {
		return data, nil
	}
	if from.Kind() != reflect.String {
		return nil, ErrPlaintextSecret
	}
	return ParseSecret(reflect.ValueOf(data).String())
}
