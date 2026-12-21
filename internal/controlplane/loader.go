package controlplane

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// Every configuration file goes through one convention:
//
//   - struct fields carry a single camelCase `json` tag;
//   - unknown keys are errors (json.RejectUnknownMembers(true));
//   - a file holds exactly one YAML document.

// Decode reads one YAML document into target with the shared conventions.
// A *map[string]any target keeps every key exactly (data documents).
func Decode(raw []byte, target any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("a configuration file must contain exactly one YAML document")
	}
	if m, ok := target.(*map[string]any); ok {
		if doc == nil {
			*m = map[string]any{}
			return nil
		}
		*m = doc
		return nil
	}
	if doc == nil {
		return nil
	}
	if _, ok := target.(*Config); ok {
		block, _ := doc["policy"].(map[string]any)
		guardrails, _ := block["guardrails"].(map[string]any)
		for id, value := range guardrails {
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("policy.guardrails.%s must be a boolean", id)
			}
		}
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return json.Unmarshal(encoded, target, json.RejectUnknownMembers(true))
}

// DecodeFile reads a file through an os.Root on its directory and decodes it.
func DecodeFile(path string, target any) error {
	return DecodeFileContext(context.Background(), path, target)
}

func DecodeFileContext(ctx context.Context, path string, target any) error {
	raw, err := ReadFile(ctx, path)
	if err != nil {
		return err
	}
	if err := Decode(raw, target); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// applyEnvOverrides walks target and applies non-empty AIRLOCK_* environment
// variables matching each field's JSON path (e.g. AIRLOCK_ADMIN_LISTEN,
// AIRLOCK_STORAGE_REDIS_ADDRESS) or optional `env:"..."` alias tag.
func applyEnvOverrides(target *Config) error {
	return configFields().applyEnv(reflect.ValueOf(target).Elem())
}

func (n *configField) applyEnv(v reflect.Value) error {
	if !v.IsValid() {
		return nil
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			if !slices.ContainsFunc(n.envMatchers, func(key string) bool { return os.Getenv(key) != "" }) {
				return nil
			}
			if v.Type().Elem().Kind() != reflect.Struct {
				return nil
			}
			v.Set(reflect.New(v.Type().Elem()))
		}
		v = v.Elem()
	}
	if len(n.children) != 0 {
		for _, child := range n.children {
			if err := child.applyEnv(child.field(v)); err != nil {
				return err
			}
		}
		return nil
	}
	envKey, ok := lookupEnvWithAlias(n.envKey, n.envAlias)
	if !ok {
		return nil
	}
	if v.Type() == secretType {
		v.Set(reflect.ValueOf(SecretFromEnv(envKey)))
		return nil
	}
	return setScalarOrSlice(v, envKey, os.Getenv(envKey))
}

func lookupEnvWithAlias(fullName, alias string) (string, bool) {
	if v, ok := os.LookupEnv(fullName); ok && v != "" {
		return fullName, true
	}
	if alias != "" {
		if v, ok := os.LookupEnv(alias); ok && v != "" {
			return alias, true
		}
	}
	return "", false
}

func setScalarOrSlice(fv reflect.Value, envKey, raw string) error {
	switch fv.Kind() {
	case reflect.String:
		fv.SetString(raw)
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", envKey, err)
		}
		fv.SetBool(b)
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("%s: %w", envKey, err)
		}
		fv.SetInt(n)
	case reflect.Float64:
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return fmt.Errorf("%s: %w", envKey, err)
		}
		fv.SetFloat(n)
	case reflect.Slice:
		if fv.Type().Elem().Kind() == reflect.String {
			var parts []string
			for part := range strings.SplitSeq(raw, ",") {
				if p := strings.TrimSpace(part); p != "" {
					parts = append(parts, p)
				}
			}
			fv.Set(reflect.ValueOf(parts))
		}
	default: // Compound fields are handled by their field nodes.
	}
	return nil
}

func camelToUpperSnake(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsUpper(r) && i > 0 {
			prevLower := unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1])
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if prevLower || (unicode.IsUpper(runes[i-1]) && nextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	return b.String()
}
