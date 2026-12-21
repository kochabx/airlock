package controlplane

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
)

// EffectiveConfig is the administrator-facing projection of the serving
// configuration. Configured credentials carry only the redaction marker.
type EffectiveConfig struct {
	Version string            `json:"version"`
	Config  jsontext.Value    `json:"config"`
	Sources map[string]string `json:"sources"`
}

func ProjectEffective(version string, baseline, effective Config) (EffectiveConfig, error) {
	raw, err := json.Marshal(effective, json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true),
		json.WithMarshalers(json.MarshalFunc(func(secret SecretString) ([]byte, error) {
			if secret.IsZero() {
				return []byte(`""`), nil
			}
			return []byte(`"` + Redacted + `"`), nil
		})))
	if err != nil {
		return EffectiveConfig{}, err
	}
	sources := map[string]string{}
	for _, field := range ConfigFields() {
		if !strings.Contains(field.Path, "*") {
			sources[field.Path] = brokercp.SourceFile
		}
	}
	for _, change := range Diff(baseline, effective) {
		sources[change.Path] = brokercp.SourceDB
	}
	return EffectiveConfig{Version: version, Config: raw, Sources: sources}, nil
}

// CompareEffective uses the same typed Diff and CheckReload as file
// comparisons. Two configured secret references are reported as unverifiable
// because the server never supplies either the reference or its fingerprint.
func (e EffectiveConfig) CompareEffective(next Config) ([]Change, []string, error) {
	const placeholder = "redacted gateway credential"
	var current Config
	decodeSecret := json.UnmarshalFunc(func(data []byte, secret *SecretString) error {
		var value string
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		switch value {
		case Redacted:
			*secret = SecretFromEnv(placeholder)
		case "":
		default:
			return fmt.Errorf("invalid redacted credential in effective configuration")
		}
		return nil
	})
	if len(e.Config) == 0 || e.Config[0] != '{' {
		return nil, nil, fmt.Errorf("invalid effective configuration")
	}
	if err := json.Unmarshal(e.Config, &current, json.WithUnmarshalers(decodeSecret), json.RejectUnknownMembers(true)); err != nil {
		return nil, nil, err
	}
	configured := map[string]bool{}
	for _, ref := range next.SecretEnvRefs() {
		configured[ref.Path] = true
	}
	var unverified []string
	for _, ref := range current.SecretEnvRefs() {
		if ref.Env == placeholder && configured[ref.Path] {
			unverified = append(unverified, ref.Path)
		}
	}
	// Align only matching secret leaves. Missing or newly configured
	// credentials still appear in the shared typed diff.
	unknown := map[string]bool{}
	for _, path := range unverified {
		unknown[path] = true
	}
	changes := Diff(current, next)
	kept := changes[:0]
	for _, change := range changes {
		if !unknown[change.Path] || !change.Secret {
			kept = append(kept, change)
		}
	}
	return kept, unverified, nil
}
