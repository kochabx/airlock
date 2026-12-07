package controlplane

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"reflect"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

// Every configuration file goes through Viper with one convention:
//
//   - struct fields carry a single camelCase `json` tag (the decoder's TagName);
//   - unknown keys are errors (UnmarshalExact);
//   - a file holds exactly one YAML document.
//
// Viper lowercases every map key it stores, which would corrupt JSON Schema
// (additionalProperties, camelCase property names) and any map keyed by
// user-chosen names. The codec below therefore stores case-sensitive
// subtrees as opaque JSON bytes, which Viper leaves alone, and a decode hook
// restores them into their target type with exact keys.

// caseSensitive are keys whose values keep their exact key spelling.
var caseSensitive = map[string]bool{
	// JSON Schema and descriptors
	"inputSchema": true, "outputSchema": true, "annotations": true, "dryRunArgs": true,
	// maps keyed by operator-chosen names
	"upstreams": true, "assets": true, "grant": true, "credentials": true, "env": true, "exec": true,
	"endpoints": true, "labels": true, "redact": true, "targets": true,
	// argument names, IdP group names, credential names and composite schemas
	"paramLocks": true, "groups": true, "contextArgs": true, "oauth": true, "composites": true,
	// multi-protocol A2A agent names and LLM provider/route names
	"agents": true, "providers": true, "routes": true,
}

// opaque is a case-sensitive YAML subtree, encoded as JSON.
type opaque []byte

type yamlCodec struct {
	// whole keeps the entire document opaque (data documents such as
	// policy data, where every key is part of a contract).
	whole bool
}

func (c yamlCodec) Decode(raw []byte, out map[string]any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("a configuration file must contain exactly one YAML document")
	}
	if c.whole {
		encoded, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		out["document"] = opaque(encoded)
		return nil
	}
	for key, value := range doc {
		wrapped, err := protect(key, value)
		if err != nil {
			return err
		}
		out[key] = wrapped
	}
	return nil
}

func (yamlCodec) Encode(map[string]any) ([]byte, error) {
	return nil, errors.New("configuration is never written through viper")
}

// protect replaces case-sensitive subtrees with opaque JSON.
func protect(key string, value any) (any, error) {
	if caseSensitive[key] && value != nil {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		return opaque(encoded), nil
	}
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			wrapped, err := protect(k, item)
			if err != nil {
				return nil, err
			}
			out[k] = wrapped
		}
		return out, nil
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			wrapped, err := protect(key, item)
			if err != nil {
				return nil, err
			}
			out[i] = wrapped
		}
		return out, nil
	}
	return value, nil
}

var opaqueType = reflect.TypeFor[opaque]()

// restore decodes an opaque subtree into its target with exact keys. Struct
// targets reject unknown members, like the rest of the file.
func restore(from, to reflect.Type, data any) (any, error) {
	if from != opaqueType {
		return data, nil
	}
	target := reflect.New(to)
	if err := json.Unmarshal(data.(opaque), target.Interface(), json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	return target.Elem().Interface(), nil
}

func newViper(whole bool) *viper.Viper {
	registry := viper.NewCodecRegistry()
	_ = registry.RegisterCodec("yaml", yamlCodec{whole: whole})
	v := viper.NewWithOptions(viper.WithCodecRegistry(registry))
	v.SetConfigType("yaml")
	return v
}

func decoderOptions(dc *mapstructure.DecoderConfig) {
	dc.TagName = "json"
	// Embedded structs (ToolSpec) contribute their fields at the same level.
	dc.Squash = true
	dc.DecodeHook = mapstructure.ComposeDecodeHookFunc(restore, secretHook, mapstructure.StringToTimeDurationHookFunc())
}

// Decode reads one YAML document into target with the shared conventions.
// A *map[string]any target keeps every key exactly (data documents).
func Decode(raw []byte, target any) error {
	if m, ok := target.(*map[string]any); ok {
		v := newViper(true)
		if err := v.ReadConfig(bytes.NewReader(raw)); err != nil {
			return err
		}
		document, _ := v.Get("document").(opaque)
		if document == nil {
			*m = map[string]any{}
			return nil
		}
		return json.Unmarshal(document, m)
	}
	v := newViper(false)
	if err := v.ReadConfig(bytes.NewReader(raw)); err != nil {
		return err
	}
	return v.UnmarshalExact(target, decoderOptions)
}

// DecodeFile reads a file through an os.Root on its directory and decodes it.
func DecodeFile(path string, target any) error {
	raw, err := readRooted(path)
	if err != nil {
		return err
	}
	if err := Decode(raw, target); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// envBindings map camelCase keys to the AIRLOCK_* variables that override them.
var envBindings = map[string]string{
	"stdio.principal": "AIRLOCK_PRINCIPAL", "stdio.agent": "AIRLOCK_AGENT", "environment": "AIRLOCK_ENVIRONMENT",
	"audit.file": "AIRLOCK_AUDIT_FILE", "listen": "AIRLOCK_LISTEN", "adminListen": "AIRLOCK_ADMIN_LISTEN",
}
