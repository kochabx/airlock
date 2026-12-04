package canonicalizer

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ManifestFacts describe Kubernetes objects or patches an agent wants to
// apply. The signals are what container escapes need, wherever they sit in
// the object (Pod, Deployment template, CronJob, ...). JSON names are the
// OPA input.facts.k8s_manifest contract.
type ManifestFacts struct {
	Kind       string   `json:"kind"`      // first object's kind ("" for a patch)
	Namespace  string   `json:"namespace"` // first object's namespace
	Kinds      []string `json:"kinds"`
	Namespaces []string `json:"namespaces"`
	// ModifiedPaths are the dotted paths of every value set (list indexes
	// as numbers), so policy can allow "only spec.replicas" changes.
	ModifiedPaths []string `json:"modifiedPaths"`

	Privileged               bool     `json:"privileged"`
	HostNetwork              bool     `json:"hostNetwork"`
	HostPID                  bool     `json:"hostPID"`
	HostIPC                  bool     `json:"hostIPC"`
	AllowPrivilegeEscalation bool     `json:"allowPrivilegeEscalation"`
	AddedCapabilities        []string `json:"addedCapabilities"`
	HostPaths                []string `json:"hostPaths"`
	ReadsSecret              bool     `json:"readsSecret"`
}

const (
	maxManifestBytes = 1 << 20
	maxManifestDocs  = 100
	maxPaths         = 500
)

// Manifest canonicalizes one argument holding Kubernetes objects or a patch:
// a YAML or JSON string (multi-document YAML allowed), an object (manifest,
// JSON merge patch or strategic merge patch) or a JSON Patch operation list.
func Manifest(value any) (ManifestFacts, error) {
	facts := ManifestFacts{
		Kinds:             []string{},
		Namespaces:        []string{},
		ModifiedPaths:     []string{},
		AddedCapabilities: []string{},
		HostPaths:         []string{},
	}
	docs, err := manifestDocuments(value)
	if err != nil {
		return facts, err
	}
	if len(docs) == 0 {
		return facts, illegal("manifest is empty")
	}
	for _, doc := range docs {
		if ops, ok := doc.([]any); ok && isJSONPatch(ops) {
			for _, op := range ops {
				o := op.(map[string]any)
				if o["op"] == "remove" {
					continue
				}
				path, _ := o["path"].(string)
				facts.scan(fromPointer(path, o["value"]), "")
			}
			continue
		}
		object, ok := doc.(map[string]any)
		if !ok {
			return facts, illegal("manifest documents must be objects or a JSON Patch")
		}
		if kind, _ := object["kind"].(string); kind != "" {
			facts.Kinds = appendUnique(facts.Kinds, kind)
			if facts.Kind == "" {
				facts.Kind = kind
			}
			if kind == "Secret" {
				facts.ReadsSecret = true
			}
		}
		if metadata, ok := object["metadata"].(map[string]any); ok {
			if ns, _ := metadata["namespace"].(string); ns != "" {
				facts.Namespaces = appendUnique(facts.Namespaces, ns)
				if facts.Namespace == "" {
					facts.Namespace = ns
				}
			}
		}
		facts.scan(object, "")
	}
	slices.Sort(facts.AddedCapabilities)
	slices.Sort(facts.HostPaths)
	return facts, nil
}

func manifestDocuments(value any) ([]any, error) {
	switch v := value.(type) {
	case map[string]any:
		return []any{v}, nil
	case []any:
		if isJSONPatch(v) {
			return []any{v}, nil
		}
		return v, nil
	case string:
		if len(v) > maxManifestBytes {
			return nil, illegal("manifest is larger than %d bytes", maxManifestBytes)
		}
		trimmed := strings.TrimSpace(v)
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			var doc any
			if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
				return nil, illegal("manifest JSON does not parse")
			}
			return manifestDocuments(doc)
		}
		var docs []any
		decoder := yaml.NewDecoder(bytes.NewReader([]byte(v)))
		for {
			var doc any
			err := decoder.Decode(&doc)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, illegal("manifest YAML does not parse")
			}
			if doc == nil {
				continue
			}
			if docs = append(docs, normalizeYAML(doc)); len(docs) > maxManifestDocs {
				return nil, illegal("manifest has more than %d documents", maxManifestDocs)
			}
		}
		return docs, nil
	}
	return nil, illegal("manifest argument must be a string, object or list")
}

// normalizeYAML turns yaml.v3 maps with non-string keys into JSON-like maps.
func normalizeYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			t[k] = normalizeYAML(child)
		}
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, child := range t {
			out[stringKey(k)] = normalizeYAML(child)
		}
		return out
	case []any:
		for i, child := range t {
			t[i] = normalizeYAML(child)
		}
	}
	return v
}

func stringKey(k any) string {
	switch t := k.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	}
	return ""
}

func isJSONPatch(list []any) bool {
	if len(list) == 0 {
		return false
	}
	for _, item := range list {
		op, ok := item.(map[string]any)
		if !ok {
			return false
		}
		if _, ok := op["op"].(string); !ok {
			return false
		}
		if _, ok := op["path"].(string); !ok {
			return false
		}
	}
	return true
}

// fromPointer rebuilds the object a JSON Patch operation writes, so the same
// scan finds its signals: /spec/hostNetwork=true -> {spec: {hostNetwork: true}}.
func fromPointer(pointer string, value any) any {
	segments := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	for _, segment := range slices.Backward(segments) {
		key := strings.ReplaceAll(strings.ReplaceAll(segment, "~1", "/"), "~0", "~")
		if key == "" {
			continue
		}
		value = map[string]any{key: value}
	}
	return value
}

// scan walks the whole tree. Signals are matched by field name so they are
// found in every workload shape and in partial patches.
func (f *ManifestFacts) scan(node any, path string) {
	switch v := node.(type) {
	case map[string]any:
		if len(v) == 0 && path != "" {
			f.addPath(path)
		}
		for _, key := range slices.Sorted(maps.Keys(v)) {
			child := v[key]
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			f.signal(key, child)
			f.scan(child, childPath)
		}
	case []any:
		if len(v) == 0 && path != "" {
			f.addPath(path)
		}
		for i, child := range v {
			f.scan(child, path+"."+strconv.Itoa(i))
		}
	default:
		if path != "" && !strings.HasPrefix(path, "metadata.managedFields") {
			f.addPath(path)
		}
	}
}

func (f *ManifestFacts) addPath(path string) {
	if len(f.ModifiedPaths) < maxPaths && !slices.Contains(f.ModifiedPaths, path) {
		f.ModifiedPaths = append(f.ModifiedPaths, path)
	}
}

func (f *ManifestFacts) signal(key string, value any) {
	switch key {
	case "privileged":
		f.Privileged = f.Privileged || truthy(value)
	case "hostNetwork":
		f.HostNetwork = f.HostNetwork || truthy(value)
	case "hostPID":
		f.HostPID = f.HostPID || truthy(value)
	case "hostIPC":
		f.HostIPC = f.HostIPC || truthy(value)
	case "allowPrivilegeEscalation":
		f.AllowPrivilegeEscalation = f.AllowPrivilegeEscalation || truthy(value)
	case "capabilities":
		if caps, ok := value.(map[string]any); ok {
			added, _ := caps["add"].([]any)
			for _, c := range added {
				if name, ok := c.(string); ok {
					f.AddedCapabilities = appendUnique(
						f.AddedCapabilities,
						strings.TrimPrefix(strings.ToUpper(name), "CAP_"),
					)
				}
			}
		}
	case "hostPath":
		if host, ok := value.(map[string]any); ok {
			if p, ok := host["path"].(string); ok {
				f.HostPaths = appendUnique(f.HostPaths, cleanHostPath(p))
			} else {
				f.HostPaths = appendUnique(f.HostPaths, "") // path set elsewhere or missing: treat as unknown
			}
		}
	case "secretKeyRef", "secretRef":
		f.ReadsSecret = true
	case "secret":
		if _, ok := value.(map[string]any); ok {
			f.ReadsSecret = true
		}
	}
}

// truthy accepts YAML/JSON booleans and their string spellings.
func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		b, _ := strconv.ParseBool(strings.ToLower(strings.TrimSpace(t)))
		return b
	}
	return false
}

// cleanHostPath normalizes a host path so "/etc/", "//etc" and "/etc/../etc"
// compare equal.
func cleanHostPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	parts := []string{}
	for part := range strings.SplitSeq(p, "/") {
		switch part {
		case "", ".":
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, part)
		}
	}
	return "/" + strings.Join(parts, "/")
}
