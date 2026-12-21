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
	// NamespaceMissing is set when an object of a namespaced kind names no
	// namespace: it would land in whatever namespace the client defaults to.
	NamespaceMissing bool `json:"namespaceMissing"`

	suppressPaths bool
	// seenPaths indexes ModifiedPaths, so adding one is O(1).
	seenPaths map[string]struct{}
}

const (
	maxManifestBytes = 1 << 20
	maxManifestDocs  = 100
	maxPaths         = 500
	// maxManifestNodes bounds the decoded tree, so YAML aliases cannot
	// expand a small document into a huge one.
	maxManifestNodes = 200_000
)

// clusterScoped are kinds that never take a namespace.
var clusterScoped = map[string]bool{
	"Namespace": true, "Node": true, "PersistentVolume": true, "ClusterRole": true, "ClusterRoleBinding": true,
	"CustomResourceDefinition": true, "StorageClass": true, "PriorityClass": true, "IngressClass": true,
	"RuntimeClass": true, "ValidatingWebhookConfiguration": true, "MutatingWebhookConfiguration": true,
	"ValidatingAdmissionPolicy": true, "ValidatingAdmissionPolicyBinding": true, "APIService": true,
	"CertificateSigningRequest": true, "VolumeAttachment": true, "CSIDriver": true, "CSINode": true,
	"PodSecurityPolicy": true, "ComponentStatus": true,
}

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
	if len(docs) > maxManifestDocs {
		return facts, illegal("manifest has more than %d documents", maxManifestDocs)
	}
	nodes := 0
	for _, doc := range docs {
		nodes = countNodes(doc, nodes)
		if nodes > maxManifestNodes {
			return facts, illegal("manifest expands to too many values")
		}
	}
	docs, err = expandLists(docs, 0)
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
				path, _ := o["path"].(string)
				switch o["op"] {
				case "remove":
					facts.addPath(dotted(path))
				case "move", "copy":
					// The copied value is unknown here: record both ends, and
					// treat the target as carrying whatever the source held.
					from, _ := o["from"].(string)
					if o["op"] == "move" {
						facts.addPath(dotted(from))
					}
					facts.addPath(dotted(path))
					facts.unknownPatchSignals(path)
					facts.unknownPatchSignals(from)
				default:
					facts.suppressPaths = true
					facts.scan(fromPointer(path, o["value"]), "")
					facts.suppressPaths = false
					facts.scan(o["value"], dotted(path))
				}
			}
			continue
		}
		object, ok := doc.(map[string]any)
		if !ok {
			return facts, illegal("manifest documents must be objects or a JSON Patch")
		}
		kind, _ := object["kind"].(string)
		if kind != "" {
			facts.Kinds = appendUnique(facts.Kinds, kind)
			if facts.Kind == "" {
				facts.Kind = kind
			}
			if kind == "Secret" {
				facts.ReadsSecret = true
			}
		}
		ns := ""
		if metadata, ok := object["metadata"].(map[string]any); ok {
			ns, _ = metadata["namespace"].(string)
		}
		if ns != "" {
			facts.Namespaces = appendUnique(facts.Namespaces, ns)
			if facts.Namespace == "" {
				facts.Namespace = ns
			}
		} else if kind != "" && !clusterScoped[kind] {
			facts.NamespaceMissing = true
		}
		facts.scan(object, "")
	}
	facts.seenPaths = nil // only needed while scanning
	if len(facts.ModifiedPaths) > maxPaths {
		return facts, illegal("manifest modifies more than %d paths", maxPaths)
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
			if countNodes(doc, 0) > maxManifestNodes {
				return nil, illegal("manifest YAML expands to too many values (aliases?)")
			}
			if docs = append(docs, normalizeYAML(doc)); len(docs) > maxManifestDocs {
				return nil, illegal("manifest has more than %d documents", maxManifestDocs)
			}
		}
		return docs, nil
	}
	return nil, illegal("manifest argument must be a string, object or list")
}

// expandLists replaces kind: List (and *List) objects by their items, so
// each wrapped object is checked like a top-level one.
func expandLists(docs []any, depth int) ([]any, error) {
	if depth > 4 {
		return nil, illegal("manifest lists are nested too deeply")
	}
	out := make([]any, 0, len(docs))
	for _, doc := range docs {
		object, ok := doc.(map[string]any)
		kind, _ := object["kind"].(string)
		items, isList := object["items"].([]any)
		if !ok || !isList || !strings.HasSuffix(kind, "List") {
			out = append(out, doc)
			if len(out) > maxManifestDocs {
				return nil, illegal("manifest has too many objects")
			}
			continue
		}
		expanded, err := expandLists(items, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, expanded...)
		if len(out) > maxManifestDocs {
			return nil, illegal("manifest has too many objects")
		}
	}
	return out, nil
}

// dotted turns a JSON pointer into the dotted ModifiedPaths form.
func dotted(pointer string) string {
	segments := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	for i, segment := range segments {
		segments[i] = strings.ReplaceAll(strings.ReplaceAll(segment, "~1", "/"), "~0", "~")
	}
	return strings.Join(segments, ".")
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

// countNodes counts values up to limit+1; shared (aliased) subtrees count
// once per reference, as they would after expansion.
func countNodes(v any, n int) int {
	n++
	if n > maxManifestNodes {
		return n
	}
	switch t := v.(type) {
	case map[string]any:
		for _, child := range t {
			if n = countNodes(child, n); n > maxManifestNodes {
				return n
			}
		}
	case map[any]any:
		for _, child := range t {
			if n = countNodes(child, n); n > maxManifestNodes {
				return n
			}
		}
	case []any:
		for _, child := range t {
			if n = countNodes(child, n); n > maxManifestNodes {
				return n
			}
		}
	}
	return n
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
// Numeric and "-" segments become lists, so /capabilities/add/0 is seen as
// an added capability.
func fromPointer(pointer string, value any) any {
	segments := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	for _, segment := range slices.Backward(segments) {
		key := strings.ReplaceAll(strings.ReplaceAll(segment, "~1", "/"), "~0", "~")
		if key == "" {
			continue
		}
		if _, err := strconv.Atoi(key); err == nil || key == "-" {
			value = []any{value}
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
	if f.suppressPaths || path == "" {
		return
	}
	// One past the limit is kept so Manifest can reject the manifest.
	if len(f.ModifiedPaths) > maxPaths {
		return
	}
	if f.seenPaths == nil {
		f.seenPaths = make(map[string]struct{}, 64)
	}
	if _, seen := f.seenPaths[path]; !seen {
		f.seenPaths[path] = struct{}{}
		f.ModifiedPaths = append(f.ModifiedPaths, path)
	}
}

func (f *ManifestFacts) unknownPatchSignals(pointer string) {
	for part := range strings.SplitSeq(dotted(pointer), ".") {
		switch part {
		case "hostPath":
			f.signal(part, map[string]any{})
		case "capabilities":
			f.signal(part, map[string]any{"add": []any{"*"}})
		case "secret":
			f.signal(part, map[string]any{})
		default:
			f.signal(part, true)
		}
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
