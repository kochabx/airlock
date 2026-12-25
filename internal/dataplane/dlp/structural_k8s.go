package dlp

import "strings"

type kubernetes struct{}

func (kubernetes) ID() string { return "k8s" }

func (kubernetes) InspectNode(path, key string, value any, out []Finding) []Finding {
	switch key {
	case "kubectl.kubernetes.io/last-applied-configuration":
		out = append(out, structuralFinding(path, "k8s.last_applied"))
	case "client-key-data":
		out = append(out, structuralFinding(path, "k8s.client_key"))
	}
	node, ok := value.(map[string]any)
	if !ok {
		return out
	}
	if version, ok := node["apiVersion"].(string); ok && version != "" && node["kind"] == "Secret" {
		for _, name := range []string{"data", "stringData"} {
			if values, ok := node[name].(map[string]any); ok {
				for k := range values {
					out = append(out, structuralFinding(childPath(childPath(path, name), k), "k8s.secret"))
				}
			}
		}
	}
	if name, ok := node["name"].(string); ok && isEnvPath(path) {
		if _, hasValue := node["value"]; hasValue {
			tier, info := classifyKey(name)
			if tier == 1 {
				f := structuralFinding(childPath(path, "value"), "k8s.env")
				f.InfoType = info
				out = append(out, f)
			}
		}
	}
	return out
}

func structuralFinding(path, id string) Finding {
	return Finding{Start: -1, End: -1, Path: path, RuleID: id, InfoType: "CREDENTIAL_SECRET", Confidence: .99, Source: SourceStructural}
}

func isEnvPath(path string) bool {
	i := strings.LastIndexByte(path, '[')
	return i >= 4 && strings.HasSuffix(path[:i], ".env") && strings.HasSuffix(path, "]")
}

func declaresSecret(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && key == "kind" && strings.Trim(strings.TrimSpace(value), "\"'") == "Secret" {
			return true
		}
	}
	return false
}
