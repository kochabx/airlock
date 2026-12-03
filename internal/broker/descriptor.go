package broker

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
)

// Descriptor fully describes a capability as an MCP client sees it.
type Descriptor struct {
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	Annotations  map[string]any `json:"annotations,omitempty"`
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
}

// Fingerprint hashes the deterministic JSON encoding of a descriptor, so a
// changed description, annotation or schema (tool poisoning, rug pulls) is detected.
func Fingerprint(d Descriptor) (string, error) {
	raw, err := json.Marshal(d, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}
