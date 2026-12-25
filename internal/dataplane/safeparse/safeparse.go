// Package safeparse provides bounded, fail-closed YAML decoding helpers
// without any gateway business-package dependencies.
package safeparse

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"
)

const (
	DefaultMaxYAMLBytes = 1 << 20
	DefaultMaxYAMLDocs  = 100
	DefaultMaxYAMLNodes = 10000
	DefaultMaxYAMLDepth = 64
)

var (
	ErrTooLarge     = errors.New("safeparse: input exceeds maximum byte size")
	ErrTooManyDocs  = errors.New("safeparse: YAML stream exceeds maximum document count")
	ErrTooManyNodes = errors.New("safeparse: YAML document exceeds maximum expanded node count")
	ErrTooDeep      = errors.New("safeparse: YAML document exceeds maximum nesting depth")
)

// YAMLOptions configures bounds for DecodeYAMLStream. Zero or negative fields
// fall back to DefaultMaxYAML* constants.
type YAMLOptions struct {
	MaxBytes int
	MaxDocs  int
	MaxNodes int
	MaxDepth int
}

func (o YAMLOptions) withDefaults() YAMLOptions {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxYAMLBytes
	}
	if o.MaxDocs <= 0 {
		o.MaxDocs = DefaultMaxYAMLDocs
	}
	if o.MaxNodes <= 0 {
		o.MaxNodes = DefaultMaxYAMLNodes
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxYAMLDepth
	}
	return o
}

// DecodeYAMLStream decodes a multi-document YAML stream while enforcing byte,
// document-count, expanded node-count (alias bomb protection), and depth bounds.
// Empty/null YAML documents are skipped.
func DecodeYAMLStream(data []byte, opts YAMLOptions) ([]any, error) {
	opts = opts.withDefaults()
	if len(data) > opts.MaxBytes {
		return nil, fmt.Errorf("%w (%d > %d)", ErrTooLarge, len(data), opts.MaxBytes)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var docs []any
	for {
		var doc any
		err := decoder.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc == nil {
			continue
		}
		if len(docs) >= opts.MaxDocs {
			return nil, fmt.Errorf("%w (> %d)", ErrTooManyDocs, opts.MaxDocs)
		}
		if err := CheckValueBounds(doc, opts.MaxNodes, opts.MaxDepth); err != nil {
			return nil, err
		}
		docs = append(docs, doc)
	}
	return docs, nil
}

// CheckValueBounds verifies that a decoded value does not exceed maxNodes
// expanded nodes or maxDepth nesting levels.
func CheckValueBounds(v any, maxNodes, maxDepth int) error {
	if maxNodes <= 0 {
		maxNodes = DefaultMaxYAMLNodes
	}
	if maxDepth <= 0 {
		maxDepth = DefaultMaxYAMLDepth
	}
	_, err := countBounded(v, 0, maxNodes, 0, maxDepth)
	return err
}

func countBounded(v any, count, maxNodes, depth, maxDepth int) (int, error) {
	if depth > maxDepth {
		return count, fmt.Errorf("%w (> %d)", ErrTooDeep, maxDepth)
	}
	count++
	if count > maxNodes {
		return count, fmt.Errorf("%w (> %d)", ErrTooManyNodes, maxNodes)
	}
	var err error
	switch t := v.(type) {
	case map[string]any:
		for _, child := range t {
			count, err = countBounded(child, count, maxNodes, depth+1, maxDepth)
			if err != nil {
				return count, err
			}
		}
	case map[any]any:
		for _, child := range t {
			count, err = countBounded(child, count, maxNodes, depth+1, maxDepth)
			if err != nil {
				return count, err
			}
		}
	case []any:
		for _, child := range t {
			count, err = countBounded(child, count, maxNodes, depth+1, maxDepth)
			if err != nil {
				return count, err
			}
		}
	}
	return count, nil
}
