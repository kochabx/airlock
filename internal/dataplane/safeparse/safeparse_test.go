package safeparse

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodeYAMLStreamMultiDoc(t *testing.T) {
	input := "a: 1\n---\nb:\n  - x\n  - y\n"
	docs, err := DecodeYAMLStream([]byte(input), YAMLOptions{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(docs) != 2 {
		t.Fatalf("got %d docs, want 2", len(docs))
	}
}

func TestDecodeYAMLStreamBillionLaughs(t *testing.T) {
	// Nested YAML anchors expanding to 4^4 = 256 nodes (below yaml.v3's built-in alias cap).
	bomb := `
a0: &a0 ["x", "x", "x", "x"]
a1: &a1 [*a0, *a0, *a0, *a0]
a2: &a2 [*a1, *a1, *a1, *a1]
a3: &a3 [*a2, *a2, *a2, *a2]
`
	_, err := DecodeYAMLStream([]byte(bomb), YAMLOptions{MaxNodes: 100})
	if !errors.Is(err, ErrTooManyNodes) {
		t.Fatalf("got err=%v, want ErrTooManyNodes", err)
	}
}

func TestDecodeYAMLStreamTooDeep(t *testing.T) {
	deep := strings.Repeat("a:\n", 20) + "  b: 1\n"
	// Use explicit nested lists to control depth cleanly.
	deep = strings.Repeat("[", 20) + "1" + strings.Repeat("]", 20)
	_, err := DecodeYAMLStream([]byte(deep), YAMLOptions{MaxDepth: 10})
	if !errors.Is(err, ErrTooDeep) {
		t.Fatalf("got err=%v, want ErrTooDeep", err)
	}
}

func TestDecodeYAMLStreamTooManyDocs(t *testing.T) {
	input := strings.Repeat("a: 1\n---\n", 5) + "b: 2\n"
	_, err := DecodeYAMLStream([]byte(input), YAMLOptions{MaxDocs: 3})
	if !errors.Is(err, ErrTooManyDocs) {
		t.Fatalf("got err=%v, want ErrTooManyDocs", err)
	}
}

func TestDecodeYAMLStreamTooLarge(t *testing.T) {
	_, err := DecodeYAMLStream([]byte("a: 123456"), YAMLOptions{MaxBytes: 4})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got err=%v, want ErrTooLarge", err)
	}
}
