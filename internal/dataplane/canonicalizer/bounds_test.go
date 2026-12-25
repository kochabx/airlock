package canonicalizer

import (
	"strings"
	"testing"
)

// P0-18: oversized inputs and deep wrapper nesting are refused.
func TestCanonicalizerBounds(t *testing.T) {
	if _, err := Shell("echo " + strings.Repeat("a", MaxCanonicalInputBytes)); err == nil {
		t.Fatal("oversized shell accepted")
	}
	if _, err := SQL("SELECT 1 FROM t WHERE a = '" + strings.Repeat("a", MaxCanonicalInputBytes) + "'"); err == nil {
		t.Fatal("oversized SQL accepted")
	}
	deep := strings.Repeat("env ", 50) + "ls"
	if _, err := Shell(deep); err == nil {
		t.Fatal("deep wrapper nesting accepted")
	}
	nested := "ls"
	for range 12 {
		nested = "sh -c " + quote(nested)
	}
	if _, err := Shell(nested); err == nil {
		t.Fatal("deep sh -c nesting accepted")
	}
	if _, err := Shell("env sudo ls"); err != nil {
		t.Fatalf("shallow wrappers refused: %v", err)
	}
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
