package egress

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// TestAnchoredRuleMatchesPattern: searching only at keyword starts finds
// exactly what the unanchored pattern finds.
func TestAnchoredRuleMatchesPattern(t *testing.T) {
	pieces := []string{
		"token", "TOKEN", "Password", "passwd", "pwd", "secret", "api_key", "API-KEY", "accesskey", "secret-key",
		"authorization", "Credentials", "client_key_data", "set-cookie", "Cookie", "tokens",
		"=", ":", " ", "\n", "\"", "'", "abc", "x\"y", "\\\"", ",", "}", "{", "ſecret", "Key", "é", "123",
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		var b strings.Builder
		for range r.IntN(16) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		text := b.String()
		want := credentialAssignment.pattern.FindAllStringSubmatchIndex(text, -1)
		got := credentialAssignment.findAll(text)
		if !slices.EqualFunc(want, got, slices.Equal) {
			t.Fatalf("%q: pattern %v, anchored %v", text, want, got)
		}
	}
}
