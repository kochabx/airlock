package egress

import (
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func BenchmarkProcess(b *testing.B) {
	line := "level=info msg=\"served\" user=alice@example.com ip=10.0.0.12 token=abc123def456 Authorization: Bearer eyJhbGciOi.payload.sig\n"
	raw := &broker.Result{Content: []string{strings.Repeat(line, 50)}}
	call := &broker.Call{Decision: broker.Decision{Obligations: broker.Obligations{RedactProfile: "strict"}}}
	p := Processor{}
	for b.Loop() {
		if _, err := p.Process(b.Context(), call, raw); err != nil {
			b.Fatal(err)
		}
	}
}
