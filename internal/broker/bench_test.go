package broker

import (
	"context"
	"testing"
)

func BenchmarkPipeline(b *testing.B) {
	pass := func(next Handler) Handler {
		return func(ctx context.Context, c *Call) (*Result, error) { return next(ctx, c) }
	}
	p := NewPipeline(func(context.Context, *Call) (*Result, error) { return &Result{}, nil }, pass, pass, pass, pass, pass, pass, pass, pass)
	ctx := context.Background()
	for b.Loop() {
		if _, err := p.Execute(ctx, &Call{}); err != nil {
			b.Fatal(err)
		}
	}
}
