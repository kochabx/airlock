package audit

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestChainFileIsLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	_, file, err := OpenChain(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, second, err := OpenChain(path); err == nil {
		second.Close()
		t.Fatal("a second writer opened a locked audit chain")
	}
}

func TestSafeTraceID(t *testing.T) {
	for in, want := range map[string]string{"../../etc/x": "etcx", "abc-123": "abc-123", "": "unknown", "a/b\\c": "abc"} {
		if got := safeTraceID(in); got != want {
			t.Errorf("safeTraceID(%q) = %q, want %q", in, got, want)
		}
	}
}

type ctxSink struct{ err error }

func (s *ctxSink) Write(ctx context.Context, _ Event) error { s.err = ctx.Err(); return nil }

// TestAuditSurvivesCallerCancel: the event of a call that already ran is
// written even when the caller has gone away.
func TestAuditSurvivesCallerCancel(t *testing.T) {
	sink := &ctxSink{}
	ctx, cancel := context.WithCancel(t.Context())
	h := Middleware(sink, "block", nil)(func(context.Context, *broker.Call) (*broker.Result, error) {
		cancel()
		return &broker.Result{}, nil
	})
	if _, err := h(ctx, &broker.Call{}); err != nil {
		t.Fatal(err)
	}
	if sink.err != nil {
		t.Fatalf("audit write saw a cancelled context: %v", sink.err)
	}
}

func TestClickHouseRejectsUnsafeTable(t *testing.T) {
	if _, err := NewClickHouse("https://ch.example", "audit; DROP TABLE x", "", ""); err == nil {
		t.Fatal("unsafe table name accepted")
	}
	if _, err := NewClickHouse("http://ch.example", "audit", "", ""); err == nil {
		t.Fatal("plain-http remote ClickHouse accepted")
	}
}
