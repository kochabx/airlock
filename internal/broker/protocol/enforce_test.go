package protocol

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

type stubPolicy struct {
	dec broker.Decision
	err error
}

func (s stubPolicy) Evaluate(context.Context, *broker.Call) (broker.Decision, error) {
	return s.dec, s.err
}

type stubLeaser struct {
	lease    broker.SecretLease
	released *bool
	err      error
}

func (s stubLeaser) Lease(context.Context, broker.Principal, string) (broker.SecretLease, func(context.Context) error, error) {
	if s.err != nil {
		return broker.SecretLease{}, nil, s.err
	}
	return s.lease, func(context.Context) error {
		*s.released = true
		return nil
	}, nil
}

type stubAudit struct{ err error }

func (s stubAudit) Write(context.Context, broker.AuditEvent) error { return s.err }

type stubForensics struct{ err error }

func (s stubForensics) Record(string, any) error { return s.err }

func TestExtractRequestMeta(t *testing.T) {
	req := httptest.NewRequest("POST", "/", nil)
	if _, ok := ExtractRequestMeta(req); ok {
		t.Fatal("expected false without principal")
	}
	ctx := WithPrincipal(req.Context(), broker.Principal{Subject: "alice"})
	ctx = broker.WithClientIP(ctx, "10.0.0.1")
	req = req.WithContext(ctx)
	req.Header.Set(HeaderTraceID, "trace-123")
	meta, ok := ExtractRequestMeta(req)
	if !ok || meta.Principal.Subject != "alice" || meta.ClientIP != "10.0.0.1" || meta.TraceID != "trace-123" {
		t.Fatalf("unexpected meta: %+v ok=%v", meta, ok)
	}
}

func TestEvaluatePolicyUnhonoredObligation(t *testing.T) {
	dec, unhonored, err := EvaluatePolicy(t.Context(), stubPolicy{
		dec: broker.Decision{
			Kind:        broker.DecisionAllow,
			Obligations: broker.Obligations{ForcedArgs: map[string]any{"x": 1}},
		},
	}, &broker.Call{})
	if err != nil || dec.Kind != broker.DecisionAllow || unhonored == "" {
		t.Fatalf("got dec=%+v unhonored=%q err=%v", dec, unhonored, err)
	}
}

func TestWithSecretLeaseAlwaysReleases(t *testing.T) {
	released := false
	wantErr := errors.New("downstream failed")
	err := WithSecretLease(t.Context(), stubLeaser{
		lease:    broker.SecretLease{Values: map[string]string{"token": "tok-1"}},
		released: &released,
	}, broker.Principal{Subject: "alice"}, "env:TOK", func(l broker.SecretLease) error {
		if LeaseToken(l) != "tok-1" {
			t.Fatalf("unexpected token %q", LeaseToken(l))
		}
		return wantErr
	})
	if !errors.Is(err, wantErr) || !released {
		t.Fatalf("err=%v released=%v", err, released)
	}
}

func TestRecordAndAuditFailClosed(t *testing.T) {
	dec := broker.Decision{Obligations: broker.Obligations{RecordForensics: true}}
	if err := RecordAndAudit(t.Context(), stubAudit{}, nil, dec, "t1", "payload", broker.AuditEvent{}); !errors.Is(err, ErrForensicsUnavailable) {
		t.Fatalf("expected ErrForensicsUnavailable, got %v", err)
	}
	if err := RecordAndAudit(t.Context(), stubAudit{err: errors.New("disk full")}, stubForensics{}, broker.Decision{}, "t1", nil, broker.AuditEvent{}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable, got %v", err)
	}
}
