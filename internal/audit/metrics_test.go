package audit

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPrometheusSecurityMetrics(t *testing.T) {
	shutdown, handler, err := StartTelemetry(t.Context(), TelemetryOptions{Prometheus: true})
	if err != nil || handler == nil {
		t.Fatalf("prometheus telemetry: %v", err)
	}
	defer shutdown(t.Context())
	sink := MetricsSink{Sink: &JSONL{Writer: io.Discard}}
	for _, e := range []Event{
		{Tool: "k8s.list", Decision: "allow", Result: "success"},
		{Tool: "k8s.exec", Decision: "deny", Result: "rejected"},
		{Tool: "ops/query", Decision: "deny", Result: "schema_paused"},
		{Tool: "break_glass_plan", Decision: "allow", Result: "review_intent"},
		{Tool: "k8s.logs", Decision: "allow", Result: "success", Injection: []string{"instruction_override"}, EstimatedTokens: 120},
	} {
		if err := sink.Write(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	failing := MetricsSink{Sink: Sinks{&JSONL{Writer: failWriter{}}}}
	_ = failing.Write(t.Context(), Event{Result: "success"})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		`airlock_audit_events_total{`, `result="schema_paused"`, `airlock_approval_break_glass_total{`, `airlock_audit_write_failures_total{`, `airlock_egress_injection_suspected_total{`, `airlock_egress_estimated_tokens_total{`, `tool="k8s.logs"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
