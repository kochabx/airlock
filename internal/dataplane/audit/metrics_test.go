package audit

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/prometheus/prometheus/promql/parser"
	"go.yaml.in/yaml/v3"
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

func TestAlertRulesParseAndMatchMetrics(t *testing.T) {
	raw, err := os.ReadFile("testdata/alerts.prometheus.yaml")
	if err != nil {
		t.Fatalf("read alerts: %v", err)
	}
	var doc struct {
		Groups []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				Alert string `yaml:"alert"`
				Expr  string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse alerts yaml: %v", err)
	}
	if len(doc.Groups) == 0 {
		t.Fatal("expected at least one alert group")
	}

	shutdown, handler, err := StartTelemetry(t.Context(), TelemetryOptions{Prometheus: true})
	if err != nil || handler == nil {
		t.Fatalf("prometheus telemetry: %v", err)
	}
	defer func() { _ = shutdown(t.Context()) }()

	// Verify unlabeled security counters are zero-initialized at startup.
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	startupBody := w.Body.String()
	for _, want := range []string{
		"airlock_approval_break_glass_total",
		"airlock_audit_write_failures_total",
	} {
		if !strings.Contains(startupBody, want) {
			t.Errorf("startup /metrics missing zero-initialized counter %s", want)
		}
	}

	// Parse every PromQL expression and ensure all referenced metrics are known.
	known := map[string]bool{
		"airlock_audit_events_total":               true,
		"airlock_approval_break_glass_total":       true,
		"airlock_audit_write_failures_total":       true,
		"airlock_plans_unknown":                    true,
		"airlock_upstream_circuit_state":           true,
		"airlock_egress_injection_suspected_total": true,
	}
	for _, g := range doc.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" || r.Expr == "" {
				t.Errorf("incomplete alert rule in group %s: %+v", g.Name, r)
				continue
			}
			expr, err := parser.NewParser(parser.Options{}).ParseExpr(r.Expr)
			if err != nil {
				t.Errorf("alert %s invalid PromQL %q: %v", r.Alert, r.Expr, err)
				continue
			}
			parser.Inspect(expr, func(node parser.Node, _ []parser.Node) error {
				if vs, ok := node.(*parser.VectorSelector); ok && strings.HasPrefix(vs.Name, "airlock_") {
					if !known[vs.Name] {
						t.Errorf("alert %s references unknown metric %q", r.Alert, vs.Name)
					}
				}
				return nil
			})
		}
	}
}

func TestStartTelemetryOTLPNoEndpointIsNoop(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "")

	shutdown, handler, err := StartTelemetry(t.Context(), TelemetryOptions{OTLP: true})
	if err != nil {
		t.Fatalf("StartTelemetry: %v", err)
	}
	if handler != nil {
		t.Fatalf("expected nil handler when Prometheus is disabled, got %v", handler)
	}
	if err := shutdown(t.Context()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}
