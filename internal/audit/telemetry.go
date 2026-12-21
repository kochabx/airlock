package audit

import (
	"context"
	"errors"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// TelemetryOptions selects the exporters: OTLP push (traces and metrics)
// and a Prometheus pull handler for metrics.
type TelemetryOptions struct {
	OTLP       bool
	Prometheus bool
}

// StartTelemetry installs the global providers. With Prometheus enabled it
// returns the /metrics handler, backed by a private registry so nothing
// else in the process leaks into it.
func StartTelemetry(ctx context.Context, opts TelemetryOptions) (func(context.Context) error, http.Handler, error) {
	noop := func(context.Context) error { return nil }
	baseOTLP := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != ""
	otlpTraces := opts.OTLP && (baseOTLP || os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") != "")
	otlpMetrics := opts.OTLP && (baseOTLP || os.Getenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT") != "")
	if !otlpTraces && !otlpMetrics && !opts.Prometheus {
		return noop, nil, nil
	}
	res := resource.NewSchemaless(attribute.String("service.name", "airlock"))
	var readers []sdkmetric.Option
	var handler http.Handler
	var shutdowns []func(context.Context) error
	if opts.Prometheus {
		registry := prometheus.NewRegistry()
		exporter, err := otelprom.New(otelprom.WithRegisterer(registry))
		if err != nil {
			return nil, nil, err
		}
		readers = append(readers, sdkmetric.WithReader(exporter))
		handler = promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
	}
	if otlpTraces {
		spans, err := otlptracehttp.New(ctx)
		if err != nil {
			return nil, nil, err
		}
		tracing := sdktrace.NewTracerProvider(sdktrace.WithBatcher(spans), sdktrace.WithResource(res))
		otel.SetTracerProvider(tracing)
		shutdowns = append(shutdowns, tracing.Shutdown)
	}
	if otlpMetrics {
		metrics, err := otlpmetrichttp.New(ctx)
		if err != nil {
			for _, f := range shutdowns {
				_ = f(ctx)
			}
			return nil, nil, err
		}
		readers = append(readers, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metrics)))
	}
	if len(readers) > 0 {
		measuring := sdkmetric.NewMeterProvider(append(readers, sdkmetric.WithResource(res))...)
		otel.SetMeterProvider(measuring)
		// Zero-initialize unlabeled security counters so Prometheus increase()
		// alerts do not miss the first event after process startup.
		initSecurity := newSecurityMetrics(measuring.Meter("airlock"))
		initSecurity.breakGlass.Add(ctx, 0)
		initSecurity.writeFailures.Add(ctx, 0)
		shutdowns = append(shutdowns, measuring.Shutdown)
	}
	return func(ctx context.Context) error {
		var errs []error
		for _, f := range shutdowns {
			errs = append(errs, f(ctx))
		}
		return errors.Join(errs...)
	}, handler, nil
}

// securityMetrics count what alerts watch for. Instruments come from the
// global provider, which forwards to whichever provider is installed.
type securityMetrics struct {
	events        metric.Int64Counter
	breakGlass    metric.Int64Counter
	writeFailures metric.Int64Counter
	injection     metric.Int64Counter
	tokens        metric.Int64Counter
}

var security = sync.OnceValue(func() securityMetrics {
	return newSecurityMetrics(otel.Meter("airlock"))
})

func newSecurityMetrics(meter metric.Meter) securityMetrics {
	events, _ := meter.Int64Counter(
		"airlock.audit.events",
		metric.WithDescription("Audit events by result and decision"),
	)
	breakGlass, _ := meter.Int64Counter(
		"airlock.approval.break_glass",
		metric.WithDescription("Break-glass approvals attempted"),
	)
	failures, _ := meter.Int64Counter(
		"airlock.audit.write_failures",
		metric.WithDescription("Audit events that could not be written"),
	)
	injection, _ := meter.Int64Counter(
		"airlock.egress.injection_suspected",
		metric.WithDescription(
			"Tool outputs that look like prompt injection, by tool and result (flagged or withheld)",
		),
	)
	tokens, _ := meter.Int64Counter(
		"airlock.egress.estimated_tokens",
		metric.WithDescription("Estimated tokens of tool output returned to models, by tool"),
	)
	return securityMetrics{
		events:        events,
		breakGlass:    breakGlass,
		writeFailures: failures,
		injection:     injection,
		tokens:        tokens,
	}
}

// MetricsSink counts every audit event it passes through, so denials,
// paused tools and break-glass approvals show up as metrics.
type MetricsSink struct{ Sink }

func (m MetricsSink) Write(ctx context.Context, event Event) error {
	err := m.Sink.Write(ctx, event)
	s := security()
	if err != nil {
		s.writeFailures.Add(ctx, 1)
	}
	s.events.Add(
		ctx,
		1,
		metric.WithAttributes(attribute.String("result", event.Result), attribute.String("decision", string(event.Decision))),
	)
	if event.Tool == "break_glass_plan" {
		s.breakGlass.Add(ctx, 1)
	}
	if event.EstimatedTokens > 0 {
		s.tokens.Add(ctx, int64(event.EstimatedTokens), metric.WithAttributes(attribute.String("tool", event.Tool)))
	}
	if len(event.Injection) > 0 {
		s.injection.Add(
			ctx,
			1,
			metric.WithAttributes(attribute.String("tool", event.Tool), attribute.String("result", event.Result)),
		)
	}
	return err
}

type Calls struct {
	tracer  trace.Tracer
	count   metric.Int64Counter
	latency metric.Float64Histogram
}

func NewCalls() (Calls, error) {
	meter := otel.Meter("airlock")
	count, err := meter.Int64Counter("airlock.tool.calls")
	if err != nil {
		return Calls{}, err
	}
	latency, err := meter.Float64Histogram("airlock.tool.duration", metric.WithUnit("ms"))
	if err != nil {
		return Calls{}, err
	}
	return Calls{tracer: otel.Tracer("airlock"), count: count, latency: latency}, nil
}

func (c Calls) Begin(ctx context.Context) (context.Context, func(string, string, string)) {
	ctx, span := c.tracer.Start(ctx, "mcp.call_tool")
	start := time.Now()
	return ctx, func(tool, decision, result string) {
		attrs := []attribute.KeyValue{
			attribute.String("tool", tool),
			attribute.String("decision", decision),
			attribute.String("result", result),
		}
		span.SetAttributes(attrs...)
		span.End()
		c.count.Add(ctx, 1, metric.WithAttributes(attrs...))
		c.latency.Record(ctx, float64(time.Since(start))/float64(time.Millisecond), metric.WithAttributes(attrs...))
	}
}

// TelemetryMiddleware records a span and metrics for every call, named the
// way the audit trail names it.
func TelemetryMiddleware(calls Calls) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			requested := call.Name
			ctx, finish := calls.Begin(ctx)
			// Use the OpenTelemetry trace ID so audit records join traces.
			if sc := trace.SpanFromContext(ctx).SpanContext(); sc.HasTraceID() {
				call.TraceID = sc.TraceID().String()
			}
			result, err := next(ctx, call)
			finish(ToolName(call, requested), string(DecisionName(call)), broker.Outcome(result, err))
			return result, err
		}
	}
}
