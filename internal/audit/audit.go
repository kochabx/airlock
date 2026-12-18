// Package audit writes the fail-closed audit trail for every gateway call.
package audit

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/kochabx/airlock/internal/broker"
)

type Event = broker.AuditEvent
type Sink = broker.AuditSink

type JSONL struct {
	Writer io.Writer
	mutex  sync.Mutex
}

func (s *JSONL) Write(_ context.Context, event Event) error {
	line, err := json.Marshal(event)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	s.mutex.Lock()
	defer s.mutex.Unlock()
	n, err := s.Writer.Write(line)
	if err == nil && n != len(line) {
		return io.ErrShortWrite
	}
	return err
}

// Sinks fans an event out to every sink and fails if any of them fails.
type Sinks []Sink

func (s Sinks) Write(ctx context.Context, event Event) error {
	var errs []error
	for _, sink := range s {
		errs = append(errs, sink.Write(ctx, event))
	}
	return errors.Join(errs...)
}

// ToolName is the name recorded for a call: the requested name, or
// "unregistered" when it never resolved to an exposed capability.
func ToolName(call *broker.Call, requested string) string {
	if call.Binding.Name == "" && requested != broker.ExecutePlanTool && requested != broker.PlanStatusTool {
		return "unregistered"
	}
	return requested
}

// DecisionName is the recorded decision; calls stopped before policy count as deny.
func DecisionName(call *broker.Call) string {
	if call.Decision.Kind == "" {
		return string(broker.DecisionDeny)
	}
	return string(call.Decision.Kind)
}

func newEvent(call *broker.Call, requested, outcome, reason string) Event {
	return Event{
		Time: call.Timestamp, TraceID: call.TraceID, Principal: call.Principal.Subject, Agent: call.Principal.Agent,
		Tool: ToolName(call, requested), Decision: DecisionName(call), Result: outcome, Reason: reason,
		Environment: call.Environment(), Upstream: callUpstream(call), Scopes: callScopes(call),
		PlanID: call.PlanID, ExecutionID: call.ExecutionID, Approved: call.Approved, JITGrant: call.JITGrant,
		PolicyVersion: call.Decision.PolicyVersion, ArgumentCount: len(call.Args),
		DownstreamMS: call.DownstreamMS, EstimatedTokens: call.EstimatedTokens, Injection: call.Injection, DLPFindings: call.DLPFindings,
	}
}

func callUpstream(call *broker.Call) string {
	if route, ok := call.Facts["route"].(map[string]any); ok {
		if server, ok := route["upstream"].(string); ok && server != "" {
			return server
		}
	}
	return call.Binding.Connector
}

func callScopes(call *broker.Call) map[string][]string {
	key := call.Binding.Scope
	if !broker.IsScoped(key) {
		return nil
	}
	if key == "namespace" {
		if facts, ok := call.Facts["k8s"].(map[string]any); ok {
			if ns, ok := facts["namespace"].(string); ok && ns != "" {
				return map[string][]string{key: {ns}}
			}
		}
		if facts, ok := call.Facts["k8s_manifest"].(map[string]any); ok {
			if nss, ok := facts["namespaces"].([]string); ok && len(nss) > 0 {
				return map[string][]string{key: nss}
			}
			if ns, ok := facts["namespace"].(string); ok && ns != "" {
				return map[string][]string{key: {ns}}
			}
		}
	}
	arg := cmp.Or(call.Binding.ScopeArg, key)
	if v, ok := call.Args[arg].(string); ok && v != "" {
		return map[string][]string{key: {v}}
	}
	return nil
}

func reason(call *broker.Call, err error) string {
	var rejection *broker.Rejection
	if errors.As(err, &rejection) && rejection.Reason != "" {
		return rejection.Reason
	}
	return call.Decision.Reason()
}

// auditWriteTimeout bounds one audit write after the call returned.
const auditWriteTimeout = 10 * time.Second

const maxErrorDetailBytes = 1024

func errorDetail(err error, scrub func(string) string) string {
	if err == nil {
		return ""
	}
	var msg string
	if rejection, ok := errors.AsType[*broker.Rejection](err); ok {
		msg = strings.TrimSpace(rejection.Message)
		if rejection.Err != nil {
			cause := strings.TrimSpace(rejection.Err.Error())
			if cause != "" && (msg == "" || !strings.Contains(msg, cause)) {
				if msg == "" {
					msg = cause
				} else {
					msg = msg + ": " + cause
				}
			}
		}
	} else {
		msg = strings.TrimSpace(err.Error())
	}
	if msg == "" {
		return ""
	}
	if scrub != nil {
		msg = scrub(msg)
	} else {
		msg = strings.Join(strings.Fields(msg), " ")
	}
	if len(msg) > maxErrorDetailBytes {
		cut := maxErrorDetailBytes - 3
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut] + "..."
	}
	return msg
}

// Middleware writes exactly one event per call. With failure "block", a call
// whose event cannot be written returns an error instead of its result.
func Middleware(sink Sink, failure string, logger *slog.Logger, scrub ...func(string) string) broker.Middleware {
	var scrubber func(string) string
	if len(scrub) > 0 {
		scrubber = scrub[0]
	}
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			requested := call.Name
			result, err := next(ctx, call)
			event := newEvent(call, requested, broker.Outcome(result, err), reason(call, err))
			event.Error = errorDetail(err, scrubber)
			if event.ClientIP == "" {
				event.ClientIP = broker.ClientIPFromContext(ctx)
			}
			// The downstream change has happened: record it even when the
			// caller disconnected, within a bounded time.
			writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
			writeErr := sink.Write(writeCtx, event)
			cancel()
			if writeErr != nil {
				if logger != nil {
					logger.Warn("audit write failed", "trace_id", event.TraceID)
				}
				if failure == "block" {
					return nil, broker.Reject(broker.OutcomeAuditFailed, "audit unavailable")
				}
			}
			return result, err
		}
	}
}

// Intent returns a writer for the dispatch-intent event recorded before a plan is claimed.
func Intent(sink Sink) func(context.Context, *broker.Call) error {
	return func(ctx context.Context, call *broker.Call) error {
		return sink.Write(ctx, newEvent(call, broker.ExecutePlanTool, "dispatch_intent", call.Decision.Reason()))
	}
}
