package protocol

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// AuditWriteTimeout bounds how long a protocol handler waits for an audit
// write before failing the request closed.
const AuditWriteTimeout = 5 * time.Second

// ErrAuditUnavailable is returned by WriteAudit when the record did not land.
var ErrAuditUnavailable = errors.New("audit sink unavailable")

// ErrForensicsUnavailable is returned by RecordForensics when policy asked
// for a forensic record that could not be written.
var ErrForensicsUnavailable = errors.New("forensics recorder unavailable")

// WriteAudit writes event with a bounded timeout that survives the caller
// cancelling. A nil sink is not an error (audit disabled).
func WriteAudit(ctx context.Context, sink broker.AuditSink, event broker.AuditEvent) error {
	if sink == nil {
		return nil
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), AuditWriteTimeout)
	defer cancel()
	if err := sink.Write(actx, event); err != nil {
		return errors.Join(ErrAuditUnavailable, err)
	}
	return nil
}

// RecordForensics writes a forensic record when the decision requires one.
// A required record with no recorder, or one that fails, is an error: the
// caller must withhold the response.
func RecordForensics(rec ForensicsRecorder, dec broker.Decision, traceID string, payload any) error {
	if !dec.Obligations.RecordForensics {
		return nil
	}
	if rec == nil {
		return ErrForensicsUnavailable
	}
	if err := rec.Record(traceID, payload); err != nil {
		return errors.Join(ErrForensicsUnavailable, err)
	}
	return nil
}

// UnhonoredObligation names the first obligation in o that a protocol
// without tool arguments (LLM, A2A) cannot enforce, or returns "". Such a
// decision must fail closed rather than run without the obligation.
func UnhonoredObligation(o broker.Obligations) string {
	switch {
	case len(o.RequiredUnknowns) > 0:
		return "required_unknowns_unsupported"
	case len(o.ForcedArgs) > 0:
		return "forced_args_unsupported"
	}
	return ""
}

// WriteSSEData writes one server-sent event. Every line of payload becomes
// its own data: line, so text carrying newlines cannot end the frame early
// or inject fields of its own.
func WriteSSEData(w io.Writer, event, payload string) error {
	var b strings.Builder
	if event != "" {
		b.WriteString("event: ")
		b.WriteString(strings.NewReplacer("\r", "", "\n", "").Replace(event))
		b.WriteByte('\n')
	}
	payload = strings.ReplaceAll(strings.ReplaceAll(payload, "\r\n", "\n"), "\r", "\n")
	for line := range strings.SplitSeq(payload, "\n") {
		b.WriteString("data: ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	_, err := io.WriteString(w, b.String())
	return err
}

// RequestMeta holds authenticated caller identity and correlation metadata
// extracted from an inbound HTTP request.
type RequestMeta struct {
	Principal broker.Principal
	TraceID   string
	ClientIP  string
}

// ExtractRequestMeta extracts the authenticated Principal, sanitized TraceID,
// and ClientIP from r. It returns false when no Principal is attached to r.
func ExtractRequestMeta(r *http.Request) (RequestMeta, bool) {
	principal, ok := PrincipalFromContext(r.Context())
	if !ok {
		return RequestMeta{}, false
	}
	return RequestMeta{
		Principal: principal,
		TraceID:   SanitizeTraceID(r.Header.Get(HeaderTraceID)),
		ClientIP:  broker.ClientIPFromContext(r.Context()),
	}, true
}

// EvaluatePolicy evaluates call against engine and checks for any obligation
// that non-argument protocols (A2A, LLM) cannot enforce.
func EvaluatePolicy(ctx context.Context, engine broker.PolicyEngine, call *broker.Call) (dec broker.Decision, unhonored string, err error) {
	dec, err = engine.Evaluate(ctx, call)
	if err != nil {
		return broker.Decision{}, "", err
	}
	return dec, UnhonoredObligation(dec.Obligations), nil
}

// WithSecretLease acquires a short-lived credential lease when ref is non-empty,
// runs fn with the lease, and always releases/zeroizes the lease afterwards.
func WithSecretLease(
	ctx context.Context,
	leaser SecretLeaser,
	principal broker.Principal,
	ref string,
	fn func(broker.SecretLease) error,
) error {
	if ref == "" || leaser == nil {
		return fn(broker.SecretLease{})
	}
	lease, release, err := leaser.Lease(ctx, principal, ref)
	if err != nil {
		return err
	}
	if release != nil {
		defer func() {
			_ = release(context.WithoutCancel(ctx))
		}()
	}
	return fn(lease)
}

// LeaseToken extracts the bearer/API token from a SecretLease.
func LeaseToken(lease broker.SecretLease) string {
	if v := lease.Values["value"]; v != "" {
		return v
	}
	return lease.Values["token"]
}

// RecordAndAudit records a forensic payload (if demanded by dec.Obligations)
// and writes the audit event fail-closed.
func RecordAndAudit(
	ctx context.Context,
	auditSink broker.AuditSink,
	forensics ForensicsRecorder,
	dec broker.Decision,
	traceID string,
	forensicPayload any,
	event broker.AuditEvent,
) error {
	if err := RecordForensics(forensics, dec, traceID, forensicPayload); err != nil {
		return err
	}
	return WriteAudit(ctx, auditSink, event)
}

// ScrubOptions computes effective content governance options from policy
// obligations and gateway defaults.
func ScrubOptions(dec broker.Decision, defaultProfile string, defaultPseudonymize bool, sessionID string) TextScrubOptions {
	profile := dec.Obligations.RedactProfile
	if profile == "" {
		profile = defaultProfile
	}
	if profile == "" {
		profile = broker.RedactStandard
	}
	return TextScrubOptions{
		RedactProfile:        profile,
		Pseudonymize:         dec.Obligations.Pseudonymize || defaultPseudonymize,
		SessionID:            sessionID,
		BlockPromptInjection: dec.Obligations.BlockPromptInjection,
	}
}
