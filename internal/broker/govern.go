package broker

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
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
func WriteAudit(ctx context.Context, sink AuditSink, event AuditEvent) error {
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
func RecordForensics(rec ForensicsRecorder, dec Decision, traceID string, payload any) error {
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
func UnhonoredObligation(o Obligations) string {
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
