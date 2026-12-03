package audit

import (
	"bytes"
	"encoding/json/v2"
	"testing"
)

func TestJSONLEvent(t *testing.T) {
	var buffer bytes.Buffer
	sink := JSONL{Writer: &buffer}
	if err := sink.Write(t.Context(), Event{TraceID: "trace", Decision: "deny"}); err != nil {
		t.Fatal(err)
	}
	if bytes.Count(buffer.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("expected one JSONL record: %q", buffer.String())
	}
	var event Event
	if err := json.Unmarshal(buffer.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.TraceID != "trace" || event.Decision != "deny" {
		t.Fatalf("unexpected event: %+v", event)
	}
}
