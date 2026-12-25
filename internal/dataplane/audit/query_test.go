package audit

import (
	"bytes"
	"encoding/json/jsontext"
	"github.com/kochabx/airlock/internal/broker"
	"strings"
	"testing"
	"time"
)

func TestSearchPlainAndChained(t *testing.T) {
	base := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	events := []Event{
		{Time: base, TraceID: "t-1", Principal: "sre-bot", Tool: "k8s.pods_get", Decision: "allow", Result: "success"},
		{Time: base.Add(time.Minute), TraceID: "t-2", Principal: "sre-bot", Tool: "k8s.scale", Decision: "require_approval", Result: "planned", PlanID: "p-1"},
		{Time: base.Add(2 * time.Minute), TraceID: "t-2", Principal: "alice", Tool: "approve_plan", Decision: "allow", Result: "review_intent", PlanID: "p-1"},
		{Time: base.Add(3 * time.Minute), TraceID: "t-3", Principal: "orders-bot", Tool: "db.query", Decision: "deny", Result: "denied"},
	}
	var plain, chained bytes.Buffer
	plainSink, chainSink := &JSONL{Writer: &plain}, &Chained{Writer: &chained}
	for _, e := range events {
		if err := plainSink.Write(t.Context(), e); err != nil {
			t.Fatal(err)
		}
		if err := chainSink.Write(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	for name, file := range map[string]string{"plain": plain.String(), "chained": "not json\n" + chained.String()} {
		t.Run(name, func(t *testing.T) {
			find := func(q broker.AuditQuery) []string {
				t.Helper()
				var got []string
				if _, err := Search(strings.NewReader(file), q, func(e Event, raw jsontext.Value) error {
					if !strings.Contains(string(raw), e.TraceID) {
						t.Fatalf("raw event %s does not match %s", raw, e.TraceID)
					}
					got = append(got, e.TraceID+"/"+e.Result)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				return got
			}
			for _, c := range []struct {
				want string
				q    broker.AuditQuery
			}{
				{"t-2/planned,t-2/review_intent", broker.AuditQuery{TraceID: "t-2"}},
				{"t-1/success,t-2/planned", broker.AuditQuery{Subject: "sre-bot"}},
				{"t-3/denied", broker.AuditQuery{Outcome: "denied"}},
				{"t-2/review_intent", broker.AuditQuery{PlanID: "p-1", Tool: "approve_plan"}},
				{"t-2/planned,t-2/review_intent,t-3/denied", broker.AuditQuery{Since: base.Add(time.Minute)}},
				{"t-1/success,t-2/planned", broker.AuditQuery{Until: base.Add(2 * time.Minute)}},
				{"t-1/success", broker.AuditQuery{Limit: 1}},
				{"", broker.AuditQuery{TraceID: "missing"}},
			} {
				if got := strings.Join(find(c.q), ","); got != c.want {
					t.Errorf("%+v: %q, want %q", c.q, got, c.want)
				}
			}
		})
	}
}
