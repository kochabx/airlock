package audit

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/broker"
	"io"
	"strings"
	"testing"
	"time"
)

// SearchNewest agrees with a full forward scan for every chunk size,
// including chunks smaller than one line, and stops early when it can.
func TestSearchNewestMatchesForwardScan(t *testing.T) {
	var file bytes.Buffer
	sink := &Chained{Writer: &file}
	now := time.Now().UTC()
	for i := range 40 {
		tool := "k8s.list"
		if i%3 == 0 {
			tool = "k8s.scale"
		}
		if err := sink.Write(t.Context(), Event{Time: now.Add(time.Duration(i) * time.Second), TraceID: fmt.Sprintf("t-%02d", i), Tool: tool, Result: "denied"}); err != nil {
			t.Fatal(err)
		}
	}
	file.WriteString("not json\n\n")
	data := file.Bytes()
	for _, limit := range []int{0, 1, 5, 100} {
		q := broker.AuditQuery{Tool: "k8s.scale", Limit: limit}
		var want []string
		_, _ = Search(bytes.NewReader(data), broker.AuditQuery{Tool: "k8s.scale"}, func(e Event, _ jsontext.Value) error {
			want = append(want, e.TraceID)
			return nil
		})
		if limit > 0 && len(want) > limit {
			want = want[len(want)-limit:]
		}
		for _, chunk := range []int64{7, 100, 64 << 10} {
			searchChunk = chunk
			got, err := SearchNewest(t.Context(), bytes.NewReader(data), int64(len(data)), q)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for _, e := range got {
				ids = append(ids, e.TraceID)
			}
			if strings.Join(ids, ",") != strings.Join(want, ",") {
				t.Fatalf("limit=%d chunk=%d: got %v want %v", limit, chunk, ids, want)
			}
		}
	}
	searchChunk = 64 << 10
}

// A cancelled search stops even when nothing matches.
func TestSearchNewestHonoursCancel(t *testing.T) {
	data := bytes.Repeat([]byte(`{"traceId":"x","tool":"a"}`+"\n"), 10000)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := SearchNewest(ctx, bytes.NewReader(data), int64(len(data)), broker.AuditQuery{Tool: "never"}); err == nil {
		t.Fatal("cancelled search returned no error")
	}
}

// shrinking reads like a file truncated after its size was taken.
type shrinking struct{ data []byte }

func (s shrinking) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(s.data)) {
		return 0, io.EOF
	}
	n := copy(p, s.data[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func TestSearchNewestReportsShrinkingLog(t *testing.T) {
	data := []byte(`{"trace_id":"t1","tool":"a"}` + "\n")
	_, err := SearchNewest(t.Context(), shrinking{data[:10]}, int64(len(data)), broker.AuditQuery{})
	if !errors.Is(err, ErrLogShrank) {
		t.Fatalf("err = %v, want ErrLogShrank", err)
	}
}

func TestPrefilterOnlyRejectsVerbatimValues(t *testing.T) {
	line := []byte(`{"trace_id":"t1","tool":"a<b","principal":"alice"}`)
	if prefilter(broker.AuditQuery{Subject: "bob"}, line) {
		t.Fatal("absent verbatim subject passed the prefilter")
	}
	if !prefilter(broker.AuditQuery{Tool: "a<b", Subject: "alice"}, line) {
		t.Fatal("escaped value must be left to the decoder")
	}
}

func TestSearchMatchesEscapedValues(t *testing.T) {
	data := []byte("{\"trace_id\":\"escaped\",\"principal\":\"\\u0061lice\"}\n" +
		"{\"trace_id\":\"plain\",\"principal\":\"alice\"}\n" +
		"{\"trace_id\":\"other\",\"principal\":\"\\u0062ob\"}\n")
	q := broker.AuditQuery{Subject: "alice"}
	var ids []string
	_, err := Search(bytes.NewReader(data), q, func(e Event, _ jsontext.Value) error {
		ids = append(ids, e.TraceID)
		return nil
	})
	if err != nil || strings.Join(ids, ",") != "escaped,plain" {
		t.Fatalf("forward IDs = %v, err = %v", ids, err)
	}
	events, err := SearchNewest(t.Context(), bytes.NewReader(data), int64(len(data)), q)
	if err != nil || len(events) != 2 || events[0].TraceID != "escaped" || events[1].TraceID != "plain" {
		t.Fatalf("reverse events = %+v, err = %v", events, err)
	}
}
