package audit

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/kochabx/airlock/internal/broker"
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

type memSink struct {
	events []Event
}

func (s *memSink) Write(_ context.Context, event Event) error {
	s.events = append(s.events, event)
	return nil
}

func TestMiddlewareRecordsErrorDetail(t *testing.T) {
	t.Run("plain error", func(t *testing.T) {
		sink := &memSink{}
		mw := Middleware(sink, "continue", nil)
		h := mw(func(context.Context, *broker.Call) (*broker.Result, error) {
			return nil, context.DeadlineExceeded
		})
		_, _ = h(t.Context(), &broker.Call{Name: "mongo.list_databases", Binding: broker.BindingMeta{Name: "mongo.list_databases"}})
		if len(sink.events) != 1 {
			t.Fatalf("expected 1 event, got %d", len(sink.events))
		}
		ev := sink.events[0]
		if ev.Result != broker.OutcomeError || ev.Error != "context deadline exceeded" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	})

	t.Run("rejection message only", func(t *testing.T) {
		sink := &memSink{}
		mw := Middleware(sink, "continue", nil)
		h := mw(func(context.Context, *broker.Call) (*broker.Result, error) {
			return nil, &broker.Rejection{Outcome: broker.OutcomeDownstreamError, Message: "downstream tool failed: bad argument"}
		})
		_, _ = h(t.Context(), &broker.Call{Name: "t", Binding: broker.BindingMeta{Name: "t"}})
		if got := sink.events[0].Error; got != "downstream tool failed: bad argument" {
			t.Fatalf("unexpected error: %q", got)
		}
	})

	t.Run("rejection message and wrapped err", func(t *testing.T) {
		sink := &memSink{}
		mw := Middleware(sink, "continue", nil)
		h := mw(func(context.Context, *broker.Call) (*broker.Result, error) {
			return nil, &broker.Rejection{
				Outcome: broker.OutcomeDownstreamError,
				Message: "downstream tool failed",
				Err:     errors.New("dial tcp 10.0.0.1:27017: i/o timeout"),
			}
		})
		_, _ = h(t.Context(), &broker.Call{Name: "t", Binding: broker.BindingMeta{Name: "t"}})
		want := "downstream tool failed: dial tcp 10.0.0.1:27017: i/o timeout"
		if got := sink.events[0].Error; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("rejection message already containing err avoids duplication", func(t *testing.T) {
		sink := &memSink{}
		mw := Middleware(sink, "continue", nil)
		h := mw(func(context.Context, *broker.Call) (*broker.Result, error) {
			return nil, &broker.Rejection{
				Outcome: broker.OutcomeDownstreamError,
				Message: "downstream tool failed: connection reset",
				Err:     errors.New("connection reset"),
			}
		})
		_, _ = h(t.Context(), &broker.Call{Name: "t", Binding: broker.BindingMeta{Name: "t"}})
		if got := sink.events[0].Error; got != "downstream tool failed: connection reset" {
			t.Fatalf("unexpected error: %q", got)
		}
	})

	t.Run("scrubber and utf8 truncation", func(t *testing.T) {
		sink := &memSink{}
		scrub := func(s string) string {
			return strings.ReplaceAll(s, "SECRET", "[REDACTED]")
		}
		mw := Middleware(sink, "continue", nil, scrub)
		long := "SECRET " + strings.Repeat("错", 400)
		h := mw(func(context.Context, *broker.Call) (*broker.Result, error) {
			return nil, errors.New(long)
		})
		_, _ = h(t.Context(), &broker.Call{Name: "t", Binding: broker.BindingMeta{Name: "t"}})
		got := sink.events[0].Error
		if strings.Contains(got, "SECRET") || !strings.HasPrefix(got, "[REDACTED] ") {
			t.Fatalf("expected scrubbed prefix, got %q", got)
		}
		if len(got) > maxErrorDetailBytes || !strings.HasSuffix(got, "...") || !utf8.ValidString(got) {
			t.Fatalf("invalid truncated utf8 error (len=%d, valid=%v): %q", len(got), utf8.ValidString(got), got)
		}
	})

	t.Run("success omits error from json", func(t *testing.T) {
		sink := &memSink{}
		mw := Middleware(sink, "continue", nil)
		h := mw(func(context.Context, *broker.Call) (*broker.Result, error) {
			return &broker.Result{}, nil
		})
		_, _ = h(t.Context(), &broker.Call{Name: "t", Binding: broker.BindingMeta{Name: "t"}})
		if sink.events[0].Error != "" {
			t.Fatalf("expected empty error, got %q", sink.events[0].Error)
		}
		raw, err := json.Marshal(sink.events[0])
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(`"error"`)) {
			t.Fatalf("expected error field omitted from json: %s", raw)
		}
	})
}

type slowSink struct {
	delay time.Duration
	err   error
	count atomic.Int32
}

func (s *slowSink) Write(ctx context.Context, _ Event) error {
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return ctx.Err()
	}
	s.count.Add(1)
	return s.err
}

func TestSinksConcurrentFanOut(t *testing.T) {
	s1 := &slowSink{delay: 30 * time.Millisecond}
	s2 := &slowSink{delay: 30 * time.Millisecond, err: errors.New("boom")}
	s3 := &slowSink{delay: 30 * time.Millisecond}
	sinks := Sinks{s1, s2, s3}

	start := time.Now()
	err := sinks.Write(t.Context(), Event{TraceID: "t1"})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected joined error with boom, got %v", err)
	}
	if s1.count.Load() != 1 || s2.count.Load() != 1 || s3.count.Load() != 1 {
		t.Fatalf("not all sinks called")
	}
	if elapsed >= 80*time.Millisecond {
		t.Fatalf("expected parallel execution, took %v", elapsed)
	}
}

func TestClickHouseGroupCommit(t *testing.T) {
	var requests atomic.Int32
	var lines atomic.Int32
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reqNum := requests.Add(1)
		n := bytes.Count(bytes.TrimSpace(body), []byte("\n")) + 1
		lines.Add(int32(n))
		if reqNum == 1 {
			close(firstEntered)
			<-releaseFirst
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ch, err := NewClickHouse(srv.URL, "audit_events", "", "")
	if err != nil {
		t.Fatal(err)
	}
	ch.Client = srv.Client()

	var wg sync.WaitGroup
	errs := make([]error, 6)
	wg.Add(1)
	go func() {
		defer wg.Done()
		errs[0] = ch.Write(t.Context(), Event{TraceID: "t0"})
	}()
	<-firstEntered
	for i := 1; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = ch.Write(t.Context(), Event{TraceID: "tx"})
		}(i)
	}
	// Give goroutines a moment to enqueue into the pending batch while req 1 is in flight.
	time.Sleep(15 * time.Millisecond)
	close(releaseFirst)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("writer %d failed: %v", i, err)
		}
	}
	if lines.Load() != 6 {
		t.Fatalf("expected 6 lines written, got %d", lines.Load())
	}
	if requests.Load() > 3 {
		t.Fatalf("expected group commit coalescing, got %d HTTP requests for 6 writes", requests.Load())
	}
}
