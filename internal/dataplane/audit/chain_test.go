package audit

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

func TestChainDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	chain, file, err := OpenChain(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"a", "b", "c", "d"} {
		if err := chain.Write(t.Context(), Event{Tool: tool, Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	file.Close()
	// Reopening resumes the chain instead of starting a new one.
	chain, file, err = OpenChain(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.Write(t.Context(), Event{Tool: "e"}); err != nil {
		t.Fatal(err)
	}
	file.Close()
	raw, _ := os.ReadFile(path)
	if report, err := Verify(bytes.NewReader(raw)); err != nil || report.Records != 5 {
		t.Fatalf("valid chain rejected: %v %+v", err, report)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	edited := slicesWith(lines, 2, strings.Replace(lines[2], `"tool":"c"`, `"tool":"x"`, 1))
	removed := append(append([]string{}, lines[:1]...), lines[2:]...)
	reordered := slicesWith(slicesWith(lines, 1, lines[2]), 2, lines[1])
	for name, tc := range map[string]struct {
		lines []string
		line  int
	}{"edited": {edited, 3}, "removed": {removed, 2}, "reordered": {reordered, 2}} {
		_, err := Verify(strings.NewReader(strings.Join(tc.lines, "\n")))
		var chainErr *ChainError
		if !errors.As(err, &chainErr) || chainErr.Line != tc.line {
			t.Errorf("%s: expected failure at line %d, got %v", name, tc.line, err)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(edited, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenChain(path); err == nil {
		t.Fatal("gateway resumed a tampered chain")
	}
}

func TestVerifyRejectsUnknownJSONMembers(t *testing.T) {
	var buf bytes.Buffer
	chain := &Chained{Writer: &buf}
	if err := chain.Write(t.Context(), broker.AuditEvent{
		Time:      time.Now().UTC(),
		TraceID:   "trace-unknown-1",
		Principal: "alice",
		Tool:      "read",
		Decision:  broker.DecisionAllow,
		Result:    "ok",
	}); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(buf.String())
	tamperedOuter := strings.TrimSuffix(line, "}") + `,"injected":"evil"}` + "\n"
	if _, err := Verify(strings.NewReader(tamperedOuter)); err == nil {
		t.Fatal("Verify accepted record with unknown outer JSON member")
	}
	tamperedEvent := strings.Replace(line, `"result":"ok"`, `"result":"ok","injected":"evil"`, 1) + "\n"
	if _, err := Verify(strings.NewReader(tamperedEvent)); err == nil {
		t.Fatal("Verify accepted record with unknown event JSON member")
	}
}

func slicesWith(lines []string, i int, value string) []string {
	out := append([]string{}, lines...)
	out[i] = value
	return out
}

func TestForensicsRoundTrip(t *testing.T) {
	public, private, err := GenerateForensicsKey()
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	f, err := NewForensics(&buffer, public)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Record("trace-1", map[string]any{"args": map[string]any{"command": "rm -rf /tmp/x"}}); err != nil {
		t.Fatal(err)
	}
	line := bytes.TrimSpace(buffer.Bytes())
	if strings.Contains(string(line), "rm -rf") {
		t.Fatal("forensic record stored in clear text")
	}
	trace, plain, err := OpenForensic(private, line)
	if err != nil || trace != "trace-1" || !strings.Contains(string(plain), "rm -rf /tmp/x") {
		t.Fatalf("decrypt failed: %v %s", err, plain)
	}
	if _, _, err := OpenForensic(private, []byte(strings.Replace(string(line), "trace-1", "trace-2", 1))); err == nil {
		t.Fatal("record moved to another trace still decrypted")
	}
	_, other, _ := GenerateForensicsKey()
	if _, _, err := OpenForensic(other, line); err == nil {
		t.Fatal("record opened with the wrong private key")
	}
	if _, err := NewForensics(&buffer, "not-a-key"); err == nil {
		t.Fatal("invalid public key accepted")
	}
}

func TestForensicsMiddlewareFailsClosed(t *testing.T) {
	reached := false
	terminal := func(context.Context, *broker.Call) (*broker.Result, error) {
		reached = true
		return &broker.Result{}, nil
	}
	call := &broker.Call{Decision: broker.Decision{Obligations: broker.Obligations{RecordForensics: true}}}
	if _, err := broker.NewPipeline(terminal, ForensicsMiddleware(nil)).Execute(t.Context(), call); err == nil || reached {
		t.Fatal("call ran without required forensic recording")
	}
	public, _, _ := GenerateForensicsKey()
	var buffer bytes.Buffer
	f, _ := NewForensics(&buffer, public)
	if _, err := broker.NewPipeline(terminal, ForensicsMiddleware(f)).Execute(t.Context(), call); err != nil || !reached || buffer.Len() == 0 {
		t.Fatalf("forensic record missing: %v", err)
	}
}

func TestClickHouseSink(t *testing.T) {
	var query, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Query().Get("query")
		raw := new(bytes.Buffer)
		raw.ReadFrom(r.Body)
		body = raw.String()
	}))
	defer server.Close()
	sink := ClickHouse{URL: server.URL, Table: "audit.events"}
	if err := sink.Write(t.Context(), Event{TraceID: "t1", Tool: "k8s.list"}); err != nil {
		t.Fatal(err)
	}
	if query != "INSERT INTO audit.events FORMAT JSONEachRow" || !strings.Contains(body, `"trace_id":"t1"`) {
		t.Fatalf("unexpected insert %q %q", query, body)
	}
}

type failingBatchFile struct {
	started chan struct{}
	fail    chan struct{}
	err     error
}

func (f *failingBatchFile) Sync() error {
	select {
	case <-f.started:
		return nil
	default:
		close(f.started)
		<-f.fail
		return f.err
	}
}

func (*failingBatchFile) Truncate(int64) error { return nil }

func TestFailedSyncBatchSurvivesLaterSuccess(t *testing.T) {
	f := &failingBatchFile{started: make(chan struct{}), fail: make(chan struct{}), err: errors.New("sync failed")}
	first := &syncBatch{maxSeq: 1}
	c := Chained{pending: first}
	c.synced = sync.NewCond(&c.mu)
	firstResult := make(chan error, 1)
	go func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		firstResult <- c.awaitSync(f, first)
	}()
	<-f.started
	queued := &syncBatch{maxSeq: 2}
	c.mu.Lock()
	c.pending = queued
	c.mu.Unlock()
	close(f.fail)
	if err := <-firstResult; !errors.Is(err, f.err) {
		t.Fatalf("first batch error = %v", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	retry := &syncBatch{maxSeq: 1}
	c.pending = retry
	if err := c.awaitSync(f, retry); err != nil {
		t.Fatalf("subsequent sync failed: %v", err)
	}
	if err := c.awaitSync(f, queued); !errors.Is(err, f.err) {
		t.Fatalf("discarded batch error = %v", err)
	}
}

func TestAuditScopeIncludesJSONNamespaces(t *testing.T) {
	call := &broker.Call{
		Binding: broker.BindingMeta{Scope: "namespace"},
		Facts:   map[string]any{"k8s_manifest": map[string]any{"namespaces": []any{"one", "two"}}},
	}
	if got := callScopes(call); !slices.Equal(got["namespace"], []string{"one", "two"}) {
		t.Fatalf("scopes = %v", got)
	}
}
